using Axiam.Sdk.Core;

namespace Axiam.Sdk.Opaque;

/// <summary>
/// Loads <c>libaxiam_opaque_ffi</c> once per process, memoizing failure as well as success.
/// </summary>
/// <remarks>
/// <para>
/// The library is a Rust <c>cdylib</c> published as a per-platform asset of the AXIAM release,
/// not a NuGet package — there is no cross-language registry to put it on. A consumer whose
/// tenant does not use OPAQUE should not be made to carry a native artifact, so its absence is
/// normal and <see cref="OpaqueProtocol.Available"/> reports <c>false</c> rather than throwing. An
/// application can then choose the password path up front instead of discovering the gap
/// mid-login.
/// </para>
/// <para>
/// Memoizing the failure matters as much as memoizing the success: retrying the load on every
/// login is a per-request filesystem walk for a file that is not going to appear.
/// </para>
/// </remarks>
internal static class OpaqueLibrary
{
    /// <summary>Overrides the search: an absolute path to the shared library. A relative one is refused.</summary>
    internal const string PathEnvironmentVariable = "AXIAM_OPAQUE_LIBRARY";

    private static readonly object Gate = new();

    private static IOpaqueNative? _library;
    private static bool _attempted;

    /// <summary>The override path, or <c>null</c>. Read by the DllImport resolver.</summary>
    internal static string? PathOverride() =>
        Environment.GetEnvironmentVariable(PathEnvironmentVariable);

    /// <summary>The loader rule to apply. Injectable; production passes the host's.</summary>
    internal enum LoaderOs
    {
        /// <summary>Linux and other ELF platforms: the working directory is searched only via an empty or relative <c>LD_LIBRARY_PATH</c> element.</summary>
        Linux,

        /// <summary>macOS: dyld's leaf-name search may consult the working directory.</summary>
        MacOS,

        /// <summary>Windows: <c>LoadLibrary</c>'s default search includes the working directory.</summary>
        Windows,
    }

    /// <summary>What the DllImport resolver does with <c>axiam_opaque_ffi</c>.</summary>
    /// <param name="AbsolutePath">Load exactly this file, or <c>null</c>.</param>
    /// <param name="DefaultProbing">Hand the request back to .NET's default probing.</param>
    /// <remarks>Neither set: refuse; nothing may be loaded.</remarks>
    internal readonly record struct LibraryChoice(string? AbsolutePath, bool DefaultProbing);

    /// <summary>The host's <see cref="LoaderOs"/>.</summary>
    internal static LoaderOs HostOs() =>
        OperatingSystem.IsWindows() ? LoaderOs.Windows
        : OperatingSystem.IsMacOS() || OperatingSystem.IsMacCatalyst() || OperatingSystem.IsIOS()
            || OperatingSystem.IsTvOS() ? LoaderOs.MacOS
        : LoaderOs.Linux;

    /// <summary>
    /// The resolver's rule, with the platform injectable (SB-31, audit lead N26).
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>AXIAM_OPAQUE_LIBRARY</c> wins when set, but only as an absolute path: a relative one
    /// resolves against the working directory, and is refused.
    /// </para>
    /// <para>
    /// Without it, Linux keeps .NET's default probing: the application directory by absolute
    /// path, then the system loader, whose search does not include the working directory there
    /// UNLESS <c>LD_LIBRARY_PATH</c> (injected as <paramref name="ldLibraryPath"/>) has an empty or
    /// relative element, which the loader reads against it: nothing is then loaded, and the
    /// resolver throws <see cref="DllNotFoundException"/> rather than returning
    /// <see cref="nint.Zero"/>. (A relative <c>DT_RUNPATH</c> of the host is the deployer's.)
    /// macOS and Windows never get default probing, whose last step hands the bare name to
    /// <c>dlopen</c> / <c>LoadLibraryEx</c> — the search that may consult the working directory.
    /// They load only the library in <paramref name="baseDirectory"/> (the application's
    /// directory, <see cref="AppContext.BaseDirectory"/>), by absolute path, or nothing.
    /// </para>
    /// </remarks>
    internal static LibraryChoice Choose(
        LoaderOs os, string? overridePath, string? baseDirectory, string? ldLibraryPath = null)
    {
        if (!string.IsNullOrWhiteSpace(overridePath))
        {
            return IsAbsolute(overridePath, os) ? new LibraryChoice(overridePath, false) : default;
        }

        if (os == LoaderOs.Linux)
        {
            return LdLibraryPathIsSafe(ldLibraryPath) ? new LibraryChoice(null, true) : default;
        }

        if (string.IsNullOrEmpty(baseDirectory) || !IsAbsolute(baseDirectory, os))
        {
            return default;
        }

        string separator = os == LoaderOs.Windows ? "\\" : "/";
        string file = os == LoaderOs.Windows ? "axiam_opaque_ffi.dll" : "libaxiam_opaque_ffi.dylib";
        string directory = baseDirectory.TrimEnd('/', '\\');
        return new LibraryChoice(
            (directory.Length == 0 ? baseDirectory[..1] : directory + separator) + file, false);
    }

    /// <summary>
    /// Whether every element of an <c>LD_LIBRARY_PATH</c> value is absolute. An empty element
    /// (<c>a::b</c>, a leading or trailing colon) is read as the working directory and a relative
    /// one resolves against it. Unset or empty has no elements, which is safe.
    /// </summary>
    internal static bool LdLibraryPathIsSafe(string? value) =>
        string.IsNullOrEmpty(value) || value.Split(':').All(element => element.StartsWith('/'));

    /// <summary>
    /// Whether <paramref name="path"/> is absolute on <paramref name="os"/>, judged without
    /// touching the host. On Windows only a drive-qualified (<c>C:\…</c>, <c>C:/…</c>) or UNC
    /// (<c>\\server\share</c>) path counts.
    /// </summary>
    private static bool IsAbsolute(string path, LoaderOs os)
    {
        if (os != LoaderOs.Windows)
        {
            return path.StartsWith('/');
        }

        bool drive = path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':'
            && (path[2] == '\\' || path[2] == '/');
        bool unc = path.Length >= 2 && (path[0] == '\\' || path[0] == '/')
            && (path[1] == '\\' || path[1] == '/');
        return drive || unc;
    }

    /// <summary>The library, or <c>null</c> when it is not present.</summary>
    internal static IOpaqueNative? Load()
    {
        lock (Gate)
        {
            if (_attempted)
            {
                return _library;
            }

            _attempted = true;
            _library = Probe();
            return _library;
        }
    }

    /// <summary>
    /// Loads and then actually calls into the library.
    /// </summary>
    /// <remarks>
    /// The call is the point. A .NET P/Invoke does not resolve until first use, so a binding
    /// that only constructed the object would report "present" and then throw at login. It also
    /// catches the name-collision case — some other library of the same name on the search path
    /// loads fine and is missing our symbols, which is an
    /// <see cref="EntryPointNotFoundException"/> and must be treated as absent rather than
    /// called into.
    /// </remarks>
    private static NativeOpaqueBinding? Probe()
    {
        try
        {
            var binding = new NativeOpaqueBinding();
            _ = binding.Available();
            return binding;
        }
        catch (DllNotFoundException)
        {
            return null;
        }
        catch (EntryPointNotFoundException)
        {
            return null;
        }
        catch (BadImageFormatException)
        {
            // A library for the wrong architecture. Present, unusable, and not
            // something to keep retrying.
            return null;
        }
    }

    /// <summary>The library, or a refusal naming the artifact.</summary>
    /// <remarks>
    /// Never an <see cref="AuthError"/>: absent is a deployment fact, and reporting it as a
    /// credential failure would send a user off to reset a password that works.
    /// </remarks>
    internal static IOpaqueNative Require() =>
        Load() ?? throw NetworkError.FromMessage(
            "OPAQUE is not available: the shared library `libaxiam_opaque_ffi` could not be " +
            "loaded. Download the asset for your platform from the axiam release page, then " +
            "set " + PathEnvironmentVariable + " to its absolute path (on macOS and Windows the " +
            "only other place looked in is the application directory; on Linux .NET's default " +
            "native-library probing also works unless LD_LIBRARY_PATH has an empty or relative " +
            "element, which is refused: fix it or set the variable).");

    /// <summary>Installs a binding, bypassing the loader. Test-only.</summary>
    internal static void SetForTests(IOpaqueNative? stub)
    {
        lock (Gate)
        {
            _library = stub;
            _attempted = true;
        }
    }

    /// <summary>Forgets the memoized load. Test-only.</summary>
    internal static void ResetForTests()
    {
        lock (Gate)
        {
            _library = null;
            _attempted = false;
        }
    }
}
