using Axiam.Sdk.Core;
using Axiam.Sdk.Management.Models;

namespace Axiam.Sdk.Management;

/// <summary>
/// Checks a <see cref="ManagementManifest"/> before a single request goes out
/// (CONTRACT.md &#167;27.6 rule 1).
/// </summary>
/// <remarks>
/// Everything here is answerable from the manifest alone, so it is answered from the
/// manifest alone: a dangling reference or a cycle discovered halfway through an apply
/// leaves the tenant part-reconciled, and the fix is one the caller could have been told
/// about before anything was written.
/// </remarks>
internal static class ManifestValidation
{
    /// <summary>
    /// Reports every problem at once, or nothing.
    /// </summary>
    /// <remarks>
    /// Every problem rather than the first: fixing them one run at a time is the slowest
    /// possible way to learn about six of them.
    /// </remarks>
    internal static void Validate(ManagementManifest manifest)
    {
        var problems = new List<string>();
        var resourceKeys = manifest.Resources.Select(r => r.Key).ToHashSet(StringComparer.Ordinal);
        var scopeKeys = manifest.Resources
            .SelectMany(r => r.Scopes ?? Array.Empty<ManagementManifest.ScopeSpec>())
            .Select(s => s.Key).ToHashSet(StringComparer.Ordinal);
        var permissionKeys = manifest.Permissions.Select(p => p.Key).ToHashSet(StringComparer.Ordinal);
        var roleKeys = manifest.Roles.Select(r => r.Key).ToHashSet(StringComparer.Ordinal);
        var groupKeys = manifest.Groups.Select(g => g.Key).ToHashSet(StringComparer.Ordinal);

        Duplicates(manifest.Resources.Select(r => r.Key), "resource", problems);
        Duplicates(manifest.Permissions.Select(p => p.Key), "permission", problems);
        Duplicates(manifest.Roles.Select(r => r.Key), "role", problems);
        Duplicates(manifest.Groups.Select(g => g.Key), "group", problems);
        Duplicates(manifest.Users.Select(u => u.Key), "user", problems);

        // Two specs with one natural name are one server object: each would remove what the other lists,
        // and access would alternate between runs.
        SameName(
            manifest.Resources.Select(r => (r.Key, (r.Name, r.Parent))), "resources", problems,
            n => n.Parent is null ? $"'{n.Name}'" : $"'{n.Name}' under '{n.Parent}'");
        SameName(manifest.Roles.Select(r => (r.Key, r.Name)), "roles", problems, n => $"'{n}'");
        SameName(manifest.Groups.Select(g => (g.Key, g.Name)), "groups", problems, n => $"'{n}'");
        SameName(manifest.Users.Select(u => (u.Key, u.Username)), "users", problems, n => $"'{n}'");
        SameName(manifest.ServiceAccounts.Select(a => (a.Key, a.Name)), "service accounts", problems, n => $"'{n}'");

        foreach (ManagementManifest.ResourceSpec resource in manifest.Resources)
        {
            if (resource.Parent is { } parent && !resourceKeys.Contains(parent))
            {
                problems.Add($"resource '{resource.Key}' names parent '{parent}', " +
                             "which no resource declares");
            }
        }

        foreach (ManagementManifest.RoleSpec role in manifest.Roles)
        {
            foreach (ManagementManifest.GrantSpec grant in
                     role.Grants ?? Array.Empty<ManagementManifest.GrantSpec>())
            {
                if (!permissionKeys.Contains(grant.Permission))
                {
                    problems.Add($"role '{role.Key}' grants '{grant.Permission}', " +
                                 "which no permission declares");
                }

                foreach (string scope in grant.Scopes ?? Array.Empty<string>())
                {
                    if (!scopeKeys.Contains(scope))
                    {
                        problems.Add($"role '{role.Key}' narrows a grant to scope '{scope}', " +
                                     "which no resource declares");
                    }
                }

                if (grant.Effect is { } effect && effect != "allow" && effect != "deny")
                {
                    problems.Add($"role '{role.Key}' grants '{grant.Permission}' with effect " +
                                 $"'{effect}'; only 'allow' and 'deny' exist");
                }
            }
        }

        var rolesByKey = manifest.Roles
            .GroupBy(r => r.Key, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
        Duplicates(manifest.ServiceAccounts.Select(a => a.Key), "service account", problems);

        foreach (ManagementManifest.GroupSpec group in manifest.Groups)
        {
            RoleBindings(group.Roles, resourceKeys, rolesByKey, $"group '{group.Key}'", problems);
        }

        foreach (ManagementManifest.UserSpec user in manifest.Users)
        {
            RoleBindings(user.Roles, resourceKeys, rolesByKey, $"user '{user.Key}'", problems);

            foreach (string group in user.Groups ?? Array.Empty<string>())
            {
                if (!groupKeys.Contains(group))
                {
                    problems.Add($"user '{user.Key}' joins group '{group}', which no group declares");
                }
            }
        }

        foreach (ManagementManifest.ServiceAccountSpec account in manifest.ServiceAccounts)
        {
            RoleBindings(account.Roles, resourceKeys, rolesByKey, $"service account '{account.Key}'", problems);
        }

        if (Cycle(manifest) is { } cycle)
        {
            problems.Add(cycle);
        }

        NetworkSection(manifest, problems);

        if (problems.Count > 0)
        {
            throw NetworkError.FromMessage(
                "this manifest cannot be reconciled:\n  - " + string.Join("\n  - ", problems) +
                "\n\nNothing was sent: §27.6 rule 1 refuses a manifest before the first " +
                "request rather than part-way through an apply.");
        }
    }

    /// <summary>
    /// CONTRACT.md &#167;27.6.1 item 2 (contract 1.51): checks one subject's
    /// <see cref="ManagementManifest.RoleBinding"/> list — dangling role/resource
    /// references, a role bound twice on one resource (the
    /// server's <c>(subject, role, resource)</c> uniqueness expressed client-side), and a global
    /// role bound with <c>inherit: false</c> (the server refuses it with <c>400</c>; an
    /// SDK MAY pre-empt it, and this one does, since it needs no server state).
    /// </summary>
    /// <summary>
    /// CONTRACT.md &#167;27.6.2 item 1: the <c>network</c> section's client-side refusals, all before any
    /// request (zero wire calls). A natural key named twice cannot be reconciled with one server row; a
    /// profile whose segment is not a spec of this manifest is a dangling key; a segment that lists one
    /// Filter-Id twice states a set with a repeated member (the list is compared as a set).
    /// </summary>
    private static void NetworkSection(ManagementManifest manifest, List<string> problems)
    {
        Duplicates(manifest.NetworkSegments.Select(g => g.Key), "network segment", problems);

        foreach (var group in manifest.NetworkSegments
                     .GroupBy(g => (g.Site, g.Kind, g.Name))
                     .Where(g => g.Count() > 1)
                     .OrderBy(g => g.Key.Site, StringComparer.Ordinal)
                     .ThenBy(g => g.Key.Kind)
                     .ThenBy(g => g.Key.Name, StringComparer.Ordinal))
        {
            problems.Add(
                $"network segments {string.Join(" and ", group.Select(g => $"'{g.Key}'"))} name one natural key " +
                $"(site '{group.Key.Site}', kind '{WireKind(group.Key.Kind)}', name '{group.Key.Name}'), " +
                "which one server row cannot satisfy");
        }

        foreach (ManagementManifest.NetworkSegmentSpec segment in manifest.NetworkSegments)
        {
            if (segment.Kind is not (NetworkSegmentKind.Access or NetworkSegmentKind.Quarantine))
            {
                problems.Add($"network segment '{segment.Key}' has kind '{segment.Kind}'; the wire spellings " +
                             "are 'access' and 'quarantine'");
            }

            foreach (string repeated in (segment.FilterIds ?? Array.Empty<string>())
                         .GroupBy(f => f, StringComparer.Ordinal)
                         .Where(g => g.Count() > 1)
                         .Select(g => g.Key)
                         .OrderBy(f => f, StringComparer.Ordinal))
            {
                problems.Add($"network segment '{segment.Key}' lists Filter-Id '{repeated}' more than once; " +
                             "filter_ids is compared as a set, which has no repeated member");
            }
        }

        var segmentKeys = manifest.NetworkSegments.Select(g => g.Key).ToHashSet(StringComparer.Ordinal);
        foreach (ManagementManifest.NetworkProfileSpec profile in manifest.NetworkProfiles)
        {
            if (!segmentKeys.Contains(profile.Segment))
            {
                problems.Add($"network profile names segment '{profile.Segment}', which no network segment " +
                             "of this manifest declares");
            }
        }

        foreach (string segment in manifest.NetworkProfiles
                     .GroupBy(p => p.Segment, StringComparer.Ordinal)
                     .Where(g => g.Count() > 1)
                     .Select(g => g.Key)
                     .OrderBy(k => k, StringComparer.Ordinal))
        {
            problems.Add($"network segment '{segment}' has more than one profile; a profile is addressed by " +
                         "its segment, so a manifest carries at most one per segment");
        }
    }

    private static string WireKind(NetworkSegmentKind kind) => kind switch
    {
        NetworkSegmentKind.Access => "access",
        NetworkSegmentKind.Quarantine => "quarantine",
        _ => kind.ToString(),
    };

    private static void RoleBindings(
        IReadOnlyList<ManagementManifest.RoleBinding>? bindings,
        HashSet<string> resourceKeys,
        Dictionary<string, ManagementManifest.RoleSpec> rolesByKey,
        string subjectDescription,
        List<string> problems)
    {
        foreach (ManagementManifest.RoleBinding binding in bindings ?? Array.Empty<ManagementManifest.RoleBinding>())
        {
            if (!rolesByKey.ContainsKey(binding.Role))
            {
                problems.Add($"{subjectDescription} holds role '{binding.Role}', which no role declares");
                continue;
            }

            if (binding.Resource is { } resource && !resourceKeys.Contains(resource))
            {
                problems.Add($"{subjectDescription}'s binding of role '{binding.Role}' names resource " +
                             $"'{resource}', which no resource declares");
            }

            if (!binding.Inherit && rolesByKey[binding.Role].Global)
            {
                problems.Add($"{subjectDescription}'s binding of role '{binding.Role}' sets " +
                             "inherit: false on a global role, which the server refuses with 400 " +
                             "(a global role applies everywhere and ignores resource scope)");
            }
            else if (!binding.Inherit && binding.Resource is null)
            {
                // N6.2 (CONTRACT 1.52, C-12): "An object binding requires resource. inherit
                // without a resource is refused client-side." inherit is only meaningful
                // scoped to a resource — without one there is no hierarchy for it to
                // withhold; the `else` above already covers the global-role case with its
                // own, more specific message.
                problems.Add($"{subjectDescription}'s binding of role '{binding.Role}' sets " +
                             "inherit: false with no resource — inherit only means something " +
                             "scoped to a resource (CONTRACT.md §27.6.1 item 2)");
            }
        }

        foreach (var twice in (bindings ?? Array.Empty<ManagementManifest.RoleBinding>())
                 .GroupBy(b => (b.Role, b.Resource))
                 .Where(g => g.Count() > 1))
        {
            string where = twice.Key.Resource is { } resource ? $"on resource '{resource}'" : "tenant-wide";
            problems.Add($"{subjectDescription} binds role '{twice.Key.Role}' {where} more than once; " +
                         "an assignment is keyed on (subject, role, resource)");
        }
    }

    private static void SameName<TName>(IEnumerable<(string Key, TName Name)> specs, string what, List<string> problems, Func<TName, string> quote)
    {
        foreach (var same in specs.GroupBy(s => s.Name).Where(g => g.Count() > 1))
        {
            problems.Add($"{what} {string.Join(" and ", same.Select(s => $"'{s.Key}'"))} share the name {quote(same.Key)}; " +
                         "declare it once");
        }
    }

    private static void Duplicates(IEnumerable<string> keys, string what, List<string> problems)
    {
        foreach (string key in keys.GroupBy(k => k, StringComparer.Ordinal)
                     .Where(g => g.Count() > 1).Select(g => g.Key)
                     .OrderBy(k => k, StringComparer.Ordinal))
        {
            problems.Add($"{what} key '{key}' is declared more than once; keys must be unique");
        }
    }

    /// <summary>
    /// Names a resource cycle, or <c>null</c>.
    /// </summary>
    /// <remarks>
    /// A cycle is not merely invalid, it is unreconcilable: neither resource can be
    /// created before the other, and a reconciler that did not check would loop rather
    /// than fail.
    /// </remarks>
    private static string? Cycle(ManagementManifest manifest)
    {
        Dictionary<string, string?> parents = manifest.Resources
            .GroupBy(r => r.Key, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First().Parent, StringComparer.Ordinal);
        foreach (string start in parents.Keys.OrderBy(k => k, StringComparer.Ordinal))
        {
            var seen = new HashSet<string>(StringComparer.Ordinal) { start };
            string? at = parents[start];
            while (at is not null)
            {
                if (!seen.Add(at))
                {
                    return $"resource '{start}' is its own ancestor via '{at}'; a parent cycle " +
                           "can never be created in any order";
                }

                at = parents.TryGetValue(at, out string? next) ? next : null;
            }
        }

        return null;
    }

    /// <summary>
    /// Resource keys ordered so a parent always precedes its children.
    /// </summary>
    /// <remarks>
    /// &#167;27.6 rule 2: ordering is DERIVED, not declared. A manifest that lists a
    /// child first is not wrong, it is just a manifest — the reconciler is what knows a
    /// parent has to exist first.
    /// </remarks>
    internal static IReadOnlyList<string> TopologicalOrder(ManagementManifest manifest)
    {
        Dictionary<string, string?> parents = manifest.Resources
            .GroupBy(r => r.Key, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First().Parent, StringComparer.Ordinal);
        var ordered = new List<string>();
        var placed = new HashSet<string>(StringComparer.Ordinal);

        void Place(string key)
        {
            if (placed.Contains(key))
            {
                return;
            }

            if (parents.TryGetValue(key, out string? parent) && parent is not null &&
                parents.ContainsKey(parent))
            {
                Place(parent);
            }

            if (placed.Add(key))
            {
                ordered.Add(key);
            }
        }

        foreach (ManagementManifest.ResourceSpec resource in manifest.Resources)
        {
            Place(resource.Key);
        }

        return ordered;
    }
}
