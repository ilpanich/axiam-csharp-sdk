using Axiam.Sdk.Management.Models;

namespace Axiam.Sdk.Management
{
    /// <summary>
    /// Local checks a generated &#167;27 operation runs before any I/O (the generator's
    /// <c>PRECHECKS</c> table). Nothing here performs I/O.
    /// </summary>
    internal static class ManagementChecks
    {
        /// <summary>
        /// CONTRACT.md &#167;29.2: <see cref="ParseSamlSpMetadata"/> carries <b>exactly one</b>
        /// of <c>metadata_xml</c> and <c>metadata_url</c>. Both or neither is a local
        /// <see cref="ValidationError"/>, raised before any request — never a request the
        /// server refuses.
        /// </summary>
        /// <param name="body">The request body.</param>
        /// <exception cref="ValidationError">Both members, or neither, are set.</exception>
        internal static void ParseSpMetadataExactlyOne(ParseSamlSpMetadata body)
        {
            ArgumentNullException.ThrowIfNull(body);
            bool hasXml = body.MetadataXml is not null;
            bool hasUrl = body.MetadataUrl is not null;
            if (hasXml == hasUrl)
            {
                string why = hasXml
                    ? "set exactly one of metadata_xml and metadata_url, not both (CONTRACT.md §29.2)"
                    : "set exactly one of metadata_xml and metadata_url (CONTRACT.md §29.2)";
                throw new ValidationError(
                    $"saml.parse_sp_metadata: {why}; no request was sent",
                    new[] { new FieldError(hasXml ? "metadata_xml" : "metadata_url", why) });
            }
        }

        /// <summary>&#167;5.2.3 rule 1 for <c>roles.assign_to_user</c>.</summary>
        /// <param name="body">The request body.</param>
        /// <exception cref="ValidationError">The tenant scope is empty.</exception>
        internal static void TenantScopeNotEmpty(AssignRoleToUserRequest body)
        {
            ArgumentNullException.ThrowIfNull(body);
            RequireTenants("roles.assign_to_user", body.TenantScope);
        }

        /// <summary>&#167;5.2.3 rule 1 for <c>roles.assign_to_group</c>.</summary>
        /// <param name="body">The request body.</param>
        /// <exception cref="ValidationError">The tenant scope is empty.</exception>
        internal static void TenantScopeNotEmpty(AssignRoleToGroupRequest body)
        {
            ArgumentNullException.ThrowIfNull(body);
            RequireTenants("roles.assign_to_group", body.TenantScope);
        }

        /// <summary>&#167;5.2.3 rule 1 for <c>roles.assign_to_service_account</c>.</summary>
        /// <param name="body">The request body.</param>
        /// <exception cref="ValidationError">The tenant scope is empty.</exception>
        internal static void TenantScopeNotEmpty(AssignRoleToServiceAccountRequest body)
        {
            ArgumentNullException.ThrowIfNull(body);
            RequireTenants("roles.assign_to_service_account", body.TenantScope);
        }

        // CONTRACT.md §5.2.3 rule 1: the server refuses an empty tenant_scope, and leaving the field
        // out instead would assign the role for every tenant of the organization.
        private static void RequireTenants(string operation, IReadOnlyList<Guid>? scope)
        {
            if (scope is { Count: 0 })
            {
                const string why = "an empty list names no tenant; pass null to assign for every tenant the role reaches (CONTRACT.md §5.2.3)";
                throw new ValidationError(
                    $"{operation}: tenant_scope: {why}; no request was sent",
                    new[] { new FieldError("tenant_scope", why) });
            }
        }
    }

    /// <summary>
    /// The read-modify-write form CONTRACT.md &#167;27.4 rule 5 recommends for a
    /// <c>replace</c> update: a read result turned back into the replacement body, every
    /// member carried over, so changing one member and sending it back preserves the rest.
    /// </summary>
    /// <remarks>
    /// No conversion carries a secret: the read types have none (&#167;29.5, &#167;30.2,
    /// &#167;31.2, &#167;32.5), so <see cref="SetDirectoryConfig.BindSecret"/>,
    /// <see cref="SsfStreamInput.AuthorizationHeader"/> and
    /// <see cref="ScimTargetInput.Credential"/> come back <b>absent</b> — which, on the update
    /// that follows, means "keep the stored one" (subject to the connection-move rules each
    /// section states). Set one with a <c>with</c>-expression when the write moves the
    /// connection.
    /// </remarks>
    public static class ManagementReplacements
    {
        /// <summary>A <see cref="SamlServiceProvider"/> as the body that replaces it with itself.</summary>
        /// <param name="sp">The service provider as read.</param>
        /// <returns>The replacement body, every member carried over.</returns>
        public static SamlServiceProviderInput ToInput(this SamlServiceProvider sp)
        {
            ArgumentNullException.ThrowIfNull(sp);
            return new SamlServiceProviderInput
            {
                AcsUrls = sp.AcsUrls,
                AllowIdpInitiated = sp.AllowIdpInitiated,
                AllowedGroups = sp.AllowedGroups,
                AttributeMappings = sp.AttributeMappings,
                DisplayName = sp.DisplayName,
                Enabled = sp.Enabled,
                EncryptAssertions = sp.EncryptAssertions,
                EntityId = sp.EntityId,
                NameIdFormat = sp.NameIdFormat,
                SignResponses = sp.SignResponses,
                SloBinding = sp.SloBinding,
                SloUrl = sp.SloUrl,
                SpEncryptionCertPem = sp.SpEncryptionCertPem,
                SpSigningCertPem = sp.SpSigningCertPem,
                WantAuthnRequestsSigned = sp.WantAuthnRequestsSigned,
            };
        }

        /// <summary>
        /// An <see cref="SsfStream"/> as the body that replaces it with itself, <b>unchanged</b>:
        /// the plain converter of CONTRACT.md &#167;32.2. <c>authorization_header</c> is absent (keeps
        /// the stored one), and — from contract 1.61 — <c>events_requested</c> and
        /// <c>expected_updated_at</c> are the values the stream was read with.
        /// </summary>
        /// <remarks>
        /// <para>
        /// <b>Prefer <see cref="ToInput(SsfStream, SsfStreamChanges)"/> when the edit changes the
        /// stream.</b> This converter cannot know that you are about to lower the ceiling, so
        /// <b>cutting <c>events_requested</c> to the new <c>events_allowed</c> is the caller's duty</b>
        /// wherever a body is built another way (a <c>with</c>-expression over this result, an
        /// object initializer): a requested list left outside the new ceiling is <c>400</c>, and one
        /// left out altogether <b>resets</b> the stream to every event of <c>events_allowed</c>,
        /// widening what the receiver narrowed. Those are the three meanings of
        /// <c>events_requested</c> on an update (&#167;32.2): absent resets, <c>[]</c> is the receiver's
        /// "none", a list is stored as given. An update conditional on the <c>expected_updated_at</c>
        /// read is <c>409</c> (<see cref="ConflictError"/>, never retried) once the stream has been
        /// written since, the receiver's own writes included: read again and decide again.
        /// </para>
        /// <para>
        /// An <c>events_requested</c> of <c>[]</c> stays <c>[]</c>: omitting it would reset the
        /// stream. The version is the server's <b>own string</b> when the stream came from this
        /// SDK's <c>Ssf</c> calls (&#167;32.2: never parsed and rendered again, because the comparison
        /// is of the instant); for a stream built any other way it is <see cref="SsfStream.UpdatedAt"/>
        /// in the round-trip format. Set <see cref="SsfStreamInput.ExpectedUpdatedAt"/> to
        /// <c>null</c> (the key is then left out, and <c>null</c> is never sent) to replace
        /// whatever is stored.
        /// </para>
        /// </remarks>
        /// <param name="stream">The stream as read.</param>
        /// <returns>The replacement body.</returns>
        public static SsfStreamInput ToInput(this SsfStream stream)
        {
            ArgumentNullException.ThrowIfNull(stream);
            return new SsfStreamInput
            {
                Audience = stream.Audience,
                DeliveryMethod = stream.DeliveryMethod,
                Description = stream.Description,
                EndpointUrl = stream.EndpointUrl,
                EventsAllowed = stream.EventsAllowed,
                EventsRequested = stream.EventsRequested,
                ExpectedUpdatedAt = stream.UpdatedAtAsRead
                    ?? stream.UpdatedAt.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
                ReceiverClientId = stream.ReceiverClientId,
                Status = stream.Status,
                StatusReason = stream.StatusReason,
                SubjectFormat = stream.SubjectFormat,
            };
        }

        /// <summary>
        /// The change-taking form of CONTRACT.md &#167;32.2 (contract 1.62): the body of
        /// <c>ssf.update_stream</c> from an <see cref="SsfStream"/> that was read and
        /// <b>the changes to make to it</b>.
        /// </summary>
        /// <example>
        /// <code>
        /// SsfStream stream = await client.Ssf.GetStreamAsync(id);
        /// await client.Ssf.UpdateStreamAsync(id, stream.ToInput(new SsfStreamChanges
        /// {
        ///     EventsAllowed = new[] { SsfEventType.SessionRevoked },   // lower the ceiling
        /// }));
        /// </code>
        /// </example>
        /// <remarks>
        /// <para>What the body carries, and why each point is a rule rather than a convenience:</para>
        /// <list type="bullet">
        /// <item><description>
        /// <b><c>events_requested</c>, as read.</b> An update that omits it <b>resets</b> the stream
        /// to every event of <c>events_allowed</c>, widening what the receiver narrowed. The read
        /// list goes back as it was; an empty list (the receiver's "none") goes back as <c>[]</c>
        /// and is never omitted.
        /// </description></item>
        /// <item><description>
        /// <b>Cut to the new ceiling.</b> When <paramref name="changes"/> lowers
        /// <c>events_allowed</c> and does not name <c>events_requested</c>, the requested list becomes
        /// the entries of the read list that are in the new ceiling, in their order (a request outside
        /// the ceiling is <c>400</c>). An <c>EventsRequested</c> named in <paramref name="changes"/>
        /// is sent as given: the server judges it. An entry this SDK decoded as
        /// <see cref="SsfEventType.Unknown"/> cannot be shown to be in the new ceiling and is dropped
        /// by the cut.
        /// </description></item>
        /// <item><description>
        /// <b><c>expected_updated_at</c>, as read.</b> The <c>updated_at</c> string of the stream you
        /// read, byte for byte (&#167;32.2). The update then lands only on the version you read, and a
        /// write made since, the receiver's own included, answers <c>409</c>
        /// (<see cref="ConflictError"/>, never retried): read again and decide again. An
        /// <c>ExpectedUpdatedAt</c> of <see cref="JsonNullable{T}.Null"/> in
        /// <paramref name="changes"/> is "none": the key is left out and <c>null</c> is never sent.
        /// </description></item>
        /// </list>
        /// <para>
        /// <c>authorization_header</c> and <c>clear_authorization_header</c> are absent unless
        /// <paramref name="changes"/> sets them: absent keeps the stored header. This is the form
        /// to use; <see cref="ToInput(SsfStream)"/> is the plain converter, whose documentation names
        /// the caller's duty.
        /// </para>
        /// </remarks>
        /// <param name="stream">The stream as read.</param>
        /// <param name="changes">The changes to make; every member left <c>null</c> is unchanged.</param>
        /// <returns>The replacement body.</returns>
        public static SsfStreamInput ToInput(this SsfStream stream, SsfStreamChanges changes)
        {
            ArgumentNullException.ThrowIfNull(stream);
            ArgumentNullException.ThrowIfNull(changes);

            IReadOnlyList<SsfEventType> allowed = changes.EventsAllowed ?? stream.EventsAllowed;
            IReadOnlyList<SsfEventType>? requested = changes.EventsRequested;
            if (requested is null)
            {
                requested = stream.EventsRequested;
                if (changes.EventsAllowed is not null && requested is not null)
                {
                    var ceiling = new HashSet<SsfEventType>(changes.EventsAllowed);
                    requested = requested
                        .Where(e => e != SsfEventType.Unknown && ceiling.Contains(e))
                        .ToList();
                }
            }

            string? expected = stream.UpdatedAtAsRead
                ?? stream.UpdatedAt.ToString("O", System.Globalization.CultureInfo.InvariantCulture);
            if (changes.ExpectedUpdatedAt is not null)
            {
                expected = changes.ExpectedUpdatedAt.IsNull ? null : changes.ExpectedUpdatedAt.Value;
            }

            return new SsfStreamInput
            {
                Audience = changes.Audience ?? stream.Audience,
                AuthorizationHeader = changes.AuthorizationHeader,
                ClearAuthorizationHeader = changes.ClearAuthorizationHeader,
                DeliveryMethod = changes.DeliveryMethod ?? stream.DeliveryMethod,
                Description = Pick(changes.Description, stream.Description),
                EndpointUrl = Pick(changes.EndpointUrl, stream.EndpointUrl),
                EventsAllowed = allowed,
                EventsRequested = requested,
                ExpectedUpdatedAt = expected,
                ReceiverClientId = changes.ReceiverClientId ?? stream.ReceiverClientId,
                Status = changes.Status ?? stream.Status,
                StatusReason = Pick(changes.StatusReason, stream.StatusReason),
                SubjectFormat = changes.SubjectFormat ?? stream.SubjectFormat,
            };
        }

        private static string? Pick(JsonNullable<string>? change, string? read) =>
            change is null ? read : change.IsNull ? null : change.Value;

        /// <summary>
        /// A <see cref="ScimTargetResponse"/> as the body that replaces it with itself;
        /// <c>credential</c> absent (keeps the stored one), and <c>expected_updated_at</c> the
        /// <c>updated_at</c> it was read with, so the update is refused <c>409</c> if another
        /// administrator wrote the target in between (CONTRACT.md &#167;31.3 rule 4).
        /// </summary>
        /// <remarks>
        /// The version is the server's own string when the target came from this SDK's
        /// <c>ScimTargets</c> calls, because the server compares it for equality at nanosecond
        /// precision and <see cref="DateTimeOffset"/> keeps 100 ns. For a target built any other
        /// way it is <see cref="ScimTargetResponse.UpdatedAt"/> in the round-trip format. Set
        /// <see cref="ScimTargetInput.ExpectedUpdatedAt"/> to <c>null</c> with a
        /// <c>with</c>-expression for a last-writer-wins replacement.
        /// </remarks>
        /// <param name="target">The target as read.</param>
        /// <returns>The replacement body.</returns>
        public static ScimTargetInput ToInput(this ScimTargetResponse target)
        {
            ArgumentNullException.ThrowIfNull(target);
            return new ScimTargetInput
            {
                Auth = target.Auth,
                BaseUrl = target.BaseUrl,
                Deprovision = target.Deprovision,
                Enabled = target.Enabled,
                ExpectedUpdatedAt = target.UpdatedAtAsRead
                    ?? target.UpdatedAt.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
                Name = target.Name,
                PushGroups = target.PushGroups,
                Scope = target.Scope,
                UserNameFrom = target.UserNameFrom,
            };
        }

        /// <summary>
        /// A <see cref="DirectoryConfig"/> as the <c>directory.set</c> body that replaces it
        /// with itself; <c>bind_secret</c> absent (keeps the stored one).
        /// </summary>
        /// <param name="config">The configuration as read.</param>
        /// <returns>The replacement body.</returns>
        public static SetDirectoryConfig ToInput(this DirectoryConfig config)
        {
            ArgumentNullException.ThrowIfNull(config);
            return new SetDirectoryConfig
            {
                BaseDn = config.BaseDn,
                BindDn = config.BindDn,
                Enabled = config.Enabled,
                GroupBaseDn = config.GroupBaseDn,
                GroupFilter = config.GroupFilter,
                GroupMappings = config.GroupMappings,
                GroupMemberAttribute = config.GroupMemberAttribute,
                GroupNestingDepth = config.GroupNestingDepth,
                JitProvisioning = config.JitProvisioning,
                Kind = config.Kind,
                LinkDeletionGraceDays = config.LinkDeletionGraceDays,
                StartTls = config.StartTls,
                SyncIntervalSecs = config.SyncIntervalSecs,
                TrustAnchorsPem = config.TrustAnchorsPem,
                Url = config.Url,
                UserAttributeMap = config.UserAttributeMap,
                UserFilter = config.UserFilter,
            };
        }
    }
}

namespace Axiam.Sdk.Management.Models
{
    /// <summary>
    /// A read model that keeps a member's wire string next to its parsed value; the decoder
    /// (<c>ManagementSupport.Decode</c>) hands it the string.
    /// </summary>
    internal interface IKeepsWireVersion
    {
        /// <summary>The wire member whose string is kept.</summary>
        string WireMember { get; }

        /// <summary>This value with <paramref name="asRead"/> kept.</summary>
        /// <param name="asRead">The member's string, exactly as the server sent it.</param>
        /// <returns>A copy carrying it.</returns>
        object WithWireVersion(string asRead);
    }

    /// <summary>
    /// A read model that keeps the wire spelling of open-enumeration members next to their parsed
    /// value; the decoder (<c>ManagementSupport.Decode</c>) hands it the object it decoded from.
    /// </summary>
    internal interface IKeepsRawEnums
    {
        /// <summary>This value with the raw spellings read from <paramref name="wire"/> kept.</summary>
        /// <param name="wire">The JSON object the value was decoded from.</param>
        /// <returns>A copy carrying them.</returns>
        object WithRawEnums(System.Text.Json.JsonElement wire);
    }

    /// <content>
    /// <c>termination_action</c> and <c>service_type</c> exactly as the server sent them, so the
    /// &#167;27.6.2 item 4 refusal can quote a value this SDK decoded as <c>Unknown</c> (CONTRACT.md
    /// &#167;34.8 (c); the value is kept internally and never re-sent, &#167;36.2).
    /// </content>
    public sealed partial record NetworkReplyProfile : IKeepsRawEnums
    {
        /// <summary>
        /// The two spellings as the server sent them; empty for a profile this SDK did not decode itself. Held in one object
        /// whose equality is always true, so the record's value equality is that of its public members (C164-23).
        /// </summary>
        [System.Text.Json.Serialization.JsonIgnore]
        internal RawEnumSpellings Raw { get; init; } = new(null, null);

        /// <summary><c>termination_action</c> as the server sent it, or <c>null</c>.</summary>
        internal string? RawTerminationAction => Raw.TerminationAction;

        /// <summary><c>service_type</c> as the server sent it, or <c>null</c> when absent or not decoded by this SDK.</summary>
        internal string? RawServiceType => Raw.ServiceType;

        object IKeepsRawEnums.WithRawEnums(System.Text.Json.JsonElement wire)
        {
            static string? Read(System.Text.Json.JsonElement o, string name) =>
                o.ValueKind == System.Text.Json.JsonValueKind.Object
                && o.TryGetProperty(name, out System.Text.Json.JsonElement v)
                && v.ValueKind == System.Text.Json.JsonValueKind.String
                    ? v.GetString()
                    : null;

            return this with
            {
                Raw = new RawEnumSpellings(Read(wire, "termination_action"), Read(wire, "service_type")),
            };
        }
    }

    /// <summary>
    /// The wire spellings of <see cref="NetworkReplyProfile"/>'s open enumerations. Every instance equals every
    /// other, so holding it never changes the owning record's equality.
    /// </summary>
    /// <param name="TerminationAction">The <c>termination_action</c> string, or <c>null</c>.</param>
    /// <param name="ServiceType">The <c>service_type</c> string, or <c>null</c>.</param>
    internal sealed class RawEnumSpellings(string? TerminationAction, string? ServiceType)
    {
        /// <summary>The <c>termination_action</c> string, or <c>null</c>.</summary>
        public string? TerminationAction { get; } = TerminationAction;

        /// <summary>The <c>service_type</c> string, or <c>null</c>.</summary>
        public string? ServiceType { get; } = ServiceType;

        /// <inheritdoc />
        public override bool Equals(object? obj) => obj is RawEnumSpellings;

        /// <inheritdoc />
        public override int GetHashCode() => 0;
    }

    /// <content>
    /// <c>updated_at</c> exactly as the server sent it, for the <c>expected_updated_at</c> of
    /// the read-modify-write form (CONTRACT.md &#167;31.3 rule 4).
    /// </content>
    public sealed partial record ScimTargetResponse : IKeepsWireVersion
    {
        /// <summary>
        /// <c>updated_at</c> as the server sent it, nanoseconds and all; <c>null</c> for a
        /// target this SDK did not decode itself.
        /// </summary>
        [System.Text.Json.Serialization.JsonIgnore]
        internal string? UpdatedAtAsRead { get; init; }

        string IKeepsWireVersion.WireMember => "updated_at";

        object IKeepsWireVersion.WithWireVersion(string asRead) => this with { UpdatedAtAsRead = asRead };
    }

    /// <content>
    /// <c>updated_at</c> exactly as the server sent it, for the <c>expected_updated_at</c> of
    /// the read-modify-write form (CONTRACT.md &#167;32.2, contract 1.61).
    /// </content>
    public sealed partial record SsfStream : IKeepsWireVersion
    {
        /// <summary>
        /// <c>updated_at</c> as the server sent it, nanoseconds and all; <c>null</c> for a
        /// stream this SDK did not decode itself.
        /// </summary>
        [System.Text.Json.Serialization.JsonIgnore]
        internal string? UpdatedAtAsRead { get; init; }

        string IKeepsWireVersion.WireMember => "updated_at";

        object IKeepsWireVersion.WithWireVersion(string asRead) => this with { UpdatedAtAsRead = asRead };
    }

    /// <content>
    /// The two ways to build a valid <c>saml.parse_sp_metadata</c> body (CONTRACT.md
    /// &#167;29.2: exactly one member).
    /// </content>
    public sealed partial record ParseSamlSpMetadata
    {
        /// <summary>
        /// A request for the server to fetch the SP's metadata from <paramref name="url"/>
        /// (<c>https</c> only, through its SSRF guard).
        /// </summary>
        /// <param name="url">The metadata URL.</param>
        /// <returns>A body carrying <c>metadata_url</c> only.</returns>
        public static ParseSamlSpMetadata FromUrl(string url)
        {
            ArgumentNullException.ThrowIfNull(url);
            return new ParseSamlSpMetadata { MetadataUrl = url };
        }

        /// <summary>A request carrying the SP's metadata document itself (at most 512 KiB).</summary>
        /// <param name="xml">The metadata document.</param>
        /// <returns>A body carrying <c>metadata_xml</c> only.</returns>
        public static ParseSamlSpMetadata FromXml(string xml)
        {
            ArgumentNullException.ThrowIfNull(xml);
            return new ParseSamlSpMetadata { MetadataXml = xml };
        }
    }
}
