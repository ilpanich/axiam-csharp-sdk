using Axiam.Sdk.Core;
using Axiam.Sdk.Management.Models;

namespace Axiam.Sdk.Management;

/// <summary>
/// The CONTRACT.md &#167;27.6 declarative layer: describe the tenant you want, then
/// reconcile toward it.
/// </summary>
/// <remarks>
/// <para>
/// Two operations, and the difference between them is the whole design.
/// <see cref="PlanAsync"/> issues reads and nothing else, so it can be run against
/// production to find out what an <see cref="ApplyAsync"/> would do.
/// <see cref="ApplyAsync"/> performs the writes, stops at the first failure, and does
/// not roll back.
/// </para>
/// <para>
/// A view over the management API, not a connection: constructing one performs no I/O
/// (&#167;27.2 rule 1).
/// </para>
/// </remarks>
public sealed class ManifestApi
{
    private static readonly PageRequest PlanPage = PageRequest.Of(200);

    private readonly ManagementApi _api;

    internal ManifestApi(ManagementApi api)
    {
        _api = api;
    }

    private enum Kind
    {
        Noop,
        CreateResource, UpdateResource, CreateScope,
        CreatePermission, UpdatePermission,
        CreateRole, UpdateRole, GrantPermission, UpdateGrant,
        CreateGroup, UpdateGroup, AssignRoleToGroup, UpdateRoleOnGroup,
        CreateUser, UpdateUser, AssignRoleToUser, UpdateRoleOnUser, AddGroupMember,
        CreateServiceAccount, UpdateServiceAccount, AssignRoleToServiceAccount, UpdateRoleOnServiceAccount,
        UnassignRole,
        UpdateNetworkPolicy, CreateNetworkSegment, UpdateNetworkSegment, CreateNetworkProfile, UpdateNetworkProfile,
    }

    /// <summary>Which server API a <see cref="Kind.AssignRoleToGroup"/>-family step targets —
    /// shared plumbing for the three subject kinds a &#167;27.6.1 role binding can bind to.</summary>
    private enum SubjectKind { Group, User, ServiceAccount }

    private sealed record Step(PlannedAction Action, Kind Kind, string Key, object? Spec, string? Related);

    /// <summary>
    /// A subject's CURRENT role binding, as the &#167;27 subject-side listing
    /// (<c>RoleAssignment</c>) reports it — used to reconcile against a manifest
    /// <see cref="ManagementManifest.RoleBinding"/> by its natural key, (role, resource).
    /// </summary>
    private sealed record CurrentBinding(Guid RoleId, Guid? ResourceId, bool Inherit, IReadOnlyList<Guid>? TenantScope);

    /// <summary>The <c>Spec</c> of an <c>UpdateRoleOn*</c> step: what the manifest wants,
    /// paired with what the server currently holds (needed to unassign it, and to
    /// restore it if the assign half fails — CONTRACT.md &#167;27.6.1 item 2).</summary>
    private sealed record RebindSpec(ManagementManifest.RoleBinding Wanted, CurrentBinding Current);

    /// <summary>The <c>Spec</c> of an <c>AssignRoleTo*</c> step, with the <c>tenant_scope</c> the
    /// subject's other assignments of this role already carry.</summary>
    private sealed record AssignSpec(ManagementManifest.RoleBinding Binding, IReadOnlyList<Guid>? TenantScope);

    /// <summary>The <c>Spec</c> of an <see cref="Kind.UpdateGrant"/> step: what the manifest states and the grant held.</summary>
    private sealed record GrantUpdate(ManagementManifest.GrantSpec Wanted, ResolvedPermissionGrant Held);

    /// <summary>The <c>Spec</c> of an <see cref="Kind.UnassignRole"/> step.</summary>
    private sealed record RemoveSpec(SubjectKind Kind, Guid RoleId, Guid SubjectId, Guid? ResourceId);

    private sealed class Snapshot
    {
        internal IReadOnlyList<Resource> Resources { get; set; } = Array.Empty<Resource>();
        internal IReadOnlyList<Permission> Permissions { get; set; } = Array.Empty<Permission>();
        internal IReadOnlyList<Role> Roles { get; set; } = Array.Empty<Role>();
        internal IReadOnlyList<Group> Groups { get; set; } = Array.Empty<Group>();
        internal IReadOnlyList<UserResponse> Users { get; set; } = Array.Empty<UserResponse>();
        internal IReadOnlyList<ServiceAccountResponse> ServiceAccounts { get; set; } = Array.Empty<ServiceAccountResponse>();
        internal Dictionary<Guid, IReadOnlyList<Scope>> Scopes { get; } = new();
        internal Dictionary<Guid, IReadOnlyList<ResolvedPermissionGrant>> RoleGrants { get; } = new();
        internal Dictionary<Guid, IReadOnlyList<CurrentBinding>> GroupRoleBindings { get; } = new();
        internal Dictionary<Guid, IReadOnlyList<CurrentBinding>> UserRoleBindings { get; } = new();
        internal Dictionary<Guid, IReadOnlyList<CurrentBinding>> ServiceAccountRoleBindings { get; } = new();
        internal Dictionary<Guid, IReadOnlyList<Guid>> GroupMembers { get; } = new();

        /// <summary>The tenant's cap as read; set only when the manifest states one (&#167;27.6.2 item 3).</summary>
        internal NetworkPolicyResponse? NetworkPolicy { get; set; }
        internal IReadOnlyList<NetworkSegmentResponse> NetworkSegments { get; set; } = Array.Empty<NetworkSegmentResponse>();
        internal IReadOnlyList<NetworkReplyProfile> NetworkProfiles { get; set; } = Array.Empty<NetworkReplyProfile>();
    }

    /// <summary>
    /// A segment's id and the <c>version</c> a following profile write must send as its
    /// <c>segment_version</c>: the version as read, or &#8212; once this apply has created or replaced the
    /// segment &#8212; the version of <b>that write's response</b> (&#167;27.6.2 item 4).
    /// </summary>
    private sealed record SegmentState(Guid Id, long Version);

    /// <summary>The <c>Spec</c> of an <see cref="Kind.UpdateNetworkSegment"/> step: what the manifest states and the row read.</summary>
    private sealed record SegmentUpdate(ManagementManifest.NetworkSegmentSpec Wanted, NetworkSegmentResponse Read);

    /// <summary>The <c>Spec</c> of an <see cref="Kind.UpdateNetworkProfile"/> step.</summary>
    private sealed record ProfileUpdate(ManagementManifest.NetworkProfileSpec Wanted, NetworkReplyProfile Read);

    /// <summary>The <c>Spec</c> of an <see cref="Kind.UpdateNetworkPolicy"/> step.</summary>
    private sealed record PolicyUpdate(ManagementManifest.NetworkPolicySpec Wanted, NetworkPolicyResponse Read);

    private sealed class Resolved
    {
        internal Dictionary<string, Guid> Resources { get; } = new(StringComparer.Ordinal);
        internal Dictionary<string, Guid> Scopes { get; } = new(StringComparer.Ordinal);
        internal Dictionary<string, Guid> Permissions { get; } = new(StringComparer.Ordinal);
        internal Dictionary<string, Guid> Roles { get; } = new(StringComparer.Ordinal);
        internal Dictionary<string, Guid> Groups { get; } = new(StringComparer.Ordinal);
        internal Dictionary<string, Guid> Users { get; } = new(StringComparer.Ordinal);
        internal Dictionary<string, Guid> ServiceAccounts { get; } = new(StringComparer.Ordinal);

        /// <summary>Segment spec key to its id and current version (&#167;27.6.2 item 4).</summary>
        internal Dictionary<string, SegmentState> NetworkSegments { get; } = new(StringComparer.Ordinal);

        /// <summary>§27.5 rule 5: the one-time <c>client_secret</c> response of every
        /// service account this apply created, keyed by manifest key — read back by
        /// <see cref="ExecuteAsync"/> to attach to that step's <see cref="StepOutcome"/>.</summary>
        internal Dictionary<string, ServiceAccountCreatedResponse> CreatedServiceAccounts { get; } = new(StringComparer.Ordinal);
    }

    /// <summary>&#167;27.6.1 item 5: a grant failed after its revoke.</summary>
    private sealed class GrantLostException : NetworkError
    {
        internal string? ReasonCode { get; }

        internal GrantLostException(string message, string? reasonCode, Exception inner)
            : base(message, inner)
        {
            ReasonCode = reasonCode;
        }
    }

    /// <summary>
    /// CONTRACT.md &#167;27.6.1 item 2 (contract 1.51): thrown by <see cref="RunAsync"/>
    /// when a role-binding UPDATE's assign half fails after its unassign half already
    /// succeeded — carries whether the restore (re-assigning the previous binding)
    /// succeeded, so <see cref="ExecuteAsync"/> can attach it to the step's outcome.
    /// </summary>
    private sealed class BindingUpdateFailedException : NetworkError
    {
        internal bool RestoreSucceeded { get; }

        /// <summary>
        /// N6.3 (CONTRACT 1.52, C-12): the restore's own error, when the restore itself
        /// also failed — <c>null</c> when <see cref="RestoreSucceeded"/> is <c>true</c>.
        /// </summary>
        internal string? RestoreError { get; }

        internal BindingUpdateFailedException(string message, bool restoreSucceeded, string? restoreError = null)
            : base(message, null)
        {
            RestoreSucceeded = restoreSucceeded;
            RestoreError = restoreError;
        }
    }

    /// <summary>
    /// Reports what reconciling <paramref name="manifest"/> would change, writing nothing.
    /// </summary>
    /// <remarks>
    /// Every request this issues is a read (&#167;27.6 rule 1), and the plan is stable:
    /// running it twice against an unchanged tenant produces the same actions in the
    /// same order.
    /// </remarks>
    /// <param name="manifest">The tenant description to compare against.</param>
    /// <param name="cancellationToken">Cancels the reads.</param>
    /// <returns>The plan, including the steps that would change nothing.</returns>
    public async Task<ManagementPlan> PlanAsync(
        ManagementManifest manifest, CancellationToken cancellationToken = default)
    {
        ManifestValidation.Validate(manifest);
        SemaphoreSlim gate = _api.ManifestGate;
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using Auth.SessionPin? pin = Auth.SessionPin.Open(); // one session from the first request to the last
            Snapshot snapshot = await ReadAsync(manifest, cancellationToken).ConfigureAwait(false);
            RequireUnambiguousServiceAccountNames(manifest, snapshot);
            List<Step> steps = Derive(manifest, snapshot, new Resolved());
            return new ManagementPlan(steps.Select(s => s.Action).ToList());
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>
    /// Reconciles the tenant toward <paramref name="manifest"/>.
    /// </summary>
    /// <remarks>
    /// Stops at the first failure and does <b>not</b> roll back (&#167;27.6 rule 7):
    /// everything before the failure stands, and everything after it is reported as
    /// <see cref="ApplyStatus.NotAttempted"/>.
    /// <para>
    /// A cancelled call restores a role binding it was in the middle of replacing. Closing the client,
    /// signing out or signing in as somebody else ends that too, and what is left of it is refused
    /// locally: wait for this call before you close or sign out.
    /// </para>
    /// <para>
    /// <see cref="PlanAsync"/> and <see cref="ApplyAsync"/> of one client run one at a time: a call waits
    /// for the running one, and its token cancels the wait. Another client or process is not held back.
    /// </para>
    /// </remarks>
    /// <param name="manifest">The tenant description to converge on.</param>
    /// <param name="cancellationToken">Cancels the reconciliation.</param>
    /// <returns>What every step did.</returns>
    public async Task<ApplyReport> ApplyAsync(
        ManagementManifest manifest, CancellationToken cancellationToken = default)
    {
        ManifestValidation.Validate(manifest);
        // Held over the reads too: a plan made while another run is between an unassign and its assign
        // would create the binding anew, without its tenant_scope.
        SemaphoreSlim gate = _api.ManifestGate;
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using Auth.SessionPin? pin = Auth.SessionPin.Open(); // one session from the first request to the last
            var resolved = new Resolved();
            Snapshot snapshot = await ReadAsync(manifest, cancellationToken).ConfigureAwait(false);
            RequireUnambiguousServiceAccountNames(manifest, snapshot);
            List<Step> steps = Derive(manifest, snapshot, resolved);
            RequirePasswords(steps);
            return await ExecuteAsync(steps, resolved, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task<Snapshot> ReadAsync(ManagementManifest manifest, CancellationToken token)
    {
        var snapshot = new Snapshot
        {
            Resources = await _api.Resources.ListAllAsync(start: PlanPage, cancellationToken: token).ConfigureAwait(false),
            Permissions = await _api.Permissions.ListAllAsync(start: PlanPage, cancellationToken: token).ConfigureAwait(false),
            Roles = await _api.Roles.ListAllAsync(start: PlanPage, cancellationToken: token).ConfigureAwait(false),
            Groups = await _api.Groups.ListAllAsync(start: PlanPage, cancellationToken: token).ConfigureAwait(false),
            Users = await _api.Users.ListAllAsync(start: PlanPage, cancellationToken: token).ConfigureAwait(false),
            // Read only when the manifest names a service account, so a manifest without
            // one makes no new request (§27.6.1 item 3).
            ServiceAccounts = manifest.ServiceAccounts.Count > 0
                ? await _api.ServiceAccounts.ListAllAsync(start: PlanPage, cancellationToken: token).ConfigureAwait(false)
                : Array.Empty<ServiceAccountResponse>(),
        };

        // Only the resources, roles and groups the manifest could match: a tenant with a
        // thousand resources should not cost a thousand scope reads to plan five.
        var wantedResources = manifest.Resources.Select(r => r.Name).ToHashSet(StringComparer.Ordinal);
        foreach (Resource resource in snapshot.Resources.Where(r => wantedResources.Contains(r.Name)))
        {
            snapshot.Scopes[resource.Id] =
                await _api.Scopes.ListAsync(resource.Id, token).ConfigureAwait(false);
        }

        var wantedRoles = manifest.Roles.Select(r => r.Name).ToHashSet(StringComparer.Ordinal);
        foreach (Role role in snapshot.Roles.Where(r => wantedRoles.Contains(r.Name)))
        {
            snapshot.RoleGrants[role.Id] =
                await _api.Roles.ListPermissionsAsync(role.Id, token).ConfigureAwait(false);
        }

        var wantedGroups = manifest.Groups.Select(g => g.Name).ToHashSet(StringComparer.Ordinal);
        // Only a group whose manifest spec actually STATES roles costs a role-binding
        // read — a manifest section that never mentions roles for a subject makes no new
        // request for them, the same "only what could match" discipline the resource/
        // role/group reads above already apply.
        var groupsWithRoles = manifest.Groups.Where(g => (g.Roles?.Count ?? 0) > 0)
            .Select(g => g.Name).ToHashSet(StringComparer.Ordinal);
        foreach (Group group in snapshot.Groups.Where(g => wantedGroups.Contains(g.Name)))
        {
            snapshot.GroupMembers[group.Id] = (await _api.Groups
                .ListMembersAllAsync(group.Id, start: PlanPage, cancellationToken: token)
                .ConfigureAwait(false)).Select(u => u.Id).ToList();
            if (groupsWithRoles.Contains(group.Name))
            {
                snapshot.GroupRoleBindings[group.Id] = ToCurrentBindings(
                    await _api.Groups.ListRolesAsync(group.Id, token).ConfigureAwait(false));
            }
        }

        var wantedUsers = manifest.Users.Select(u => u.Username).ToHashSet(StringComparer.Ordinal);
        var usersWithRoles = manifest.Users.Where(u => (u.Roles?.Count ?? 0) > 0)
            .Select(u => u.Username).ToHashSet(StringComparer.Ordinal);
        foreach (UserResponse user in snapshot.Users.Where(u => wantedUsers.Contains(u.Username)))
        {
            if (usersWithRoles.Contains(user.Username))
            {
                // §27.16 (a): `list_roles` now also lists the roles a user inherits from a
                // group. Only the user's OWN assignments are theirs to reconcile; a group's
                // role is the group's binding, and treating it as a direct one would plan
                // an unbind of something this user never held.
                snapshot.UserRoleBindings[user.Id] = ToCurrentBindings(
                    (await _api.Users.ListRolesAsync(user.Id, token).ConfigureAwait(false))
                        .Where(a => a.Source == UserRoleSource.Direct)
                        .ToList());
            }
        }

        // §27.6.2 item 3: GETs only, and only for what the manifest states, so a manifest
        // without a `network` section plans exactly as it did before 1.62. Each list is walked to
        // exhaustion (§27.4 rule 4); a profile is matched to its segment by `segment_id`.
        if (manifest.NetworkPolicy is not null)
        {
            snapshot.NetworkPolicy = await _api.Network.GetPolicyAsync(token).ConfigureAwait(false);
        }

        if (manifest.NetworkSegments.Count > 0 || manifest.NetworkProfiles.Count > 0)
        {
            snapshot.NetworkSegments = await _api.Network
                .ListSegmentsAllAsync(start: PlanPage, cancellationToken: token).ConfigureAwait(false);
        }

        if (manifest.NetworkProfiles.Count > 0)
        {
            snapshot.NetworkProfiles = await _api.Network
                .ListProfilesAllAsync(start: PlanPage, cancellationToken: token).ConfigureAwait(false);
        }

        var wantedServiceAccounts = manifest.ServiceAccounts.Select(a => a.Name).ToHashSet(StringComparer.Ordinal);
        var serviceAccountsWithRoles = manifest.ServiceAccounts.Where(a => (a.Roles?.Count ?? 0) > 0)
            .Select(a => a.Name).ToHashSet(StringComparer.Ordinal);
        foreach (ServiceAccountResponse account in snapshot.ServiceAccounts.Where(a => wantedServiceAccounts.Contains(a.Name)))
        {
            if (serviceAccountsWithRoles.Contains(account.Name))
            {
                snapshot.ServiceAccountRoleBindings[account.Id] = ToCurrentBindings(
                    await _api.ServiceAccounts.ListRolesAsync(account.Id, token).ConfigureAwait(false));
            }
        }

        return snapshot;
    }

    private static List<CurrentBinding> ToCurrentBindings(IReadOnlyList<RoleAssignment> assignments) =>
        assignments.Select(a => new CurrentBinding(a.Role.Id, a.ResourceId, a.Inherit, a.TenantScope)).ToList();

    private static List<CurrentBinding> ToCurrentBindings(IReadOnlyList<UserRoleAssignment> assignments) =>
        assignments.Select(a => new CurrentBinding(a.Role.Id, a.ResourceId, a.Inherit, a.TenantScope)).ToList();

    /// <summary>
    /// §27.6.1 item 3: a stated service-account name matching more than one EXISTING
    /// account fails PlanAsync/ApplyAsync before any write — picking one would reconcile
    /// an arbitrary account, since the server does not keep names unique.
    /// </summary>
    private static void RequireUnambiguousServiceAccountNames(ManagementManifest manifest, Snapshot snapshot)
    {
        var ambiguous = manifest.ServiceAccounts
            .Select(a => a.Name)
            .Distinct(StringComparer.Ordinal)
            .Where(name => snapshot.ServiceAccounts.Count(a => a.Name == name) > 1)
            .ToList();
        if (ambiguous.Count > 0)
        {
            throw NetworkError.FromMessage(
                "this manifest cannot be reconciled:\n  - " + string.Join("\n  - ", ambiguous.Select(
                    name => $"service account name '{name}' matches more than one existing account; " +
                            "the server does not enforce names unique, so reconciling by name would pick one arbitrarily")) +
                "\n\nNothing was sent: §27.6 rule 1 refuses a manifest before the first request " +
                "rather than part-way through an apply.");
        }
    }

    private static PermissionEffect ToEffect(string effect) =>
        effect == "deny" ? PermissionEffect.Deny : PermissionEffect.Allow;

    /// <summary>
    /// &#167;27.6.1 item 5: what the manifest states and the held grant does not have, as text; empty
    /// when they agree. An omitted member is silent; the scopes compare as a set.
    /// </summary>
    private static string GrantDrift(
        ManagementManifest.GrantSpec wanted, ResolvedPermissionGrant held, Resolved res)
    {
        var differences = new List<string>();
        if (wanted.Effect is { } effect && held.Effect != ToEffect(effect))
        {
            differences.Add($"effect {held.Effect.ToString().ToLowerInvariant()} -> {effect}");
        }

        if (wanted.Scopes is { } keys)
        {
            // A scope this apply still has to create cannot be held yet.
            bool same = keys.All(res.Scopes.ContainsKey) &&
                        held.ScopeIds.ToHashSet().SetEquals(keys.Select(k => res.Scopes[k]));
            if (!same)
            {
                differences.Add($"scopes [{string.Join(", ", held.ScopeIds)}] -> [{string.Join(", ", keys)}]");
            }
        }

        return string.Join("; ", differences);
    }

    private static List<Step> Derive(ManagementManifest m, Snapshot snap, Resolved res)
    {
        var outSteps = new List<Step>();
        Dictionary<string, ManagementManifest.ResourceSpec> specs = m.Resources
            .GroupBy(r => r.Key, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);

        foreach (string key in ManifestValidation.TopologicalOrder(m))
        {
            ManagementManifest.ResourceSpec spec = specs[key];
            bool parentPending = spec.Parent is not null && !res.Resources.ContainsKey(spec.Parent);
            Guid? parentId = spec.Parent is { } p && res.Resources.TryGetValue(p, out Guid pid)
                ? pid
                : null;
            // A child whose parent is itself pending cannot already exist, so matching it
            // against a root of the same name would be wrong.
            List<Resource> matches = parentPending
                ? []
                : snap.Resources.Where(r => r.Name == spec.Name && r.ParentId == parentId).ToList();
            if (matches.Count > 1)
            {
                throw NetworkError.FromMessage(
                    $"this manifest cannot be reconciled: resource '{key}' matches {matches.Count} existing resources named "
                    + $"'{spec.Name}' {(spec.Parent is null ? "at the top level" : $"under '{spec.Parent}'")}; reconciling by "
                    + "name would pick one arbitrarily. Nothing was written.");
            }

            Resource? existing = matches.FirstOrDefault();
            string summary = $"resource '{spec.Name}' ({spec.ResourceType})";
            if (existing is not null)
            {
                res.Resources[key] = existing.Id;
                // §27.6.1 item 1: JSON value equality of the WHOLE object, never a
                // key-by-key merge — and only when the manifest STATES metadata at all
                // (rule 3's silence-means-unstated). A stated {} matches what the server
                // returns for none (an empty object, never absent, per the model).
                bool metadataDrifted = spec.Metadata is { } wanted
                    && !JsonElementDeepEquals(wanted, existing.Metadata);
                bool drifted = existing.ResourceType != spec.ResourceType || metadataDrifted;
                outSteps.Add(MakeStep(
                    drifted ? PlanChange.Update : PlanChange.NoChange, PlanTarget.Resource, key,
                    summary, drifted ? Kind.UpdateResource : Kind.Noop, spec, null));
            }
            else
            {
                outSteps.Add(MakeStep(PlanChange.Create, PlanTarget.Resource, key, summary,
                    Kind.CreateResource, spec, null));
            }
        }

        foreach (ManagementManifest.ResourceSpec spec in m.Resources)
        {
            IReadOnlyList<Scope> current =
                res.Resources.TryGetValue(spec.Key, out Guid rid) &&
                snap.Scopes.TryGetValue(rid, out IReadOnlyList<Scope>? found)
                    ? found
                    : Array.Empty<Scope>();
            foreach (ManagementManifest.ScopeSpec scope in
                     spec.Scopes ?? Array.Empty<ManagementManifest.ScopeSpec>())
            {
                string summary = $"scope '{scope.Name}' under resource '{spec.Name}'";
                Scope? match = current.FirstOrDefault(s => s.Name == scope.Name);
                if (match is not null)
                {
                    res.Scopes[scope.Key] = match.Id;
                    outSteps.Add(MakeStep(PlanChange.NoChange, PlanTarget.Scope, scope.Key,
                        summary, Kind.Noop, scope, spec.Key));
                }
                else
                {
                    outSteps.Add(MakeStep(PlanChange.Create, PlanTarget.Scope, scope.Key,
                        summary, Kind.CreateScope, scope, spec.Key));
                }
            }
        }

        foreach (ManagementManifest.PermissionSpec spec in m.Permissions)
        {
            string summary = $"permission '{spec.Action}'";
            Permission? found = snap.Permissions.FirstOrDefault(p => p.Action == spec.Action);
            if (found is not null)
            {
                res.Permissions[spec.Key] = found.Id;
                bool drifted = found.Description != spec.Description;
                outSteps.Add(MakeStep(
                    drifted ? PlanChange.Update : PlanChange.NoChange, PlanTarget.Permission,
                    spec.Key, summary, drifted ? Kind.UpdatePermission : Kind.Noop, spec, null));
            }
            else
            {
                outSteps.Add(MakeStep(PlanChange.Create, PlanTarget.Permission, spec.Key, summary,
                    Kind.CreatePermission, spec, null));
            }
        }

        foreach (ManagementManifest.RoleSpec spec in m.Roles)
        {
            string summary = $"role '{spec.Name}'";
            Role? found = snap.Roles.FirstOrDefault(r => r.Name == spec.Name);
            if (found is not null)
            {
                res.Roles[spec.Key] = found.Id;
                bool drifted = found.Description != spec.Description || found.IsGlobal != spec.Global;
                outSteps.Add(MakeStep(
                    drifted ? PlanChange.Update : PlanChange.NoChange, PlanTarget.Role, spec.Key,
                    summary, drifted ? Kind.UpdateRole : Kind.Noop, spec, null));
            }
            else
            {
                outSteps.Add(MakeStep(PlanChange.Create, PlanTarget.Role, spec.Key, summary,
                    Kind.CreateRole, spec, null));
            }
        }

        foreach (ManagementManifest.RoleSpec role in m.Roles)
        {
            IReadOnlyList<ResolvedPermissionGrant> granted =
                res.Roles.TryGetValue(role.Key, out Guid roleId) &&
                snap.RoleGrants.TryGetValue(roleId, out IReadOnlyList<ResolvedPermissionGrant>? g)
                    ? g
                    : Array.Empty<ResolvedPermissionGrant>();
            foreach (ManagementManifest.GrantSpec grant in
                     role.Grants ?? Array.Empty<ManagementManifest.GrantSpec>())
            {
                string summary = $"grant '{grant.Permission}' to role '{role.Name}'";
                ResolvedPermissionGrant? held = res.Permissions.TryGetValue(grant.Permission, out Guid permissionId)
                    ? granted.FirstOrDefault(h => h.Permission.Id == permissionId)
                    : null;
                if (held is null)
                {
                    outSteps.Add(MakeStep(PlanChange.Create, PlanTarget.RoleGrant, role.Key, summary,
                        Kind.GrantPermission, grant, role.Key));
                    continue;
                }

                string drift = GrantDrift(grant, held, res);
                outSteps.Add(drift.Length == 0
                    ? MakeStep(PlanChange.NoChange, PlanTarget.RoleGrant, role.Key, summary, Kind.Noop, grant, role.Key)
                    : MakeStep(PlanChange.Update, PlanTarget.RoleGrant, role.Key, summary + ": " + drift,
                        Kind.UpdateGrant, new GrantUpdate(grant, held), role.Key));
            }
        }

        foreach (ManagementManifest.GroupSpec spec in m.Groups)
        {
            string summary = $"group '{spec.Name}'";
            Group? found = snap.Groups.FirstOrDefault(g => g.Name == spec.Name);
            if (found is not null)
            {
                res.Groups[spec.Key] = found.Id;
                bool drifted = found.Description != spec.Description;
                outSteps.Add(MakeStep(
                    drifted ? PlanChange.Update : PlanChange.NoChange, PlanTarget.Group, spec.Key,
                    summary, drifted ? Kind.UpdateGroup : Kind.Noop, spec, null));
            }
            else
            {
                outSteps.Add(MakeStep(PlanChange.Create, PlanTarget.Group, spec.Key, summary,
                    Kind.CreateGroup, spec, null));
            }
        }

        foreach (ManagementManifest.GroupSpec group in m.Groups)
        {
            IReadOnlyList<CurrentBinding> current =
                res.Groups.TryGetValue(group.Key, out Guid groupId) &&
                snap.GroupRoleBindings.TryGetValue(groupId, out IReadOnlyList<CurrentBinding>? found)
                    ? found
                    : Array.Empty<CurrentBinding>();
            DeriveRoleBindingSteps(
                outSteps, group.Roles, group.Key, $"group '{group.Name}'", SubjectKind.Group, groupId, current, res,
                PlanTarget.GroupRole, Kind.AssignRoleToGroup, Kind.UpdateRoleOnGroup);
        }

        foreach (ManagementManifest.UserSpec spec in m.Users)
        {
            string summary = $"user '{spec.Username}'";
            UserResponse? found = snap.Users.FirstOrDefault(u => u.Username == spec.Username);
            if (found is not null)
            {
                res.Users[spec.Key] = found.Id;
                bool drifted = found.Email != spec.Email;
                outSteps.Add(MakeStep(
                    drifted ? PlanChange.Update : PlanChange.NoChange, PlanTarget.User, spec.Key,
                    summary, drifted ? Kind.UpdateUser : Kind.Noop, spec, null));
            }
            else
            {
                outSteps.Add(MakeStep(PlanChange.Create, PlanTarget.User, spec.Key, summary,
                    Kind.CreateUser, spec, null));
            }
        }

        foreach (ManagementManifest.UserSpec user in m.Users)
        {
            IReadOnlyList<CurrentBinding> current =
                res.Users.TryGetValue(user.Key, out Guid userId) &&
                snap.UserRoleBindings.TryGetValue(userId, out IReadOnlyList<CurrentBinding>? found)
                    ? found
                    : Array.Empty<CurrentBinding>();
            DeriveRoleBindingSteps(
                outSteps, user.Roles, user.Key, $"user '{user.Username}'", SubjectKind.User, userId, current, res,
                PlanTarget.UserRole, Kind.AssignRoleToUser, Kind.UpdateRoleOnUser);
        }

        foreach (ManagementManifest.UserSpec user in m.Users)
        {
            foreach (string groupKey in user.Groups ?? Array.Empty<string>())
            {
                string summary = $"user '{user.Username}' in group '{groupKey}'";
                bool already = res.Groups.TryGetValue(groupKey, out Guid groupId) &&
                               res.Users.TryGetValue(user.Key, out Guid userId) &&
                               snap.GroupMembers.TryGetValue(groupId, out IReadOnlyList<Guid>? held) &&
                               held.Contains(userId);
                outSteps.Add(MakeStep(
                    already ? PlanChange.NoChange : PlanChange.Create, PlanTarget.GroupMember,
                    user.Key, summary, already ? Kind.Noop : Kind.AddGroupMember,
                    groupKey, user.Key));
            }
        }

        // §27.6 rule 5 / §27.6.1 item 3: service accounts and their role bindings are
        // ordered LAST — after every other namespace, including users.
        foreach (ManagementManifest.ServiceAccountSpec spec in m.ServiceAccounts)
        {
            string summary = $"service account '{spec.Name}'";
            ServiceAccountResponse? found = snap.ServiceAccounts.FirstOrDefault(a => a.Name == spec.Name);
            if (found is not null)
            {
                res.ServiceAccounts[spec.Key] = found.Id;
                // §27.6.1 item 3: description is the only field Update reconciles;
                // status is not a manifest field in contract 1.51.
                bool drifted = spec.Description is { } wanted && wanted != (found.Description ?? string.Empty);
                outSteps.Add(MakeStep(
                    drifted ? PlanChange.Update : PlanChange.NoChange, PlanTarget.ServiceAccount, spec.Key,
                    summary, drifted ? Kind.UpdateServiceAccount : Kind.Noop, spec, null));
            }
            else
            {
                outSteps.Add(MakeStep(PlanChange.Create, PlanTarget.ServiceAccount, spec.Key, summary,
                    Kind.CreateServiceAccount, spec, null));
            }
        }

        foreach (ManagementManifest.ServiceAccountSpec spec in m.ServiceAccounts)
        {
            IReadOnlyList<CurrentBinding> current =
                res.ServiceAccounts.TryGetValue(spec.Key, out Guid accountId) &&
                snap.ServiceAccountRoleBindings.TryGetValue(accountId, out IReadOnlyList<CurrentBinding>? found)
                    ? found
                    : Array.Empty<CurrentBinding>();
            DeriveRoleBindingSteps(
                outSteps, spec.Roles, spec.Key, $"service account '{spec.Name}'", SubjectKind.ServiceAccount, accountId, current, res,
                PlanTarget.ServiceAccountRole, Kind.AssignRoleToServiceAccount, Kind.UpdateRoleOnServiceAccount);
        }

        DeriveNetwork(m, snap, res, outSteps);
        return outSteps;
    }

    /// <summary>
    /// CONTRACT.md &#167;27.6.2 (contract 1.62): the <c>network</c> namespace, appended after everything
    /// &#167;27.6 rule 5 orders &#8212; the policy, then the segments, then the profiles in their segments'
    /// order &#8212; so that a manifest without a <c>network</c> section plans exactly as before. Every
    /// member is judged <b>on the read</b>: a profile read is the effective one, and
    /// <c>filter_ids</c> is compared as a set.
    /// </summary>
    private static void DeriveNetwork(ManagementManifest m, Snapshot snap, Resolved res, List<Step> outSteps)
    {
        if (m.NetworkPolicy is { } policy && snap.NetworkPolicy is { } policyRead)
        {
            // The policy always exists (the default, version 0), so it is never Create.
            bool drifted = policyRead.SessionTimeoutMaxSecs != policy.SessionTimeoutMaxSecs;
            outSteps.Add(MakeStep(
                drifted ? PlanChange.Update : PlanChange.NoChange, PlanTarget.NetworkPolicy, "network.policy",
                "network policy (the Session-Timeout cap)",
                drifted ? Kind.UpdateNetworkPolicy : Kind.Noop, new PolicyUpdate(policy, policyRead), null));
        }

        foreach (ManagementManifest.NetworkSegmentSpec spec in m.NetworkSegments)
        {
            string summary = $"network segment '{SegmentLabel(spec)}'";
            NetworkSegmentResponse? read = snap.NetworkSegments.FirstOrDefault(
                r => r.SiteKey == spec.Site && r.Kind == spec.Kind && r.Name == spec.Name);
            if (read is null)
            {
                outSteps.Add(MakeStep(PlanChange.Create, PlanTarget.NetworkSegment, spec.Key, summary,
                    Kind.CreateNetworkSegment, spec, null));
                continue;
            }

            res.NetworkSegments[spec.Key] = new SegmentState(read.Id, read.Version);
            bool segmentDrifted = SegmentDrifted(spec, read);
            outSteps.Add(MakeStep(
                segmentDrifted ? PlanChange.Update : PlanChange.NoChange, PlanTarget.NetworkSegment, spec.Key,
                summary, segmentDrifted ? Kind.UpdateNetworkSegment : Kind.Noop,
                new SegmentUpdate(spec, read), null));
        }

        // Within the profiles the order is the segments' (rule 8: a stable plan).
        foreach (ManagementManifest.NetworkSegmentSpec segment in m.NetworkSegments)
        {
            ManagementManifest.NetworkProfileSpec? spec =
                m.NetworkProfiles.FirstOrDefault(p => p.Segment == segment.Key);
            if (spec is null)
            {
                continue;
            }

            string summary = $"network profile of segment '{SegmentLabel(segment)}'";
            NetworkReplyProfile? read =
                res.NetworkSegments.TryGetValue(segment.Key, out SegmentState? state)
                    ? snap.NetworkProfiles.FirstOrDefault(p => p.SegmentId == state.Id)
                    : null; // a segment that does not exist yet cannot have a profile
            if (read is null)
            {
                outSteps.Add(MakeStep(PlanChange.Create, PlanTarget.NetworkProfile, segment.Key, summary,
                    Kind.CreateNetworkProfile, spec, null));
                continue;
            }

            bool profileDrifted = ProfileDrifted(spec, read);
            if (profileDrifted)
            {
                RequireNoUnknownCarried(spec, read, segment);
            }

            outSteps.Add(MakeStep(
                profileDrifted ? PlanChange.Update : PlanChange.NoChange, PlanTarget.NetworkProfile, segment.Key,
                summary, profileDrifted ? Kind.UpdateNetworkProfile : Kind.Noop,
                new ProfileUpdate(spec, read), null));
        }
    }

    /// <summary>
    /// CONTRACT.md &#167;27.6.2 item 4 (contract 1.62; C162-06): an <c>Update</c> carries the read's members the
    /// manifest does not state, and a <c>termination_action</c> or <c>service_type</c> this SDK decoded as
    /// <c>Unknown</c> is never re-sent (&#167;36.2). Leaving it out would make the server write its default over
    /// a value nobody stated, so <c>plan</c> refuses, before any write, unless the manifest states the member.
    /// </summary>
    internal static void RequireNoUnknownCarried(
        ManagementManifest.NetworkProfileSpec spec, NetworkReplyProfile read, ManagementManifest.NetworkSegmentSpec segment)
    {
        var unknown = new List<(string Member, string Value)>();
        if (spec.TerminationAction is null && read.TerminationAction == RadiusTerminationAction.Unknown)
        {
            unknown.Add(("termination_action", QuoteRaw(read.RawTerminationAction)));
        }

        if (spec.ServiceType is null && read.ServiceType == RadiusServiceType.Unknown)
        {
            unknown.Add(("service_type", QuoteRaw(read.RawServiceType)));
        }

        if (unknown.Count > 0)
        {
            string label = SegmentLabel(segment);
            // CONTRACT.md §27.6.2 item 4 (contract 1.64 (c), C163-07): the refusal is a ValidationError
            // naming the member; the value is quoted where this SDK kept it, else said to be unknown.
            throw new ValidationError(
                "this manifest cannot be reconciled:\n  - " + string.Join("\n  - ", unknown.Select(
                    u => $"network profile of segment '{label}' has a {u.Member} {u.Value}; updating it " +
                         "without stating the member would make the server write its default over it. " +
                         "State the member in the manifest to replace it")) +
                "\n\nNothing was written: §27.6.2 item 4 refuses it at plan.",
                unknown.Select(u => new FieldError(
                    u.Member, $"network profile of segment '{label}': {u.Member} {u.Value}")).ToList());
        }
    }

    /// <summary>The value as the refusal words it: quoted when kept, "this SDK does not know" otherwise.</summary>
    private static string QuoteRaw(string? raw)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return "this SDK does not know (decoded as Unknown; the value is unknown)";
        }

        // Server data in a diagnostic (C164-21): capped, and a control character cannot reach a log line.
        string shown = raw.Length > 64 ? raw[..64] + "…" : raw;
        shown = string.Concat(shown.Select(c => char.IsControl(c) ? '?' : c));
        return $"of \"{shown}\", which this SDK does not know (decoded as Unknown)";
    }

    private static string SegmentLabel(ManagementManifest.NetworkSegmentSpec spec) =>
        $"{spec.Site}/{WireName(spec.Kind)}/{spec.Name}";

    /// <summary>The wire spelling of a segment kind (&#167;27.6.2 item 1): no <c>zones</c>.</summary>
    private static string WireName(NetworkSegmentKind kind) => kind switch
    {
        NetworkSegmentKind.Access => "access",
        NetworkSegmentKind.Quarantine => "quarantine",
        _ => kind.ToString(),
    };

    /// <summary>
    /// A stated member differs from the read (&#167;27.6.2 item 3): the site, kind and name are the key and
    /// never drift; <c>filter_ids</c> is a set; an unstated member is silent (&#167;27.6 rule 3).
    /// </summary>
    private static bool SegmentDrifted(ManagementManifest.NetworkSegmentSpec spec, NetworkSegmentResponse read) =>
        read.VlanId != spec.VlanId
        || (spec.Rank is { } rank && Differs(rank, read.Rank))
        || (spec.FilterIds is { } ids && !ids.ToHashSet(StringComparer.Ordinal).SetEquals(read.FilterIds))
        || (spec.Enabled is { } enabled && enabled != read.Enabled);

    /// <summary>
    /// A stated member differs from the <b>effective</b> profile as read (&#167;27.6.2 item 3): the
    /// timeout is compared with the value lowered to the cap, so a stated value above the cap differs.
    /// </summary>
    private static bool ProfileDrifted(ManagementManifest.NetworkProfileSpec spec, NetworkReplyProfile read) =>
        read.SessionTimeoutSecs != spec.SessionTimeoutSecs
        || (spec.TerminationAction is { } action && read.TerminationAction != action)
        || (spec.IdleTimeoutSecs is { } idle && Differs(idle, read.IdleTimeoutSecs))
        || (spec.FilterId is { } filter && Differs(filter, read.FilterId))
        || (spec.ServiceType is { } service && Differs(service, read.ServiceType));

    /// <summary>
    /// Whether a stated tri-state member differs from the read: a stated <see cref="JsonNullable{T}.Null"/>
    /// says "none" and matches only a read that is null.
    /// </summary>
    private static bool Differs<T>(JsonNullable<T> stated, object? read) =>
        stated.IsNull ? read is not null : !Equals(read, stated.Value);

    private static Step MakeStep(
        PlanChange change, PlanTarget target, string key, string summary,
        Kind kind, object? spec, string? related)
        => new(new PlannedAction(change, target, key, summary), kind, key, spec, related);

    /// <summary>
    /// CONTRACT.md &#167;27.6.1 (contract 1.75): reconciles one subject's role bindings — group, user
    /// or service account alike. The key is (subject, role, resource): the manifest states the whole
    /// set of a role it names for a subject, so an assignment of that role it does not list is
    /// removed, and a role it does not name is left alone. Per role the order is additions, changes
    /// (unassign then assign on the same scope — there is no update endpoint), then removals, so a
    /// move never leaves the subject without the role.
    /// </summary>
    private static void DeriveRoleBindingSteps(
        List<Step> outSteps,
        IReadOnlyList<ManagementManifest.RoleBinding>? bindings,
        string subjectKey,
        string subjectLabel,
        SubjectKind subjectKind,
        Guid subjectId,
        IReadOnlyList<CurrentBinding> current,
        Resolved res,
        PlanTarget target,
        Kind assignKind,
        Kind updateKind)
    {
        // Grouped by the SERVER role, so two keys naming one role cannot plan each other away.
        foreach (var role in (bindings ?? Array.Empty<ManagementManifest.RoleBinding>())
                 .GroupBy(b => res.Roles.TryGetValue(b.Role, out Guid id) ? id.ToString() : b.Role, StringComparer.Ordinal))
        {
            string roleKey = role.First().Role;
            Guid? roleId = res.Roles.TryGetValue(roleKey, out Guid known) ? known : null;
            List<CurrentBinding> held = current.Where(c => c.RoleId == roleId).ToList();
            var keep = new HashSet<CurrentBinding>(ReferenceEqualityComparer.Instance);
            var unchanged = new List<ManagementManifest.RoleBinding>();
            var added = new List<ManagementManifest.RoleBinding>();
            var changed = new List<RebindSpec>();

            foreach (ManagementManifest.RoleBinding binding in role)
            {
                // A resource still to be created has no id yet, so nothing held can be on it.
                Guid resourceId = Guid.Empty;
                bool pending = binding.Resource is { } key && !res.Resources.TryGetValue(key, out resourceId);
                Guid? wanted = binding.Resource is null ? null : resourceId;
                CurrentBinding? match = pending ? null : held.FirstOrDefault(c => c.ResourceId == wanted);
                if (match is null)
                {
                    added.Add(binding);
                    continue;
                }

                keep.Add(match);
                if (match.Inherit == binding.Inherit)
                {
                    unchanged.Add(binding);
                }
                else
                {
                    changed.Add(new RebindSpec(binding, match));
                }
            }

            // A new assignment of a role already held keeps that role's tenant_scope; leaving it out
            // would widen an organization-level account to every tenant.
            // An assignment held with an empty tenant_scope cannot be carried to a new one: left out it
            // would reach every tenant, and an empty list is refused (CONTRACT.md §5.2.3 rule 1).
            if ((added.Count > 0 && held.Any(c => c.TenantScope is { Count: 0 })) ||
                changed.Any(r => r.Current.TenantScope is { Count: 0 }))
            {
                throw NetworkError.FromMessage(
                    $"this manifest cannot be reconciled:\n  - {subjectLabel} holds role '{roleKey}' with an empty " +
                    "tenant_scope, which cannot be carried to a new assignment; remove or replace that assignment " +
                    "first (CONTRACT.md §5.2.3).\n\nNothing was sent.");
            }

            IReadOnlyList<Guid>? tenantScope = held.FirstOrDefault()?.TenantScope;
            if (added.Count > 0 && held.Any(c => !SameTenants(c.TenantScope, tenantScope)))
            {
                throw NetworkError.FromMessage(
                    $"this manifest cannot be reconciled:\n  - {subjectLabel} holds role '{roleKey}' with different " +
                    "tenant_scope values on different resources, so a new assignment of it has no tenant_scope " +
                    "to carry; make them agree first (CONTRACT.md §27.6.1).\n\nNothing was sent.");
            }

            void Add(PlanChange change, string summary, Kind kind, object spec) =>
                outSteps.Add(MakeStep(change, target, subjectKey, summary, kind, spec, subjectKey));

            string Summary(string? resource, bool inherit, IReadOnlyList<Guid>? tenants = null) =>
                $"role '{roleKey}' on {subjectLabel}" +
                (resource is null ? string.Empty : $" at resource '{resource}'") +
                (inherit ? string.Empty : ", inherit: false") +
                (tenants is null ? string.Empty : $", tenant_scope: [{string.Join(", ", tenants)}]");

            foreach (ManagementManifest.RoleBinding binding in unchanged)
            {
                Add(PlanChange.NoChange, Summary(binding.Resource, binding.Inherit), Kind.Noop, binding);
            }

            foreach (ManagementManifest.RoleBinding binding in added)
            {
                Add(PlanChange.Create, Summary(binding.Resource, binding.Inherit, tenantScope), assignKind,
                    new AssignSpec(binding, tenantScope));
            }

            foreach (RebindSpec rebind in changed)
            {
                Add(PlanChange.Update, Summary(rebind.Wanted.Resource, rebind.Wanted.Inherit), updateKind, rebind);
            }

            // Tenant-wide first, then by resource id.
            foreach (CurrentBinding gone in held.Where(c => !keep.Contains(c))
                     .OrderBy(c => c.ResourceId?.ToString() ?? string.Empty, StringComparer.Ordinal))
            {
                string? resource = gone.ResourceId is { } id
                    ? res.Resources.FirstOrDefault(r => r.Value == id).Key ?? id.ToString()
                    : null;
                Add(PlanChange.Remove, Summary(resource, gone.Inherit), Kind.UnassignRole,
                    new RemoveSpec(subjectKind, gone.RoleId, subjectId, gone.ResourceId));
            }
        }
    }

    /// <summary>Whether two <c>tenant_scope</c> values are the same set; absent is only equal to absent.</summary>
    private static bool SameTenants(IReadOnlyList<Guid>? a, IReadOnlyList<Guid>? b) =>
        a is null || b is null ? a is null && b is null : a.ToHashSet().SetEquals(b);

    /// <summary>
    /// §27.6.1 item 1: JSON value equality — order-independent for object members,
    /// order-SENSITIVE for array elements (RFC 8259 arrays are ordered; objects are not).
    /// Never a key-by-key merge: two objects with the same keys but different values are
    /// unequal, and so are two objects where one simply has an extra key.
    /// </summary>
    private static bool JsonElementDeepEquals(System.Text.Json.JsonElement a, System.Text.Json.JsonElement b)
    {
        if (a.ValueKind != b.ValueKind)
        {
            return false;
        }

        switch (a.ValueKind)
        {
            case System.Text.Json.JsonValueKind.Object:
                var aProps = a.EnumerateObject().ToDictionary(p => p.Name, p => p.Value, StringComparer.Ordinal);
                var bProps = b.EnumerateObject().ToDictionary(p => p.Name, p => p.Value, StringComparer.Ordinal);
                if (aProps.Count != bProps.Count)
                {
                    return false;
                }
                return aProps.All(kv => bProps.TryGetValue(kv.Key, out System.Text.Json.JsonElement bv)
                                          && JsonElementDeepEquals(kv.Value, bv));

            case System.Text.Json.JsonValueKind.Array:
                System.Text.Json.JsonElement[] aItems = a.EnumerateArray().ToArray();
                System.Text.Json.JsonElement[] bItems = b.EnumerateArray().ToArray();
                return aItems.Length == bItems.Length
                       && aItems.Zip(bItems, JsonElementDeepEquals).All(eq => eq);

            case System.Text.Json.JsonValueKind.String:
                return a.GetString() == b.GetString();

            case System.Text.Json.JsonValueKind.Number:
                // Raw text compare first (catches "1" vs "1.0" as the SAME server-round-tripped
                // value only when the bytes agree; falls back to numeric compare so 1 == 1.0).
                return a.GetRawText() == b.GetRawText() || a.GetDouble() == b.GetDouble();

            default: // True, False, Null, Undefined — ValueKind equality (checked above) is enough.
                return true;
        }
    }

    /// <summary>
    /// Refuses, before any request, when a user must be created with no password.
    /// </summary>
    private static void RequirePasswords(List<Step> steps)
    {
        List<string> missing = steps
            .Where(s => s.Kind == Kind.CreateUser)
            .Where(s => ((ManagementManifest.UserSpec)s.Spec!).InitialPassword is null)
            .Select(s => s.Key)
            .ToList();
        if (missing.Count > 0)
        {
            throw NetworkError.FromMessage(
                $"manifest would create {missing.Count} user(s) with no InitialPassword: " +
                $"[{string.Join(", ", missing)}]. A user cannot be created without one, and " +
                "this is refused before any request rather than part-way through an apply " +
                "(§27.6 rule 1).");
        }
    }

    private async Task<ApplyReport> ExecuteAsync(
        List<Step> steps, Resolved res, CancellationToken token)
    {
        var applied = new List<AppliedStep>();
        bool stopped = false;
        foreach (Step step in steps)
        {
            if (stopped)
            {
                applied.Add(new AppliedStep(step.Action, new StepOutcome(ApplyStatus.NotAttempted)));
                continue;
            }

            if (step.Kind == Kind.Noop)
            {
                applied.Add(new AppliedStep(step.Action, new StepOutcome(ApplyStatus.Unchanged)));
                continue;
            }

            try
            {
                await RunAsync(step, res, token).ConfigureAwait(false);
            }
            // The §2 taxonomy, and nothing wider: a step that failed because the server
            // refused it is a reportable outcome, but a bug in this SDK is not — letting
            // an ArgumentException land in a StepOutcome would report "the tenant is
            // part-reconciled" when the truth is "this code is wrong".
            catch (Exception ex) when (ex is AuthError or AuthzError or NetworkError)
            {
                // §27.6.1 item 2: a role-binding rebind's assign half failing carries
                // whether the restore of the previous binding succeeded.
                StepOutcome outcome = ex is BindingUpdateFailedException rebindFailure
                    ? new StepOutcome(
                        ApplyStatus.Failed, ex.Message,
                        RestoreSucceeded: rebindFailure.RestoreSucceeded,
                        RestoreError: rebindFailure.RestoreError)
                    // §27.6.2 item 5: a 409 is that action's failure, and its `reason_code` is
                    // data on the outcome so a caller branches on it, never on the message.
                    : new StepOutcome(ApplyStatus.Failed, ex.Message + Consequence(step, ex), ReasonCode: (ex as ConflictError)?.ReasonCode);
                if (ex is GrantLostException lost)
                {
                    outcome = outcome with { HoldsNeitherGrant = true, ReasonCode = lost.ReasonCode };
                }
                applied.Add(new AppliedStep(step.Action, outcome));
                stopped = true;
                continue;
            }

            ApplyStatus status = step.Kind == Kind.UnassignRole ? ApplyStatus.Removed
                : step.Kind.ToString().StartsWith("Update", StringComparison.Ordinal) ? ApplyStatus.Updated
                : ApplyStatus.Created;
            // §27.5 rule 5: the one-time client_secret rides on THIS action's own
            // Created outcome, even when a later action of the same apply fails — kept
            // here rather than dropped because rule 3's "once" is literal.
            ServiceAccountCreatedResponse? createdServiceAccount =
                step.Kind == Kind.CreateServiceAccount && res.CreatedServiceAccounts.TryGetValue(step.Key, out var csa)
                    ? csa
                    : null;
            applied.Add(new AppliedStep(step.Action, new StepOutcome(status, CreatedServiceAccount: createdServiceAccount)));
        }

        return new ApplyReport(applied);
    }

    /// <summary>Marks an assign failure whose unassign found nothing to remove.</summary>
    private const string NothingHeld = "axiam.nothing-held";

    /// <summary>What a refused role-assignment step leaves behind, for its outcome's message.</summary>
    private static string Consequence(Step step, Exception ex) => step.Kind switch
    {
        _ when ex.Data.Contains(NothingHeld) =>
            " -- the previous assignment was already gone; the subject holds no such binding",
        Kind.UnassignRole => $" (the assignment remains: {step.Action.Summary})",
        Kind.AssignRoleToGroup or Kind.AssignRoleToUser or Kind.AssignRoleToServiceAccount when ex is ConflictError =>
            " (one role on several resources for one subject needs AXIAM 1.8.0 or later)",
        _ => string.Empty,
    };

    private async Task RunAsync(Step s, Resolved res, CancellationToken token)
    {
        switch (s.Kind)
        {
            case Kind.CreateResource:
            {
                var spec = (ManagementManifest.ResourceSpec)s.Spec!;
                Resource created = await _api.Resources.CreateAsync(
                    new CreateResourceRequest
                    {
                        Name = spec.Name,
                        ParentId = spec.Parent is { } p ? res.Resources[p] : null,
                        ResourceType = spec.ResourceType,
                        Metadata = spec.Metadata,
                    }, token).ConfigureAwait(false);
                res.Resources[s.Key] = created.Id;
                break;
            }

            case Kind.UpdateResource:
            {
                var spec = (ManagementManifest.ResourceSpec)s.Spec!;
                await _api.Resources.UpdateAsync(
                    res.Resources[s.Key],
                    new UpdateResourceRequest { ResourceType = spec.ResourceType, Metadata = spec.Metadata },
                    token).ConfigureAwait(false);
                break;
            }

            case Kind.CreateScope:
            {
                var spec = (ManagementManifest.ScopeSpec)s.Spec!;
                Scope created = await _api.Scopes.CreateAsync(
                    res.Resources[s.Related!],
                    new CreateScopeRequest { Description = spec.Description, Name = spec.Name },
                    token).ConfigureAwait(false);
                res.Scopes[s.Key] = created.Id;
                break;
            }

            case Kind.CreatePermission:
            {
                var spec = (ManagementManifest.PermissionSpec)s.Spec!;
                Permission created = await _api.Permissions.CreateAsync(
                    new CreatePermissionRequest { Action = spec.Action, Description = spec.Description },
                    token).ConfigureAwait(false);
                res.Permissions[s.Key] = created.Id;
                break;
            }

            case Kind.UpdatePermission:
            {
                var spec = (ManagementManifest.PermissionSpec)s.Spec!;
                await _api.Permissions.UpdateAsync(
                    res.Permissions[s.Key],
                    new UpdatePermissionRequest { Description = spec.Description }, token)
                    .ConfigureAwait(false);
                break;
            }

            case Kind.CreateRole:
            {
                var spec = (ManagementManifest.RoleSpec)s.Spec!;
                Role created = await _api.Roles.CreateAsync(
                    new CreateRoleRequest
                    {
                        Description = spec.Description,
                        IsGlobal = spec.Global,
                        Name = spec.Name,
                    }, token).ConfigureAwait(false);
                res.Roles[s.Key] = created.Id;
                break;
            }

            case Kind.UpdateRole:
            {
                var spec = (ManagementManifest.RoleSpec)s.Spec!;
                await _api.Roles.UpdateAsync(
                    res.Roles[s.Key],
                    new UpdateRole { Description = spec.Description, IsGlobal = spec.Global }, token)
                    .ConfigureAwait(false);
                break;
            }

            case Kind.GrantPermission:
            {
                var grant = (ManagementManifest.GrantSpec)s.Spec!;
                var scopeIds = (grant.Scopes ?? Array.Empty<string>())
                    .Where(res.Scopes.ContainsKey).Select(k => res.Scopes[k]).ToList();
                await _api.Roles.GrantPermissionAsync(
                    res.Roles[s.Related!],
                    new GrantPermissionRequest
                    {
                        Effect = grant.Effect is null ? null : ToEffect(grant.Effect),
                        PermissionId = res.Permissions[grant.Permission],
                        ScopeIds = scopeIds.Count > 0 ? scopeIds : null,
                    }, token).ConfigureAwait(false);
                break;
            }

            case Kind.UpdateGrant:
                await RegrantAsync(res.Roles[s.Related!], (GrantUpdate)s.Spec!, res, token).ConfigureAwait(false);
                break;

            case Kind.CreateGroup:
            {
                var spec = (ManagementManifest.GroupSpec)s.Spec!;
                Group created = await _api.Groups.CreateAsync(
                    new CreateGroupRequest { Description = spec.Description, Name = spec.Name },
                    token).ConfigureAwait(false);
                res.Groups[s.Key] = created.Id;
                break;
            }

            case Kind.UpdateGroup:
            {
                var spec = (ManagementManifest.GroupSpec)s.Spec!;
                await _api.Groups.UpdateAsync(
                    res.Groups[s.Key], new UpdateGroup { Description = spec.Description }, token)
                    .ConfigureAwait(false);
                break;
            }

            case Kind.AssignRoleToGroup:
            {
                var assign = (AssignSpec)s.Spec!;
                await AssignAsync(SubjectKind.Group, res.Roles[assign.Binding.Role], res.Groups[s.Related!],
                    assign.Binding.Resource is { } r ? res.Resources[r] : null, assign.Binding.Inherit, assign.TenantScope, token)
                    .ConfigureAwait(false);
                break;
            }

            case Kind.UpdateRoleOnGroup:
                await RebindAsync(SubjectKind.Group, res.Groups[s.Related!], (RebindSpec)s.Spec!, res, token).ConfigureAwait(false);
                break;

            case Kind.CreateUser:
            {
                var spec = (ManagementManifest.UserSpec)s.Spec!;
                UserResponse created = await _api.Users.CreateAsync(
                    new CreateUserRequest
                    {
                        Email = spec.Email,
                        Password = spec.InitialPassword!.Value,
                        Username = spec.Username,
                    }, token).ConfigureAwait(false);
                res.Users[s.Key] = created.Id;
                break;
            }

            case Kind.UpdateUser:
            {
                var spec = (ManagementManifest.UserSpec)s.Spec!;
                await _api.Users.UpdateAsync(
                    res.Users[s.Key], new UpdateUserRequest { Email = spec.Email }, token)
                    .ConfigureAwait(false);
                break;
            }

            case Kind.AssignRoleToUser:
            {
                var assign = (AssignSpec)s.Spec!;
                await AssignAsync(SubjectKind.User, res.Roles[assign.Binding.Role], res.Users[s.Related!],
                    assign.Binding.Resource is { } r ? res.Resources[r] : null, assign.Binding.Inherit, assign.TenantScope, token)
                    .ConfigureAwait(false);
                break;
            }

            case Kind.UpdateRoleOnUser:
                await RebindAsync(SubjectKind.User, res.Users[s.Related!], (RebindSpec)s.Spec!, res, token).ConfigureAwait(false);
                break;

            case Kind.AddGroupMember:
                await _api.Groups.AddMemberAsync(
                    res.Groups[(string)s.Spec!],
                    new AddMemberRequest { UserId = res.Users[s.Related!] }, token)
                    .ConfigureAwait(false);
                break;

            case Kind.CreateServiceAccount:
            {
                var spec = (ManagementManifest.ServiceAccountSpec)s.Spec!;
                ServiceAccountCreatedResponse created = await _api.ServiceAccounts.CreateAsync(
                    new CreateServiceAccountRequest { Name = spec.Name, Description = spec.Description }, token)
                    .ConfigureAwait(false);
                res.ServiceAccounts[s.Key] = created.Id;
                // §27.5 rule 5: the one-time client_secret. ExecuteAsync reads this back
                // to attach it to this action's own outcome.
                res.CreatedServiceAccounts[s.Key] = created;
                break;
            }

            case Kind.UpdateServiceAccount:
            {
                var spec = (ManagementManifest.ServiceAccountSpec)s.Spec!;
                await _api.ServiceAccounts.UpdateAsync(
                    res.ServiceAccounts[s.Key], new UpdateServiceAccount { Description = spec.Description }, token)
                    .ConfigureAwait(false);
                break;
            }

            case Kind.AssignRoleToServiceAccount:
            {
                var assign = (AssignSpec)s.Spec!;
                await AssignAsync(SubjectKind.ServiceAccount, res.Roles[assign.Binding.Role], res.ServiceAccounts[s.Related!],
                    assign.Binding.Resource is { } r ? res.Resources[r] : null, assign.Binding.Inherit, assign.TenantScope, token)
                    .ConfigureAwait(false);
                break;
            }

            case Kind.UpdateRoleOnServiceAccount:
                await RebindAsync(SubjectKind.ServiceAccount, res.ServiceAccounts[s.Related!], (RebindSpec)s.Spec!, res, token)
                    .ConfigureAwait(false);
                break;

            case Kind.UnassignRole:
            {
                var remove = (RemoveSpec)s.Spec!;
                await UnassignForPlanAsync(remove.Kind, remove.RoleId, remove.SubjectId, remove.ResourceId, token).ConfigureAwait(false);
                break;
            }

            case Kind.UpdateNetworkPolicy:
            {
                var update = (PolicyUpdate)s.Spec!;
                // The version `plan` read, sent exactly; no re-read, no retry (§27.6.2 item 4).
                await _api.Network.ReplacePolicyAsync(
                    new ReplaceNetworkPolicyRequest
                    {
                        SessionTimeoutMaxSecs = update.Wanted.SessionTimeoutMaxSecs,
                        Version = update.Read.Version,
                    }, token).ConfigureAwait(false);
                break;
            }

            case Kind.CreateNetworkSegment:
            {
                var spec = (ManagementManifest.NetworkSegmentSpec)s.Spec!;
                // `kind` is the wire spelling; an unstated optional member is left out and a stated
                // "none" is left out too. `filter_ids` goes in the order the manifest states.
                NetworkSegmentResponse created = await _api.Network.CreateSegmentAsync(
                    new CreateNetworkSegmentRequest
                    {
                        Kind = spec.Kind,
                        SiteKey = spec.Site,
                        Name = spec.Name,
                        VlanId = spec.VlanId,
                        Rank = spec.Rank is { IsNull: false } rank ? rank.Value : null,
                        FilterIds = spec.FilterIds,
                        Enabled = spec.Enabled,
                    }, token).ConfigureAwait(false);
                res.NetworkSegments[s.Key] = new SegmentState(created.Id, created.Version);
                break;
            }

            case Kind.UpdateNetworkSegment:
            {
                var update = (SegmentUpdate)s.Spec!;
                NetworkSegmentResponse replaced = await _api.Network.ReplaceSegmentAsync(
                    update.Read.Id,
                    new ReplaceNetworkSegmentRequest
                    {
                        // The full replacement body: the stated members over the read's, every
                        // unstated one carried from the read. No kind, site_key or name (§36.2).
                        Version = update.Read.Version,
                        VlanId = update.Wanted.VlanId,
                        FilterIds = update.Wanted.FilterIds ?? update.Read.FilterIds,
                        Enabled = update.Wanted.Enabled ?? update.Read.Enabled,
                        Rank = update.Wanted.Rank is { } rank
                            ? (rank.IsNull ? null : rank.Value)
                            : update.Read.Rank,
                    }, token).ConfigureAwait(false);
                // A profile that follows is written against THIS version, not the one plan read.
                res.NetworkSegments[s.Key] = new SegmentState(update.Read.Id, replaced.Version);
                break;
            }

            case Kind.CreateNetworkProfile:
            {
                var spec = (ManagementManifest.NetworkProfileSpec)s.Spec!;
                SegmentState segment = res.NetworkSegments[spec.Segment];
                await _api.Network.CreateProfileAsync(
                    new CreateNetworkReplyProfileRequest
                    {
                        SegmentId = segment.Id,
                        SegmentVersion = segment.Version,
                        Profile = new NetworkReplyProfileInput
                        {
                            SessionTimeoutSecs = spec.SessionTimeoutSecs,
                            TerminationAction = spec.TerminationAction,
                            IdleTimeoutSecs = spec.IdleTimeoutSecs is { IsNull: false } idle ? idle.Value : null,
                            FilterId = spec.FilterId is { IsNull: false } filter ? filter.Value : null,
                            ServiceType = spec.ServiceType is { IsNull: false } service ? service.Value : null,
                        },
                    }, token).ConfigureAwait(false);
                break;
            }

            case Kind.UpdateNetworkProfile:
            {
                var update = (ProfileUpdate)s.Spec!;
                ManagementManifest.NetworkProfileSpec spec = update.Wanted;
                NetworkReplyProfile read = update.Read;
                SegmentState segment = res.NetworkSegments[spec.Segment];
                await _api.Network.ReplaceProfileAsync(
                    segment.Id,
                    new ReplaceNetworkReplyProfileRequest
                    {
                        Version = read.Version,
                        SegmentVersion = segment.Version,
                        Profile = new NetworkReplyProfileInput
                        {
                            // Carried from the read: the dictionary, and every member the manifest
                            // does not state. A value this SDK decoded as unknown is never re-sent
                            // (§36.2), so it is left out. The carried timeout is the read's
                            // effective one, and what is sent is what is stored from then on.
                            Dictionary = read.Dictionary,
                            SessionTimeoutSecs = spec.SessionTimeoutSecs,
                            TerminationAction = spec.TerminationAction
                                ?? (read.TerminationAction == RadiusTerminationAction.Unknown ? null : read.TerminationAction),
                            IdleTimeoutSecs = spec.IdleTimeoutSecs is { } idle
                                ? (idle.IsNull ? null : idle.Value)
                                : read.IdleTimeoutSecs,
                            FilterId = spec.FilterId is { } filter
                                ? (filter.IsNull ? null : filter.Value)
                                : read.FilterId,
                            ServiceType = spec.ServiceType is { } service
                                ? (service.IsNull ? null : service.Value)
                                : (read.ServiceType == RadiusServiceType.Unknown ? null : read.ServiceType),
                        },
                    }, token).ConfigureAwait(false);
                break;
            }

            case Kind.Noop:
            default:
                // Never reached: ExecuteAsync short-circuits a no-op before here.
                break;
        }
    }

    /// <summary>
    /// CONTRACT.md &#167;27.6.1 item 2: assigns one role to one subject, whichever kind it
    /// is — the single call site every <c>AssignRoleTo*</c> step and the assign half of
    /// every rebind goes through, so the three subject kinds cannot drift on how
    /// <c>inherit</c>/<c>tenant_scope</c> are carried.
    /// </summary>
    private Task AssignAsync(
        SubjectKind kind, Guid roleId, Guid subjectId, Guid? resourceId, bool inherit,
        IReadOnlyList<Guid>? tenantScope, CancellationToken token)
    {
        // §27.6.1 item 2: inherit reaches the wire ONLY as false, so an inheritable
        // binding's body stays byte-for-byte a pre-1.51 body.
        bool? wireInherit = inherit ? null : false;
        return kind switch
        {
            SubjectKind.Group => _api.Roles.AssignToGroupAsync(roleId, new AssignRoleToGroupRequest
            {
                GroupId = subjectId, ResourceId = resourceId, Inherit = wireInherit, TenantScope = tenantScope,
            }, token),
            SubjectKind.User => _api.Roles.AssignToUserAsync(roleId, new AssignRoleToUserRequest
            {
                UserId = subjectId, ResourceId = resourceId, Inherit = wireInherit, TenantScope = tenantScope,
            }, token),
            SubjectKind.ServiceAccount => _api.Roles.AssignToServiceAccountAsync(roleId, new AssignRoleToServiceAccountRequest
            {
                ServiceAccountId = subjectId, ResourceId = resourceId, Inherit = wireInherit, TenantScope = tenantScope,
            }, token),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };
    }

    private Task UnassignAsync(SubjectKind kind, Guid roleId, Guid subjectId, Guid? resourceId, CancellationToken token) =>
        kind switch
        {
            SubjectKind.Group => _api.Roles.UnassignFromGroupAsync(roleId, subjectId, resourceId?.ToString(), token),
            SubjectKind.User => _api.Roles.UnassignFromUserAsync(roleId, subjectId, resourceId?.ToString(), token),
            SubjectKind.ServiceAccount => _api.Roles.UnassignFromServiceAccountAsync(roleId, subjectId, resourceId?.ToString(), token),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };

    /// <summary>
    /// <see cref="UnassignAsync"/> for <c>ApplyAsync</c> (contract 1.75, S2-R6): AXIAM's own
    /// <c>404</c> says the assignment the plan wanted gone is not there, so the step is done and
    /// this answers <c>false</c>. Every other error is thrown, a <c>404</c> without the
    /// <c>not_found</c> body (a proxy's or an ingress's) included. Its error code is
    /// <c>not_found</c> whatever is missing, so an unknown role or subject is not told apart;
    /// either way nothing is left to remove.
    /// </summary>
    private async Task<bool> UnassignForPlanAsync(SubjectKind kind, Guid roleId, Guid subjectId, Guid? resourceId, CancellationToken token)
    {
        try
        {
            await UnassignAsync(kind, roleId, subjectId, resourceId, token).ConfigureAwait(false);
            return true;
        }
        catch (NotFoundError e) when (e.ErrorCode == "not_found")
        {
            return false;
        }
    }

    /// <summary>
    /// &#167;27.6.1 item 5: an update of a grant is revoke, then grant; between the two the role holds
    /// neither. An omitted effect or scope list carries the held value. As for a rebind, once the
    /// revoke is sent neither request is aborted by the caller's token, and the caller gets its
    /// cancellation after them.
    /// </summary>
    private async Task RegrantAsync(Guid roleId, GrantUpdate update, Resolved res, CancellationToken token)
    {
        ManagementManifest.GrantSpec wanted = update.Wanted;
        Guid permissionId = update.Held.Permission.Id;
        PermissionEffect effect = wanted.Effect is null ? update.Held.Effect : ToEffect(wanted.Effect);
        if (effect == PermissionEffect.Unknown)
        {
            throw NetworkError.FromMessage(
                "the held grant has an effect this SDK does not know and cannot grant again; state the effect");
        }

        var request = new GrantPermissionRequest
        {
            PermissionId = permissionId,
            Effect = effect,
            ScopeIds = wanted.Scopes is { } keys
                ? keys.Select(k => res.Scopes[k]).Distinct().ToList()
                : update.Held.ScopeIds,
        };
        string grant = $"role {roleId}, permission {permissionId}";

        token.ThrowIfCancellationRequested();
        using (var own = new CancellationTokenSource(RestoreDeadline(_api.RequestTimeout)))
        {
            try
            {
                await _api.Roles.RevokePermissionAsync(roleId, permissionId, own.Token).ConfigureAwait(false);
            }
            catch (NotFoundError e) when (e.ErrorCode == "not_found")
            {
                // Already gone: the revoke is done.
            }
            catch (Exception ex) when (ex is AuthError or AuthzError or NetworkError or OperationCanceledException)
            {
                // A cancelled caller with an unanswered revoke still gets the grant attempted below.
                if (!(token.IsCancellationRequested && MayHaveBeenRemoved(ex)))
                {
                    token.ThrowIfCancellationRequested();
                    if (ex is OperationCanceledException)
                    {
                        throw NetworkError.FromException(ex, "the revoke was not answered within the deadline");
                    }

                    throw;
                }
            }
        }

        try
        {
            using var own = new CancellationTokenSource(RestoreDeadline(_api.RequestTimeout));
            await _api.Roles.GrantPermissionAsync(roleId, request, own.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is AuthError or AuthzError or NetworkError or OperationCanceledException)
        {
            string lost = $"the grant failed after the revoke: the role holds NEITHER the old nor the new grant ({grant}): {ex.Message}";
            if (token.IsCancellationRequested)
            {
                throw new OperationCanceledException("the apply was cancelled and " + lost, ex, token);
            }

            throw new GrantLostException(lost, (ex as ConflictError)?.ReasonCode, ex);
        }

        token.ThrowIfCancellationRequested();
    }

    /// <summary>
    /// CONTRACT.md &#167;27.6.1 item 2: an UPDATE of a role binding is unassign, then
    /// assign — there is no update endpoint, and the two calls are not atomic. If the
    /// assign half fails, re-assigns the PREVIOUS binding (same resource, same
    /// <c>inherit</c>, same <c>tenant_scope</c> — carried across so an
    /// organization-level account's reach is never silently widened) and throws
    /// <see cref="BindingUpdateFailedException"/> naming whether that restore succeeded.
    /// A refused or failed unassign propagates as-is: there is nothing to restore.
    /// </summary>
    /// <remarks>
    /// Contract 1.76: once the unassign is sent, a cancelled caller does not leave the subject without
    /// the role. The unassign is not aborted; after its answer the pair is ended with requests the
    /// cancellation does not reach, each bounded by the request timeout; then the caller gets its cancellation. Closing or signing out refuses what
    /// is left (the plan's session pin).
    /// </remarks>
    private async Task RebindAsync(SubjectKind kind, Guid subjectId, RebindSpec rebind, Resolved res, CancellationToken token)
    {
        Guid roleId = res.Roles[rebind.Wanted.Role];
        Guid? newResourceId = rebind.Wanted.Resource is { } r ? res.Resources[r] : null;
        string binding = $"role {roleId}, subject {subjectId}, resource {rebind.Current.ResourceId?.ToString() ?? "none"}";

        async Task RestoreAsync()
        {
            // HttpClient bounds the request; a client configured without a timeout still gets a deadline here.
            using var deadline = new CancellationTokenSource(RestoreDeadline(_api.RequestTimeout));
            await AssignAsync(
                kind, roleId, subjectId, rebind.Current.ResourceId, rebind.Current.Inherit, rebind.Current.TenantScope,
                deadline.Token).ConfigureAwait(false);
        }

        // The restore of a cancelled pair. A 409 says the subject holds a binding on that scope: after an
        // answered unassign that is the end of it; after an unanswered one the removal may still follow.
        async Task RestoreAfterCancellationAsync(bool withoutKnowing = false)
        {
            try
            {
                await RestoreAsync().ConfigureAwait(false);
            }
            catch (ConflictError) when (!withoutKnowing)
            {
            }
            catch (Exception ex) when (ex is AuthError or AuthzError or NetworkError or OperationCanceledException)
            {
                string why = ex is ConflictError
                    ? "the unassign was not answered, so it is not known whether the subject still holds the binding"
                    : "the restore FAILED — the subject may hold NEITHER the previous nor the new binding";
                throw new OperationCanceledException(
                    $"the apply was cancelled during a rebind and {why} ({binding})", ex, token);
            }
        }

        // Nothing is sent for a caller that has already given up, so there is nothing to restore.
        token.ThrowIfCancellationRequested();

        bool removed;
        // Not the caller's token: an aborted request is not undone, and a restore sent while the server
        // still works on the unassign is overtaken by it. The answer is waited for, up to the deadline.
        using (var own = new CancellationTokenSource(RestoreDeadline(_api.RequestTimeout)))
        {
            try
            {
                removed = await UnassignForPlanAsync(kind, roleId, subjectId, rebind.Current.ResourceId, own.Token)
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (token.IsCancellationRequested
                && ex is AuthError or AuthzError or NetworkError or OperationCanceledException)
            {
                if (MayHaveBeenRemoved(ex))
                {
                    await RestoreAfterCancellationAsync(withoutKnowing: true).ConfigureAwait(false);
                }

                throw new OperationCanceledException("the apply was cancelled during a rebind", ex, token);
            }
            catch (OperationCanceledException ex) when (own.IsCancellationRequested)
            {
                throw NetworkError.FromException(ex, "the unassign was not answered within the deadline");
            }
        }

        OperationCanceledException NothingToRestore(Exception? inner) => new(
            $"the apply was cancelled during a rebind and the subject may hold NEITHER the previous nor the new binding ({binding})",
            inner,
            token);

        if (token.IsCancellationRequested)
        {
            // Answered: restore what was removed. After a 404 there is nothing to restore.
            if (!removed)
            {
                throw NothingToRestore(null);
            }

            await RestoreAfterCancellationAsync().ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
        }

        try
        {
            await AssignAsync(kind, roleId, subjectId, newResourceId, rebind.Wanted.Inherit, rebind.Current.TenantScope, token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (removed)
        {
            await RestoreAfterCancellationAsync().ConfigureAwait(false);
            throw;
        }
        catch (OperationCanceledException ex) when (token.IsCancellationRequested)
        {
            throw NothingToRestore(ex);
        }
        catch (Exception ex) when (!removed && ex is AuthError or AuthzError or NetworkError)
        {
            ex.Data[NothingHeld] = true;
            throw;
        }
        catch (Exception ex) when (removed && ex is AuthError or AuthzError or NetworkError)
        {
            bool restored;
            string? restoreError = null;
            try
            {
                await RestoreAsync().ConfigureAwait(false);
                restored = true;
            }
            catch (Exception ex2) when (ex2 is AuthError or AuthzError or NetworkError or OperationCanceledException)
            {
                restored = false;
                // N6.3: the restore's own error, kept as DATA (not only folded into the
                // thrown exception's message prose below).
                restoreError = ex2.Message;
            }

            throw new BindingUpdateFailedException(
                $"{ex.Message} (rebind restore {(restored ? "succeeded — the subject still holds its previous binding" : "FAILED — the subject now holds NEITHER the previous nor the new binding")})",
                restored,
                restoreError);
        }
    }

    /// <summary>
    /// Whether a failed unassign leaves it unknown that nothing was removed: no answer, a <c>408</c> or a
    /// <c>5xx</c>. Every other answer, and a refusal by this client, is definite.
    /// </summary>
    private static bool MayHaveBeenRemoved(Exception ex) => ex switch
    {
        OperationCanceledException => true,
        ValidationError => false,
        NetworkError failed => failed.HttpStatus is null or 408 or >= 500,
        _ => false,
    };

    /// <summary>The deadline of a restore beyond the transport's own: none, unless the client has no timeout.</summary>
    internal static TimeSpan RestoreDeadline(TimeSpan requestTimeout) =>
        requestTimeout == Timeout.InfiniteTimeSpan ? TimeSpan.FromSeconds(30) : Timeout.InfiniteTimeSpan;
}
