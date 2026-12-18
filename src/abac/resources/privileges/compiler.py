from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, date, datetime

from abac.configs import (
    GrantPolicyConfig,
    ResourcesConfig,
    iter_policy_configs,
)
from abac.errors import ExecutionError, UngovernedTagError
from abac.logger import ChangeLogger
from abac.resources.principals import Principal
from abac.resources.privileges.state import SecurablePrivilege
from abac.resources.tags import SecurableTag
from abac.types import (
    ABSTRACT_PRIVILEGE_MAP,
    SECURABLE_TYPE_PRIVILEGE_MAP,
    AbstractedPrivilegeType,
    PrincipalType,
    PrivilegeType,
    SecurableType,
)

_TAG_VALUE_WILDCARD = "*"


def _expand_privilege(
    item: PrivilegeType | AbstractedPrivilegeType,
) -> frozenset[PrivilegeType]:
    """Return the concrete UC privileges represented by ``item``.

    A ``PrivilegeType`` expands to a singleton; an ``AbstractedPrivilegeType``
    expands to its mapped set."""
    if isinstance(item, AbstractedPrivilegeType):
        return ABSTRACT_PRIVILEGE_MAP[item]
    return frozenset({item})


def is_active_grant_policy(policy: GrantPolicyConfig, run_date: date) -> bool:
    """Return True if the grant policy is active on the given run_date.

    A policy is active if it has no expiry_date or its expiry_date is after the
    run_date. This is the single source of truth for grant-policy expiry checking,
    shared by deploy (compile_desired_privileges) and dump (match_grant_policy_privileges).
    """
    return policy.expiry_date is None or policy.expiry_date > run_date


def compile_desired_privileges(
    config: ResourcesConfig,
    desired_tags: set[SecurableTag],
    governed_tag_names: set[str],
    change_logger: ChangeLogger,
    run_date: date | None = None,
    securable_inventory: Iterable[tuple[SecurableType, str]] = (),
) -> set[SecurablePrivilege]:
    """Compute desired privileges by matching grant policies against desired tags.

    For each grant policy, finds objects matching the policy's tag predicate:
    every ``has_tags`` entry must be present (AND semantics) and at least one
    ``has_any_of_tags`` entry must be present (OR semantics) when that field is
    set. When both are given they combine as AND-of-groups. Values match exactly,
    except ``'*'`` which matches any value. Emits a SecurablePrivilege (with
    unresolved Principal) for each (matching_object, principal, privilege_type).

    Every tag key referenced by a grant policy's ``has_tags`` or
    ``has_any_of_tags`` must appear in ``governed_tag_names`` (the union of
    desired + actual governed tag names).
    Policies that reference an ungoverned key are skipped (no privileges
    emitted) and an ``UngovernedTagError`` is logged on ``change_logger`` for
    every offender.

    ``securable_inventory`` lists the known ``(type, full_name)`` securables and
    is consulted only by tagless policies whose ``for`` is a strict descendant
    type of the attachment (e.g. a catalog policy with ``for: schema``): those
    grant on every inventory securable of that type inside the attachment, and
    not on the attachment itself. Tagged policies are never widened by it.
    """
    if run_date is None:
        run_date = datetime.now(UTC).date()
    tag_index = _build_tag_index(desired_tags)
    policies = _collect_policies(config)
    active_policies = [p for p in policies if is_active_grant_policy(p, run_date)]
    valid_policies = _drop_policies_with_ungoverned_tags(
        active_policies,
        governed_tag_names,
        change_logger,
    )
    return _match_policies(valid_policies, tag_index, tuple(securable_inventory))


def _drop_policies_with_ungoverned_tags(
    policies: list[GrantPolicyConfig],
    governed_tag_names: set[str],
    change_logger: ChangeLogger,
) -> list[GrantPolicyConfig]:
    """Return only the policies whose ``has_tags`` keys are all governed.
    For each dropped policy, log one error per ungoverned key."""
    kept: list[GrantPolicyConfig] = []
    for policy in policies:
        ungoverned = sorted(policy.referenced_tag_keys() - governed_tag_names)
        if not ungoverned:
            kept.append(policy)
            continue
        context = (
            f"Grant policy on {policy.parent_securable_type.value} "
            f"{policy.parent_full_name}"
        )
        for key in ungoverned:
            change_logger.log_error(
                ExecutionError(
                    context=context,
                    exception=UngovernedTagError(
                        f"{context} references ungoverned tag '{key}'"
                    ),
                )
            )
    return kept


def _build_tag_index(
    desired_tags: set[SecurableTag],
) -> dict[str, tuple[SecurableType, set[tuple[str, str | None]]]]:
    """Build a mapping from securable_full_name to (type, set of (tag_name, tag_value)).

    Column-level tags are ignored entirely by the privileges domain — UC has no
    column-level GRANT, and a column tag must not cause any grant (including
    USE_CATALOG / USE_SCHEMA traverse grants) to be emitted on its ancestors. So
    COLUMN securables are excluded here and never participate in policy matching.
    """
    grouped: dict[str, list[SecurableTag]] = defaultdict(list)
    for tag in desired_tags:
        if tag.securable_type == SecurableType.COLUMN:
            continue
        grouped[tag.securable_full_name].append(tag)

    return {
        full_name: (
            tags[0].securable_type,
            {(t.tag_name, t.tag_value) for t in tags},
        )
        for full_name, tags in grouped.items()
    }


def _collect_policies(config: ResourcesConfig) -> list[GrantPolicyConfig]:
    """Gather grant policies in catalog, schema, table, and volume order."""
    return [
        policy
        for policy in iter_policy_configs(config)
        if isinstance(policy, GrantPolicyConfig)
    ]


def _is_within_scope(full_name: str, policy: GrantPolicyConfig) -> bool:
    """Return True if the securable full_name is within the policy's scope."""
    scope = policy.parent_full_name
    return full_name == scope or full_name.startswith(f"{scope}.")


def _catalog_full_name(full_name: str) -> str:
    """Return the catalog portion of a dot-delimited securable full name."""
    return full_name.split(".", 1)[0]


def _schema_full_name(full_name: str) -> str | None:
    """Return the `catalog.schema` portion of a dot-delimited full name,
    or None if the name has no schema segment (catalog-only)."""
    parts = full_name.split(".")
    if len(parts) < 2:
        return None
    return ".".join(parts[:2])


def _target_for_privilege(
    privilege: PrivilegeType,
    sec_type: SecurableType,
    full_name: str,
) -> tuple[SecurableType, str]:
    """Resolve the securable a privilege should be emitted on, given the
    matched object. USE_CATALOG always targets the containing catalog;
    USE_SCHEMA targets the containing schema when there is one (otherwise
    falls back to the matched object, preserving the UC semantic of granting
    USE_SCHEMA on a catalog = across all its schemas)."""
    if privilege == PrivilegeType.USE_CATALOG:
        return SecurableType.CATALOG, _catalog_full_name(full_name)
    if privilege == PrivilegeType.USE_SCHEMA:
        schema_name = _schema_full_name(full_name)
        if schema_name is not None:
            return SecurableType.SCHEMA, schema_name
    return sec_type, full_name


def _emit_privileges(
    sec_type: SecurableType,
    full_name: str,
    policy: GrantPolicyConfig,
) -> set[SecurablePrivilege]:
    """Emit SecurablePrivilege entries (with unresolved Principals) for each
    principal × privilege combination. USE_CATALOG and USE_SCHEMA cascade to
    the appropriate parent ancestor of the matched object, but only when
    that ancestor is within the policy's scope — so a schema- or table-attached
    policy cannot reach up into its parent catalog. The compatibility filter
    is applied against the resolved target type."""
    result: set[SecurablePrivilege] = set()
    for principal_name in policy.to:
        for entry in policy.privileges:
            for privilege in _expand_privilege(entry):
                target_type, target_full_name = _target_for_privilege(
                    privilege, sec_type, full_name
                )
                if not _is_within_scope(target_full_name, policy):
                    continue
                allowed = SECURABLE_TYPE_PRIVILEGE_MAP.get(target_type)
                if allowed is not None and privilege not in allowed:
                    continue
                result.add(
                    SecurablePrivilege(
                        securable_type=target_type,
                        securable_full_name=target_full_name,
                        principal=Principal(
                            principal_type=PrincipalType.UNKNOWN, name=principal_name
                        ),
                        privilege_type=privilege,
                    )
                )
    return result


_DESCENDANT_SECURABLE_TYPES: dict[SecurableType, frozenset[SecurableType]] = {
    SecurableType.CATALOG: frozenset(
        {SecurableType.SCHEMA, SecurableType.TABLE, SecurableType.VOLUME}
    ),
    SecurableType.SCHEMA: frozenset({SecurableType.TABLE, SecurableType.VOLUME}),
    SecurableType.TABLE: frozenset(),
    SecurableType.VOLUME: frozenset(),
}


def _expand_declared_privileges(
    entries: Iterable[PrivilegeType | AbstractedPrivilegeType],
) -> tuple[PrivilegeType, ...]:
    """Expand declared entries in place into concrete privileges.

    Each entry's concrete privileges are sorted by ``.value`` so that an
    abstraction's members have a stable order. Duplicates are dropped, keeping
    the first occurrence, so the result follows the declared order of the
    entries.
    """
    expanded = (
        privilege
        for entry in entries
        for privilege in sorted(_expand_privilege(entry), key=lambda p: p.value)
    )
    return tuple(dict.fromkeys(expanded))


def _securable_types_in_scope(policy: GrantPolicyConfig) -> frozenset[SecurableType]:
    """Return the policy's attachment type plus every type beneath it.

    A target securable is within the policy's scope only when its type is in
    this set, mirroring the name-based ``_is_within_scope`` check that
    ``_emit_privileges`` applies.
    """
    parent = policy.parent_securable_type
    return frozenset({parent}) | _DESCENDANT_SECURABLE_TYPES[parent]


def _candidate_securable_types(policy: GrantPolicyConfig) -> frozenset[SecurableType]:
    """Return the securable types a policy could match.

    When ``for`` is set, only that type is a candidate. When it is unset, the
    policy applies to every type in scope, so the candidates are the attachment
    type and its descendants.
    """
    if policy.for_securable_type is not None:
        return frozenset({policy.for_securable_type})
    return _securable_types_in_scope(policy)


def _target_type_for_privilege(
    privilege: PrivilegeType,
    candidate: SecurableType,
) -> SecurableType:
    """Return the type of the securable ``privilege`` is emitted on when the
    matched securable has type ``candidate``.

    This is the type-level counterpart of ``_target_for_privilege``.
    USE_CATALOG always targets a catalog. USE_SCHEMA targets a schema when the
    candidate sits below a catalog. Every other privilege targets the candidate
    itself.
    """
    if privilege == PrivilegeType.USE_CATALOG:
        return SecurableType.CATALOG
    if (
        privilege == PrivilegeType.USE_SCHEMA
        and candidate in _DESCENDANT_SECURABLE_TYPES[SecurableType.CATALOG]
    ):
        return SecurableType.SCHEMA
    return candidate


def _is_privilege_emittable_on(
    privilege: PrivilegeType,
    candidate: SecurableType,
    policy: GrantPolicyConfig,
) -> bool:
    """Return True if ``policy`` could emit ``privilege`` for a matched securable
    of type ``candidate``.

    The resolved target type must be within the policy's scope, and the privilege
    must be allowed on that target type. A type with no entry in
    ``SECURABLE_TYPE_PRIVILEGE_MAP`` allows every privilege.
    """
    target = _target_type_for_privilege(privilege, candidate)
    if target not in _securable_types_in_scope(policy):
        return False
    allowed = SECURABLE_TYPE_PRIVILEGE_MAP.get(target)
    return allowed is None or privilege in allowed


def _policy_can_grant(policy: GrantPolicyConfig, privilege: PrivilegeType) -> bool:
    """Return True if ``privilege`` is emittable for at least one candidate type
    of ``policy``."""
    return any(
        _is_privilege_emittable_on(privilege, candidate, policy)
        for candidate in _candidate_securable_types(policy)
    )


def resolve_grant_policy_privileges(
    policy: GrantPolicyConfig,
) -> tuple[PrivilegeType, ...]:
    """Return the concrete UC privileges ``policy`` can grant, in declared order.

    Abstractions expand to their concrete privileges, then only the privileges the
    policy could emit on some securable it can match are kept, mirroring
    ``_emit_privileges``. This is computed from securable types alone, so it is an
    upper bound on what the policy can grant, not what it currently matches.
    """
    return tuple(
        privilege
        for privilege in _expand_declared_privileges(policy.privileges)
        if _policy_can_grant(policy, privilege)
    )


def _policy_targets_securable_type(
    policy: GrantPolicyConfig, sec_type: SecurableType
) -> bool:
    """Whether a matched securable falls within the policy's 'for' restriction.
    When 'for' is unset the policy applies to every matched type; otherwise only
    securables of that exact type are in scope."""
    return policy.for_securable_type is None or sec_type == policy.for_securable_type


def _match_policy(
    policy: GrantPolicyConfig,
    tag_index: dict[str, tuple[SecurableType, set[tuple[str, str | None]]]],
    securable_inventory: tuple[tuple[SecurableType, str], ...] = (),
) -> set[SecurablePrivilege]:
    """Match a single policy against the tag index and emit its privileges.

    Tagless policies (empty tags) grant directly to their attached securable
    when 'for' is unset or equals the attachment type. When 'for' is a
    strictly-descendant type, they instead grant on every ``securable_inventory``
    entry of that type located inside the attachment (dot-boundary scope check)
    and emit nothing on the attachment itself.
    Policies with tags match securables within their scope (attached
    securable and its children); the inventory never widens them.
    """
    result: set[SecurablePrivilege] = set()
    if not policy.has_tags and not policy.has_any_of_tags:
        if policy.targets_descendant_type:
            for sec_type, full_name in securable_inventory:
                if sec_type == policy.for_securable_type and _is_within_scope(
                    full_name, policy
                ):
                    result |= _emit_privileges(sec_type, full_name, policy)
            return result
        # Tagless policy — grant directly to the attached securable
        sec_type = policy.parent_securable_type
        if not _policy_targets_securable_type(policy, sec_type):
            return result
        result |= _emit_privileges(sec_type, policy.parent_full_name, policy)
        return result

    # Tag-matching policy — scoped to the attached securable and its children
    for full_name, (sec_type, actual_tags) in tag_index.items():
        if not _policy_targets_securable_type(policy, sec_type):
            continue
        if not _is_within_scope(full_name, policy):
            continue
        if not _policy_tags_match(policy, actual_tags):
            continue
        result |= _emit_privileges(sec_type, full_name, policy)
    return result


def _match_policies(
    policies: list[GrantPolicyConfig],
    tag_index: dict[str, tuple[SecurableType, set[tuple[str, str | None]]]],
    securable_inventory: tuple[tuple[SecurableType, str], ...] = (),
) -> set[SecurablePrivilege]:
    """Match policies against the tag index and emit compiled privileges.

    Tagless policies (empty tags) grant directly to their attached securable,
    or, when 'for' is a strictly-descendant type, to every matching
    ``securable_inventory`` entry inside it (see ``_match_policy``).
    Policies with tags only match securables within their scope (attached
    securable and its children).
    """
    result: set[SecurablePrivilege] = set()
    for policy in policies:
        result |= _match_policy(policy, tag_index, securable_inventory)
    return result


def _policy_tags_match(
    policy: GrantPolicyConfig,
    actual_tags: set[tuple[str, str | None]],
) -> bool:
    """Return True iff the object satisfies the policy's tag predicate:
    all ``has_tags`` (AND) and at least one ``has_any_of_tags`` (OR) when set.
    Combining both fields is AND-of-groups."""
    if policy.has_tags and not _tags_match(policy.has_tags, actual_tags):
        return False
    return not (
        policy.has_any_of_tags
        and not _tags_match_any(policy.has_any_of_tags, actual_tags)
    )


def _tags_match(
    required: dict[str, str],
    actual_tags: set[tuple[str, str | None]],
) -> bool:
    """Return True iff every required tag is present on the object (AND semantics).

    A required value of '*' matches any value — only the tag's presence is checked.
    Any other required value must equal the actual value exactly.
    """
    actual_by_key = {key: value for key, value in actual_tags}
    for key, required_value in required.items():
        if key not in actual_by_key:
            return False
        if required_value == _TAG_VALUE_WILDCARD:
            continue
        if actual_by_key[key] != required_value:
            return False
    return True


def _tags_match_any(
    required: dict[str, str],
    actual_tags: set[tuple[str, str | None]],
) -> bool:
    """Return True iff at least one required tag is present on the object (OR
    semantics). A required value of '*' matches any value for that key; any other
    value must equal the actual value exactly.
    """
    actual_by_key = {key: value for key, value in actual_tags}
    for key, required_value in required.items():
        if key not in actual_by_key:
            continue
        if (
            required_value == _TAG_VALUE_WILDCARD
            or actual_by_key[key] == required_value
        ):
            return True
    return False


def match_grant_policy_privileges(
    config: ResourcesConfig,
    tags: Iterable[SecurableTag],
    run_date: date,
    securable_inventory: Iterable[tuple[SecurableType, str]] = (),
) -> list[tuple[GrantPolicyConfig, frozenset[SecurablePrivilege]]]:
    """Pair every active grant policy with the privileges it alone would emit.

    Used by ``abac dump`` to attribute an actual privilege back to the grant
    policy config that produces it, so pairs are returned in config hierarchy order
    (catalog, then schema, table, and volume policies) and overlapping policies are
    kept separate. ``tags`` are matched exactly as ``compile_desired_privileges``
    matches desired tags. Unlike that function, policies referencing ungoverned tag
    keys are not dropped: this is attribution, not deployment, so there is nothing
    to protect. Privileges carry unresolved (config display-name) principals.
    ``securable_inventory`` expands tagless descendant-``for`` policies exactly as
    in ``compile_desired_privileges``.
    """
    tag_index = _build_tag_index(set(tags))
    inventory = tuple(securable_inventory)
    return [
        (policy, frozenset(_match_policy(policy, tag_index, inventory)))
        for policy in _collect_policies(config)
        if is_active_grant_policy(policy, run_date)
    ]
