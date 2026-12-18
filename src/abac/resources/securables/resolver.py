"""Resolve the principals of filter-rule functions and render their SQL bodies.

``render_function_bodies`` is internal to the securables differ: it runs before the
desired and actual functions are compared, so a filter-rule function's
``definition`` holds its rendered body by the time it is diffed against UC's
``routine_definition``. ``render_filter_rules`` is the pure renderer it uses, and
``render_filter_rule`` renders a single rule as it appears within that body.

The rendered text is compared byte-for-byte with ``routine_definition`` to decide
whether a function needs replacing, so the output format is frozen: changing it
re-creates every filter-rule function on the next deploy. Rules are unnamed, so each
renders as just its parenthesised predicate; when a condition's last line holds its
own ``--`` comment, its closing parenthesis goes on a new line so it isn't commented
out.
"""

from __future__ import annotations

import dataclasses
from textwrap import indent
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from abac.logger import ChangeLogger
    from abac.resources.principals import PrincipalResolver

from abac.configs import RLS_FUNCTION_OPERATORS
from abac.errors import ExecutionError, OrchestratorError, PrincipalValidationError
from abac.resources.principals import (
    Principal,
    ensure_resolved,
    log_principal_resolution_failure,
)
from abac.resources.securables.state import (
    ConditionRule,
    FilterRule,
    FilterRules,
    Function,
    RlsMappingRule,
    Securable,
)
from abac.types import PrincipalType
from abac.utils import sql_string_literal

_INDENT = "  "


def _identity_functions(
    identity: str | None, principal_type: PrincipalType
) -> tuple[str, ...]:
    """Return the identity functions that check a principal of ``principal_type``.

    An explicit ``identity`` checks every principal. The default (``None``) checks a
    group with both ``is_account_group_member`` and ``session_user``, so either match
    grants it, and a user or service principal with ``session_user`` alone.
    """
    if identity is not None:
        return (identity,)
    if principal_type is PrincipalType.GROUP:
        return ("is_account_group_member", "session_user")
    return ("session_user",)


def _render_identity_check(identity: str, literal: str) -> str:
    """Render one identity function against a principal's SQL ``literal``, e.g.
    ``is_account_group_member('g')`` or ``session_user() = 'u'``. The argument-less
    ``session_user`` and ``current_user`` are compared with ``=``."""
    if identity in ("session_user", "current_user"):
        return f"{identity}() = {literal}"
    return f"{identity}({literal})"


def _principal_identity_checks(
    identity: str | None, principal: Principal
) -> tuple[str, ...]:
    """Return the identity checks of one principal, in the order of
    ``_identity_functions``. Raises ``OrchestratorError`` for an unresolved principal,
    whose identifier would otherwise be missing."""
    resolved = ensure_resolved(principal)
    literal = sql_string_literal(resolved.identifier)
    return tuple(
        _render_identity_check(function, literal)
        for function in _identity_functions(identity, resolved.principal_type)
    )


def _render_identity_checks(
    identity: str | None, principals: tuple[Principal, ...]
) -> str:
    """Flatten the identity checks of all ``principals`` in order, OR-ed together. A
    single check renders bare; several are parenthesised as ``(a OR b ...)``."""
    checks = [
        check
        for principal in principals
        for check in _principal_identity_checks(identity, principal)
    ]
    if len(checks) == 1:
        return checks[0]
    return "(" + " OR ".join(checks) + ")"


def _render_predicate(rule: RlsMappingRule, literal: str) -> str:
    """Render the parameter comparison: ``<op>(<parameter>, <literal>)`` for function
    operators, ``<parameter> <OP> <literal>`` for infix operators."""
    if rule.operator in RLS_FUNCTION_OPERATORS:
        return f"{rule.operator}({rule.parameter}, {literal})"
    return f"{rule.parameter} {rule.operator} {literal}"


def _render_entry(
    rule: RlsMappingRule, literal: str | None, principals: tuple[Principal, ...]
) -> str:
    """Render one ``rls_mapping`` entry; a wildcard (``None``) entry renders the
    identity checks alone, without any parameter comparison."""
    identities = _render_identity_checks(rule.identity, principals)
    if literal is None:
        return identities
    return f"({_render_predicate(rule, literal)} AND {identities})"


def _render_rls_mapping_rule(rule: RlsMappingRule) -> str:
    """Render the entries one per indented line, OR-joined, inside parentheses."""
    entries = [_render_entry(rule, lit, principals) for lit, principals in rule.entries]
    body = f"\n{_INDENT}OR ".join(entries)
    return f"(\n{_INDENT}{body}\n)"


def _render_condition_rule(rule: ConditionRule) -> str:
    """Render the stripped condition in parentheses.

    When the condition's last line contains ``--`` (e.g. its own trailing comment),
    the closing parenthesis goes on its own line, otherwise it would be commented
    out.
    """
    condition = rule.condition.strip()
    if "--" in condition.rsplit("\n", 1)[-1]:
        return f"({condition}\n)"
    return f"({condition})"


def _render_rule(rule: FilterRule) -> str:
    """Render a single condition or rls_mapping rule."""
    if isinstance(rule, ConditionRule):
        return _render_condition_rule(rule)
    return _render_rls_mapping_rule(rule)


def _render_group(rules: tuple[FilterRule, ...], joiner: str) -> str:
    """Join the rendered ``rules`` with a newline and ``joiner`` (``AND`` / ``OR``)."""
    return f"\n{joiner} ".join(_render_rule(rule) for rule in rules)


def _wrap_group(rules: tuple[FilterRule, ...], joiner: str) -> str:
    """Render a group for combination with the other group: a single rule is used
    as-is, several rules are wrapped in parentheses with every line indented."""
    rendered = _render_group(rules, joiner)
    if len(rules) == 1:
        return rendered
    return f"(\n{indent(rendered, _INDENT)}\n)"


def render_filter_rule(rule: FilterRule) -> str:
    """Render one condition or rls_mapping rule (whose principals must already be
    resolved) exactly as it appears within a rendered function body. Raises
    ``OrchestratorError`` if any principal is unresolved."""
    return _render_rule(rule)


def render_filter_rules(rules: FilterRules) -> str:
    """Render ``rules`` (whose principals must already be resolved) as a SQL boolean
    expression: ``all_of`` rules AND-joined, ``any_of`` rules OR-joined, and the two
    groups combined with AND.

    When only one group is present it is rendered unwrapped; when both are, each is
    wrapped (if it holds several rules) and the two are AND-joined. Raises
    ``OrchestratorError`` if any principal is unresolved.
    """
    if not rules.any_of:
        return _render_group(rules.all_of, "AND")
    if not rules.all_of:
        return _render_group(rules.any_of, "OR")
    return f"{_wrap_group(rules.all_of, 'AND')}\nAND {_wrap_group(rules.any_of, 'OR')}"


def _describe_identity(identity: str | None) -> str:
    """Name an identity for an error message: ``identity 'x'``, or ``the default
    identity`` for ``None``, which would otherwise read as ``identity 'None'``."""
    if identity is None:
        return "the default identity"
    return f"identity '{identity}'"


# Principal types each rls identity function can check membership / identity of.
_IDENTITY_PRINCIPAL_TYPES = {
    None: frozenset(
        {PrincipalType.USER, PrincipalType.SERVICE_PRINCIPAL, PrincipalType.GROUP}
    ),
    "is_account_group_member": frozenset({PrincipalType.GROUP}),
    "session_user": frozenset(
        {PrincipalType.USER, PrincipalType.SERVICE_PRINCIPAL, PrincipalType.GROUP}
    ),
    "current_user": frozenset({PrincipalType.USER, PrincipalType.SERVICE_PRINCIPAL}),
}


class _UnrenderableFunctionError(Exception):
    """Raised internally when a filter-rule function can't be rendered; the failure
    has already been logged, so the caller only drops the function."""


def _resolve_rule_principal(
    principal: Principal,
    identity: str | None,
    full_name: str,
    resolver: PrincipalResolver,
    change_logger: ChangeLogger,
    ignore_unresolvable: frozenset[str],
) -> Principal:
    """Resolve one rule principal and check its type suits ``identity``.

    A resolution failure is logged via ``log_principal_resolution_failure`` (fatal,
    since rule principals come from config); a type mismatch (e.g. a user under
    ``is_account_group_member``) is logged as an ``ExecutionError``. Either way
    ``_UnrenderableFunctionError`` is raised so the whole function is dropped.
    """
    try:
        resolved = resolver.resolve_principal(principal)
    except PrincipalValidationError as exc:
        log_principal_resolution_failure(
            change_logger,
            f"Resolve principal for FUNCTION {full_name}",
            principal,
            exc,
            ignore_unresolvable,
        )
        raise _UnrenderableFunctionError from exc
    if resolved.principal_type not in _IDENTITY_PRINCIPAL_TYPES[identity]:
        change_logger.log_error(
            ExecutionError(
                context=f"Validate principal for FUNCTION {full_name}",
                exception=OrchestratorError(
                    f"Principal {principal.name!r} resolved to a "
                    f"{resolved.principal_type.value}, which "
                    f"{_describe_identity(identity)} can't check."
                ),
            )
        )
        raise _UnrenderableFunctionError
    return resolved


def _resolve_rule(
    rule: FilterRule,
    full_name: str,
    resolver: PrincipalResolver,
    change_logger: ChangeLogger,
    ignore_unresolvable: frozenset[str],
) -> FilterRule:
    """Return ``rule`` with every rls_mapping principal resolved; condition rules
    reference no principals and pass through unchanged."""
    if isinstance(rule, ConditionRule):
        return rule
    entries = tuple(
        (
            literal,
            tuple(
                _resolve_rule_principal(
                    p,
                    rule.identity,
                    full_name,
                    resolver,
                    change_logger,
                    ignore_unresolvable,
                )
                for p in principals
            ),
        )
        for literal, principals in rule.entries
    )
    return dataclasses.replace(rule, entries=entries)


def _resolve_filter_rules(
    rules: FilterRules,
    full_name: str,
    resolver: PrincipalResolver,
    change_logger: ChangeLogger,
    ignore_unresolvable: frozenset[str],
) -> FilterRules:
    """Return ``rules`` with the principals of both rule groups resolved."""
    args = (full_name, resolver, change_logger, ignore_unresolvable)
    return FilterRules(
        all_of=tuple(_resolve_rule(r, *args) for r in rules.all_of),
        any_of=tuple(_resolve_rule(r, *args) for r in rules.any_of),
    )


def _render_function_body(
    securable: Securable,
    resolver: PrincipalResolver,
    change_logger: ChangeLogger,
    ignore_unresolvable: frozenset[str],
) -> Securable | None:
    """Return ``securable`` with its filter rules rendered into ``definition``, or
    ``None`` when a rule principal is unresolvable or unsuitable (already logged).
    Securables without filter rules are returned unchanged."""
    if not isinstance(securable, Function) or securable.filter_rules is None:
        return securable
    try:
        resolved = _resolve_filter_rules(
            securable.filter_rules,
            securable.full_name,
            resolver,
            change_logger,
            ignore_unresolvable,
        )
    except _UnrenderableFunctionError:
        return None
    return dataclasses.replace(
        securable, definition=render_filter_rules(resolved), filter_rules=None
    )


def render_function_bodies(
    desired: set[Securable],
    resolver: PrincipalResolver,
    change_logger: ChangeLogger,
    ignore_unresolvable: frozenset[str],
) -> set[Securable]:
    """Render the SQL body of every desired function defined by filter rules.

    Resolves each rule principal, checks it suits the rule's identity function, and
    renders the body into ``definition`` (clearing ``filter_rules``). A function with
    any unresolvable or unsuitable principal is logged as an error and dropped from
    the desired set, so a partial body is never deployed. Resolution stops at a
    function's first bad principal, so at most one error is logged per function.
    """
    rendered = (
        _render_function_body(s, resolver, change_logger, ignore_unresolvable)
        for s in desired
    )
    return {s for s in rendered if s is not None}
