from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any, Literal, TypeVar
from zoneinfo import ZoneInfo

import yaml

from abac.errors import DuplicateKeyError, InteractiveConfirmationRequiredError

T = TypeVar("T")
R = TypeVar("R")


def parallel_for_each(
    items: list[T],
    work_fn: Callable[[T], R],
    *,
    max_workers: int,
    on_complete: Callable[[T, R | None, Exception | None], None] | None = None,
) -> list[tuple[T, R | None, Exception | None]]:
    """Run ``work_fn`` on each item concurrently.

    The returned list of ``(item, result, error)`` triples is in **input order**,
    suitable for final aggregation. The optional ``on_complete`` callback fires
    once per item, **on the main thread**, the moment each worker finishes —
    use it to stream progress to the operator instead of waiting for the whole
    batch to drain. Workers themselves never touch shared state, so
    ``ChangeLogger`` does not need to be thread-safe.

    Falls through to sequential iteration when ``max_workers <= 1`` or when
    there is at most one item, avoiding ``ThreadPoolExecutor`` overhead.
    """
    if not items:
        return []
    if max_workers <= 1 or len(items) <= 1:
        results: list[tuple[T, R | None, Exception | None]] = []
        for item in items:
            triple = _invoke(item, work_fn)
            if on_complete is not None:
                on_complete(*triple)
            results.append(triple)
        return results
    by_index: dict[int, tuple[T, R | None, Exception | None]] = {}
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_to_idx: dict = {
            pool.submit(work_fn, item): (idx, item) for idx, item in enumerate(items)
        }
        for future in as_completed(future_to_idx):
            idx, item = future_to_idx[future]
            error = future.exception()
            if error is not None:
                triple = (item, None, error)
            else:
                triple = (item, future.result(), None)
            if on_complete is not None:
                on_complete(*triple)
            by_index[idx] = triple
    return [by_index[i] for i in range(len(items))]


def _invoke(item: T, work_fn: Callable[[T], R]) -> tuple[T, R | None, Exception | None]:
    try:
        return (item, work_fn(item), None)
    except Exception as exc:  # noqa: BLE001 — capture any worker failure for the caller
        return (item, None, exc)


RfaDestinationKind = Literal["EMAIL", "URL", "GUID"]

_RFA_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
_RFA_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_RFA_GUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def quote_securable(full_name: str) -> str:
    """Backtick-quote each segment of a dot-delimited securable name."""
    return ".".join(f"`{seg}`" for seg in full_name.split("."))


def sql_string_literal(value: str, *, quote: str = "'") -> str:
    """Render ``value`` as a quoted Databricks SQL string literal.

    The single source of truth for embedding arbitrary text in a SQL string literal.
    Databricks SQL literals interpret backslash escapes, so backslashes are escaped
    first (so they round-trip literally and can't swallow the following quote), then
    both ``'`` and ``"`` are backslash-escaped. Escaping both regardless of delimiter
    makes the result safe with either; ``quote`` lets callers keep their existing
    delimiter (e.g. ``COMMENT "..."`` vs ``LOCATION '...'``).

    Not used by the policy WHEN-clause / USING renderers in ``policies/compiler.py``:
    they deliberately use standard-SQL ``''`` doubling, because their output must be
    byte-identical to the fetched policy text for the policy diff to converge.
    """
    escaped = value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
    return f"{quote}{escaped}{quote}"


def _strip_default_collation(data_type: str) -> str:
    return re.sub(r"\s+COLLATE\s+UTF8_BINARY\b", "", data_type, flags=re.IGNORECASE)


def _strip_structural_whitespace(data_type: str) -> str:
    return re.sub(r"\s*([<>(),:])\s*", r"\1", data_type)


_DATA_TYPE_NORMALISERS = (
    _strip_default_collation,
    _strip_structural_whitespace,
    str.upper,
)


def normalise_data_type(data_type: str) -> str:
    """Canonicalise a Unity Catalog data-type string for idempotent comparison.

    UC's ``information_schema`` renders types canonically (default collation
    injected, no incidental whitespace, a fixed case), whereas config authors write
    them by hand. Left as-is, equivalent types compare unequal and their securable
    is re-created on every run. This runs both the desired (config) and actual
    (fetched) side through one pipeline so equivalent renderings collapse to the
    same string. The rules, applied in order, each target one class of incidental
    difference:

    1. **Default collation** — strip an injected ``COLLATE UTF8_BINARY`` clause
       (anywhere, including nested types like ``array<string collate utf8_binary>``).
       Only the *default* is stripped; an explicitly authored non-default collation
       (e.g. ``COLLATE UTF8_LCASE``) is preserved so it stays governed and is emitted
       in DDL.
    2. **Structural whitespace** — drop whitespace adjacent to ``< > ( ) , :`` so
       ``decimal(18, 4)`` / ``struct<a: int>`` canonicalise, while inter-word spaces
       in multi-word types (e.g. ``interval day to second``) survive — keeping the
       result valid SQL for the executor's ``CREATE FUNCTION`` emission.
    3. **Case** — uppercase last, so stored/emitted values are upper case.

    Add a rule here when a new class of incidental rendering surfaces. Not handled
    (they need a real type parser, and none is the reported problem): semantic
    aliases (``INT`` vs ``INTEGER``), colon-vs-space struct rendering
    (``struct<a int>`` vs ``struct<a:int>``), and schema-level non-default default
    collations.
    """
    for rule in _DATA_TYPE_NORMALISERS:
        data_type = rule(data_type)
    return data_type


def catalog_of(full_name: str) -> str:
    """Return the catalog component of a UC ``full_name``.

    Splits on the first ``.`` so any full name shape — ``catalog``,
    ``catalog.schema``, ``catalog.schema.table``, ``catalog.schema.table.column`` —
    yields the catalog. Inputs without a ``.`` are returned unchanged.
    """
    return full_name.split(".", 1)[0]


def parse_namespace_filter(
    spec: str, configured_namespaces: set[str]
) -> frozenset[str]:
    """Parse a comma-separated namespace filter spec.

    Each entry is either a bare catalog name or a qualified ``catalog.schema``
    name. ``"*"`` expands to every configured catalog (whole-catalog scope, the
    default). Otherwise the spec is split on commas, whitespace-trimmed, and each
    entry validated against ``configured_namespaces`` — the set of configured
    catalog names plus every configured ``catalog.schema`` full name. Any entry
    not present raises ``ValueError`` listing every offender so typos surface early.
    """
    configured_catalogs = sorted(n for n in configured_namespaces if "." not in n)
    if spec.strip() == "*":
        return frozenset(configured_catalogs)
    names = [n.strip() for n in spec.split(",") if n.strip()]
    unknown = [n for n in names if n not in configured_namespaces]
    if unknown:
        configured_list = (
            ", ".join(configured_catalogs) if configured_catalogs else "(none)"
        )
        raise ValueError(
            f"Namespace filter references unknown catalog(s) or schema(s): "
            f"{', '.join(unknown)}. Configured catalogs: {configured_list}"
        )
    return frozenset(names)


_HIERARCHICAL_WILDCARD = r"[^.]*"
_FLAT_WILDCARD = r".*"
_SUBTREE_SUFFIX = r"(?:\..*)?"


@dataclass(frozen=True)
class _ScopeEntry:
    """One parsed scope entry, retaining its source text for diagnostics.

    ``pattern`` is the fully-anchored regular expression the entry matches
    against, built by ``_compile_scope_pattern``: every ``*`` in the source is a
    wildcard and every other character matches literally. Hierarchical entries
    also match their dotted subtree (downward inheritance), so ``main`` matches
    ``main.sales.orders`` while ``maintenance`` does not.
    """

    source: str
    pattern: re.Pattern[str]

    def matches(self, identifier: str) -> bool:
        return self.pattern.fullmatch(identifier) is not None


@dataclass(frozen=True)
class Scope:
    """Resolved per-feature scope: which resources a feature applies to.

    Built from a comma-separated spec via ``parse_hierarchical_scope`` (dotted
    securable full names, with downward inheritance) or ``parse_flat_scope``
    (atomic identifiers such as group display names / governed-tag names). An
    empty ``Scope`` (no entries) matches nothing — the representation of a
    disabled feature. ``"*"`` yields a single match-everything entry.
    """

    entries: tuple[_ScopeEntry, ...] = ()

    def is_active(self) -> bool:
        """True when the scope has any entry (i.e. the feature is enabled)."""
        return bool(self.entries)

    def matches(self, identifier: str) -> bool:
        """True when ``identifier`` is matched by any entry."""
        return any(entry.matches(identifier) for entry in self.entries)

    def union(self, other: Scope) -> Scope:
        """Return a new scope matching anything either scope alone would match.

        Used to build the effective tag-assignment scope by unioning tag
        management scope with its assignment scope — management subsumes both.
        """
        return Scope(entries=self.entries + other.entries)

    def unmatched_entries(self, universe: Iterable[str]) -> list[str]:
        """Return the source text of entries that match nothing in ``universe``.

        Used to warn (never fail) about likely typos in a new-style scope. Order
        follows the original spec; ``"*"`` only appears when ``universe`` is empty.
        """
        candidates = list(universe)
        return [
            entry.source
            for entry in self.entries
            if not any(entry.matches(item) for item in candidates)
        ]


def _compile_scope_pattern(token: str, *, hierarchical: bool) -> re.Pattern[str]:
    """Compile a scope token into an anchored pattern, with ``*`` as wildcard.

    The token is split on ``*`` and each literal piece is escaped, so regex
    metacharacters such as ``+``, ``[`` or ``.`` always match themselves. The
    pieces are rejoined with the wildcard for the domain: hierarchical scopes use
    ``[^.]*`` so a ``*`` stays within one dot-separated segment, while flat scopes
    use ``.*`` so a ``*`` may cross dots. Hierarchical patterns also accept an
    optional dotted subtree, which provides downward inheritance.
    """
    wildcard = _HIERARCHICAL_WILDCARD if hierarchical else _FLAT_WILDCARD
    body = wildcard.join(re.escape(piece) for piece in token.split("*"))
    suffix = _SUBTREE_SUFFIX if hierarchical else ""
    return re.compile(body + suffix)


def _parse_scope_entry(token: str, *, hierarchical: bool) -> _ScopeEntry:
    if "**" in token:
        raise ValueError(
            f"Invalid scope entry {token!r}: '**' is not supported; use a single "
            f"'*' instead."
        )
    return _ScopeEntry(
        source=token,
        pattern=_compile_scope_pattern(token, hierarchical=hierarchical),
    )


def _parse_scope(spec: str | None, *, hierarchical: bool) -> Scope:
    if not spec or not spec.strip():
        return Scope()
    entries = [
        _parse_scope_entry(token.strip(), hierarchical=hierarchical)
        for token in spec.split(",")
        if token.strip()
    ]
    return Scope(entries=tuple(entries))


def parse_hierarchical_scope(spec: str | None) -> Scope:
    """Parse a securable-domain scope spec (dotted full names, with inheritance).

    Empty/whitespace ⇒ disabled. ``"*"`` ⇒ everything. ``*`` may appear anywhere
    in an entry and stands for any run of characters within a single dot-separated
    segment; it never crosses a dot. ``main.*`` ⇒ the schemas of ``main`` and their
    subtrees (not ``main`` itself); ``main.salesforce*`` ⇒ the ``salesforce*``
    schemas and their subtrees; ``*_prod`` ⇒ catalogs ending in ``_prod``;
    ``*.*.audit_*`` ⇒ three-segment names whose last segment starts with
    ``audit_`` (and their subtrees).
    An entry without ``*`` matches the exact node and its subtree (``main`` ⇒ the
    catalog and everything under it, but not ``maintenance``). ``**`` is rejected
    with ``ValueError``.
    """
    return _parse_scope(spec, hierarchical=True)


def parse_flat_scope(spec: str | None) -> Scope:
    """Parse a flat-domain scope spec (group display names / governed-tag names).

    Identifiers are atomic — dots are literal and there is no inheritance. Empty
    ⇒ disabled; ``"*"`` ⇒ all; anything else ⇒ that exact name. ``*`` may appear
    anywhere in an entry and matches any run of characters, including dots
    (``team_*`` ⇒ names starting ``team_``; ``*_admins`` ⇒ names ending
    ``_admins``; ``team_*_ro`` ⇒ names with both ends fixed). ``**`` is rejected
    with ``ValueError``.
    """
    return _parse_scope(spec, hierarchical=False)


def scope_from_namespace_tokens(tokens: Iterable[str]) -> Scope:
    """Build a hierarchical ``Scope`` from resolved legacy namespace tokens.

    Each token is a catalog or ``catalog.schema`` name (as validated/expanded by
    ``parse_namespace_filter``). The resulting scope is equivalent to the legacy
    ``in_namespace_scope`` predicate over the same token set — this is what lets
    the deprecated ``*-for-namespaces`` flags share the new matcher without any
    behaviour change.
    """
    return Scope(
        entries=tuple(
            _ScopeEntry(
                source=token,
                pattern=re.compile(re.escape(token) + _SUBTREE_SUFFIX),
            )
            for token in tokens
        )
    )


def run_date_for_timezone(timezone: str) -> date:
    """Today's date in the given IANA timezone (e.g. 'Australia/Melbourne')."""
    return datetime.now(ZoneInfo(timezone)).date()


@dataclass(frozen=True)
class RunContext:
    """Resolved per-run settings and feature scopes for one orchestrator run.

    Produced once by ``orchestrator._build_run_context`` from the raw ``run()``
    keyword arguments (scope resolution, deprecation warnings, and fatal
    validations happen there), then threaded through ``fetch_actual_state`` and
    ``_execute_changes`` so the rest of the pipeline is pure data + logic.

    Each feature resolves to a single :class:`Scope` (empty ⇒ inert). Effective
    enablement is a property derived from ``scope.is_active()`` so there is one
    source of truth and the context stays immutable. ``manage_domain_owners`` is a
    stored field because it depends on ``config.domains`` owner declarations, which
    this context does not hold. ``warn_on_nonexistent_securables`` is stored because
    it changes both missing-object reporting and downstream diff pruning.

    Lives in ``utils`` (not ``orchestrator``) so it has no dependency on the
    orchestrator or cli layers — ``utils`` is the shared low-level module both can
    import, leaving the door open for the cli settings layer to converge on it.
    """

    tag_management_scope: Scope
    tag_assignment_scope: Scope
    privilege_management_scope: Scope
    securable_modification_scope: Scope
    securable_creation_scope: Scope
    policy_deletion_scope: Scope
    group_creation_scope: Scope
    group_modification_scope: Scope
    group_deletion_scope: Scope
    governed_tag_deletion_scope: Scope
    domain_creation_scope: Scope
    domain_modification_scope: Scope
    domain_deletion_scope: Scope
    run_date: date
    retain_prefixes: frozenset[str]
    ignore_unresolvable: frozenset[str]
    system_catalog: str
    use_workspace_scim: bool
    skip_users_fetch: bool
    dry_run: bool
    force: bool
    max_parallel_changes: int
    manage_domain_owners: bool
    warn_on_nonexistent_securables: bool = False
    information_schema: str = "system.information_schema"
    per_catalog_information_schema: bool = False

    @property
    def enable_tag_management(self) -> bool:
        return self.tag_management_scope.is_active()

    @property
    def enable_tag_assignment(self) -> bool:
        return self.tag_assignment_scope.is_active()

    @property
    def enable_privilege_management(self) -> bool:
        return self.privilege_management_scope.is_active()

    @property
    def enable_securable_modification(self) -> bool:
        return self.securable_modification_scope.is_active()

    @property
    def enable_securable_creation(self) -> bool:
        return self.securable_creation_scope.is_active()

    @property
    def enable_policy_deletion(self) -> bool:
        return self.policy_deletion_scope.is_active()

    @property
    def enable_group_creation(self) -> bool:
        return self.group_creation_scope.is_active()

    @property
    def enable_group_modification(self) -> bool:
        return self.group_modification_scope.is_active()

    @property
    def enable_group_deletion(self) -> bool:
        return self.group_deletion_scope.is_active()

    @property
    def enable_governed_tag_deletion(self) -> bool:
        return self.governed_tag_deletion_scope.is_active()

    @property
    def group_domain_active(self) -> bool:
        return self.enable_group_creation or self.enable_group_modification

    @property
    def domain_workflow_active(self) -> bool:
        return (
            self.domain_creation_scope.is_active()
            or self.domain_modification_scope.is_active()
            or self.domain_deletion_scope.is_active()
        )


def _match_rfa_destination(value: str) -> RfaDestinationKind | None:
    """Return the kind of RFA destination, or None if no regex matches."""
    if _RFA_EMAIL_RE.match(value):
        return "EMAIL"
    if _RFA_URL_RE.match(value):
        return "URL"
    if _RFA_GUID_RE.match(value):
        return "GUID"
    return None


def classify_rfa_destination(value: str) -> RfaDestinationKind:
    """Classify an RFA destination string as ``EMAIL``, ``URL``, or ``GUID``.

    Matches the three accepted forms by regex. Anything else raises
    ``ValueError`` whose message echoes the offending value so the operator
    can find and fix it in YAML.
    """
    kind = _match_rfa_destination(value)
    if kind is None:
        raise ValueError(
            f"Unrecognised RFA destination {value!r}: must be an email address, "
            f"an http(s) URL, or a Databricks notification destination UUID."
        )
    return kind


def validate_rfa_destinations(values: list[str]) -> list[str]:
    """Classify every entry in ``values``; raise once with all offenders listed.

    Returns the input list unchanged on success. On failure, raises a single
    ``ValueError`` whose message names every invalid entry so multiple typos
    surface together rather than one-at-a-time.
    """
    invalid = [v for v in values if _match_rfa_destination(v) is None]
    if invalid:
        offenders = ", ".join(repr(v) for v in invalid)
        raise ValueError(
            f"Unrecognised RFA destination(s): {offenders}. Each entry must be "
            f"an email address, an http(s) URL, or a Databricks notification "
            f"destination UUID."
        )
    return values


def is_system_governed_tag(name: str) -> bool:
    """Return True if a governed tag is Databricks system-managed.

    System governed tag keys always contain a ``.`` (e.g. ``class.email_address``,
    ``system.certification_status``); user-defined tag keys never do. System tags
    cannot be created, deleted, or have their definition (description/allowed_values)
    edited — only their assigners are managed. This is the single source of truth for
    that classification, shared by the config model and the governed-tags differ.
    """
    return "." in name


# Account-level system groups that are Databricks-owned: they cannot be deleted by
# this engine (and are near-universally useful as policy targets). Single source of
# truth, shared by the workspace helper (which surfaces them in workspace-SCIM mode)
# and the group differ (which excludes them from deletion candidates).
ACCOUNT_USERS_GROUP = "account users"
SYSTEM_ACCOUNT_GROUPS = frozenset({ACCOUNT_USERS_GROUP, "account admins"})


def is_system_account_group(name: str) -> bool:
    """Return True if a group is a Databricks account system group.

    Account system groups (``account users``, ``account admins``) are Databricks-owned
    and cannot be deleted by this engine — like external (IdP-provisioned) groups, they
    are never group-deletion candidates. Matched case-insensitively.
    """
    return name.lower() in SYSTEM_ACCOUNT_GROUPS


def is_account_users_group(name: str) -> bool:
    """Return True if ``name`` is the ``account users`` system group (case-insensitive).

    ``account users`` implicitly contains every user in the account, so expanding its
    membership is never useful and would pull the whole user directory; full-state
    fetches and dumps always skip it.
    """
    return name.lower() == ACCOUNT_USERS_GROUP


def prompt_delete_confirmation(names: list[str], noun: str, warning: str) -> bool:
    """Show the items slated for deletion and require interactive confirmation.

    ``noun`` names the item type (e.g. ``"governed tag"``, ``"group"``) for the header,
    and ``warning`` is the one-line consequence shown before the prompt. Accepts ``y``
    or ``yes`` (case-insensitive) as affirmative; anything else aborts. Re-raises
    ``EOFError`` (e.g. a non-TTY input stream) as ``InteractiveConfirmationRequiredError``
    so CI contexts get a clear "set --force" directive instead of a silent skip. Shared
    by the governed-tag, group, policy, and domain deletion executors.
    """
    print(f"\nAbout to delete {len(names)} {noun}(s):")
    for name in names:
        print(f"  - {name}")
    print()
    try:
        response = input(f"{warning} Confirm [y/N]: ")
    except EOFError as exc:
        raise InteractiveConfirmationRequiredError(
            "Cannot prompt for confirmation in a non-interactive context. "
            "Set --force to auto-confirm destructive actions."
        ) from exc
    return response.strip().lower() in {"y", "yes"}


class UniqueKeySafeLoader(yaml.SafeLoader):
    """A ``SafeLoader`` that rejects duplicate mapping keys.

    PyYAML's default behaviour is to silently keep the last value when a mapping
    repeats a key — a dangerous footgun for a config-driven governance tool, where
    an accidental duplicate would deploy a silently-different result. This loader
    raises ``DuplicateKeyError`` on the first repeated key instead. The check runs
    inside ``construct_mapping``, which fires for *every* mapping node, so a
    duplicate is caught at any nesting depth (top level, ``definitions`` /
    ``resources``, a policy's ``tags``, a column map, etc.).
    """

    def construct_mapping(self, node, deep=False):  # type: ignore[override]
        seen: set = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                mark = key_node.start_mark
                raise DuplicateKeyError(
                    f"Duplicate key {key!r} at line {mark.line + 1}, "
                    f"column {mark.column + 1}"
                )
            seen.add(key)
        # Delegate to the base implementation for the actual, type-correct mapping
        # (it re-uses the objects already constructed above via PyYAML's cache).
        return super().construct_mapping(node, deep)


def load_yaml_file(path: Path) -> Any:
    """Parse a YAML file, failing loudly on duplicate mapping keys.

    A ``DuplicateKeyError`` raised by :class:`UniqueKeySafeLoader` is re-raised with
    the file path appended so the message points the author at the offending file
    and line. Other ``yaml.YAMLError`` variants (malformed YAML) propagate unchanged
    and are handled at the CLI boundary.
    """
    with open(path, encoding="utf-8") as f:
        try:
            return yaml.load(f, Loader=UniqueKeySafeLoader)
        except DuplicateKeyError as exc:
            raise DuplicateKeyError(f"{exc} in {path}") from exc
