"""Select snapshot tables and the source reads needed to populate them."""

from __future__ import annotations

from abac.dumper.tables import TABLE_SPECS, TableSpec
from abac.fetcher import FetchOptions


def _table_names(value: str | None) -> frozenset[str]:
    """Normalize a comma-separated table selection."""
    return frozenset(name.strip() for name in (value or "").split(",") if name.strip())


def select_table_specs(
    include_tables: str | None = None,
    exclude_tables: str | None = None,
) -> tuple[TableSpec, ...]:
    """Return included table specs, minus exclusions, in spec order.

    Names are exact, case-sensitive table names from TABLE_SPECS. Comma-separated
    input ignores surrounding whitespace, empty segments and duplicates. An empty
    include value means all tables. Reject unknown names in either input before
    performing I/O, even when an exclusion would otherwise cancel an inclusion.
    An empty final selection is valid and makes the dumper a no-op.
    """
    included = _table_names(include_tables)
    excluded = _table_names(exclude_tables)
    valid_names = frozenset(spec.name for spec in TABLE_SPECS)
    unknown = (included | excluded) - valid_names
    if unknown:
        raise ValueError(
            f"Unknown dump table name(s): {', '.join(sorted(unknown))}. "
            f"Valid table names: {', '.join(spec.name for spec in TABLE_SPECS)}."
        )
    selected = (included or valid_names) - excluded
    return tuple(spec for spec in TABLE_SPECS if spec.name in selected)


def build_fetch_options(table_specs: tuple[TableSpec, ...]) -> FetchOptions:
    """Return source controls for the selected tables and shared metadata.

    Tag assigners need the governed-tag inventory even when its output table is
    omitted. Group members, group assumers, domain owners, function rules (to
    resolve mapped principals) and principal-valued rows need the principal
    inventory. Function rules need deployed functions;
    privilege attribution needs the securable inventory. Tag assignments are
    fetched only when securable_tags is selected; omitting them can leave
    tag-based privilege attribution unavailable.
    """
    names = frozenset(spec.name for spec in table_specs)
    principal_tables = {
        "securables",
        "function_rules",
        "securable_privileges",
        "abac_policies",
        "pseudo_policies",
        "governed_tag_assigners",
        "domains",
        "principals",
        "group_members",
        "group_assumers",
    }
    return FetchOptions(
        securables=bool(
            names & {"securables", "function_rules", "securable_privileges"}
        ),
        tags="securable_tags" in names,
        privileges="securable_privileges" in names,
        policies="abac_policies" in names,
        governed_tags=bool(names & {"governed_tags", "governed_tag_assigners"}),
        governed_tag_assigners="governed_tag_assigners" in names,
        domains="domains" in names,
        principals=bool(names & principal_tables),
        group_members="group_members" in names,
        group_assumers="group_assumers" in names,
    )
