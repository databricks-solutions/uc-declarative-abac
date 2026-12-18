from __future__ import annotations

import dataclasses
import json
import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from databricks.sdk import WorkspaceClient
from databricks.sdk.common.types.fieldmask import FieldMask
from databricks.sdk.errors import InvalidParameterValue, NotFound
from databricks.sdk.service.catalog import (
    AccessRequestDestinations,
    DestinationType,
    NotificationDestination,
    PolicyInfo,
)
from databricks.sdk.service.catalog import PolicyType as SdkPolicyType
from databricks.sdk.service.catalog import (
    Securable as SdkSecurable,
)
from databricks.sdk.service.catalog import SecurableType as SdkSecurableType
from databricks.sdk.service.dataclassification import (
    AutoTaggingConfig,
    AutoTaggingConfigAutoTaggingMode,
    CatalogConfigSchemaNames,
)
from databricks.sdk.service.dataclassification import (
    CatalogConfig as SdkCatalogConfig,
)
from databricks.sdk.service.sql import (
    Disposition,
    ExecuteStatementRequestOnWaitTimeout,
    StatementResponse,
    StatementState,
)

from abac.errors import OrchestratorError
from abac.resources.policies import (
    Policy,
    render_column_tag_value,
    render_tag_value,
)
from abac.resources.principals import Principal
from abac.resources.privileges import SecurablePrivilege
from abac.resources.securables import (
    Column,
    Function,
    Securable,
    SecurableAttributes,
    Table,
)
from abac.resources.tags import SecurableTag
from abac.types import (
    PolicyType,
    PrincipalType,
    PrivilegeType,
    SecurableType,
)
from abac.utils import (
    classify_rfa_destination,
    normalise_data_type,
    sql_string_literal,
)

_logger = logging.getLogger("abac")

_POLL_INTERVAL_SECONDS = 5

_MAX_POLICY_LIST_WORKERS = 16

_MAX_RFA_WORKERS = 16

_MAX_DATA_CLASSIFICATION_WORKERS = 16

_MAX_COLUMN_COMMENT_WORKERS = 16

# Max parent tables per targeted column-comment query. The table set is chunked
# into batches of this size, each run as a separate statement in parallel, to keep
# the ``IN`` clause (and statement text) bounded regardless of how many tables
# declare column comments.
_COLUMN_COMMENT_TABLE_BATCH = 1000

_DEFAULT_INFORMATION_SCHEMA = "system.information_schema"


def _build_catalog_in_clause(catalog_names: list[str]) -> str:
    """Build a SQL IN clause from a list of catalog names."""
    quoted = ", ".join(sql_string_literal(name) for name in catalog_names)
    return f"({quoted})"


def _quote_identifier(name: str) -> str:
    """Backtick-quote a Unity Catalog identifier, doubling any embedded backticks."""
    return "`" + name.replace("`", "``") + "`"


def _information_schema_source(
    view: str,
    catalog_names: list[str],
    *,
    information_schema: str,
    per_catalog: bool,
) -> str:
    """Return the FROM source for one ``information_schema`` view.

    With ``per_catalog=False`` this is the single relation
    ``{information_schema}.{view}``. With ``per_catalog=True`` it is a parenthesised
    ``UNION ALL`` of
    ``SELECT * FROM `<catalog>`.information_schema.<view>`` arms, one per distinct
    catalog (sorted, so the statement text is deterministic). Each catalog's own
    information_schema is read instead of the system catalog's aggregate view, so a
    query only touches the catalogs it was asked about.

    The returned string is a bare relation or a derived table; callers that alias it
    append the alias after it (``FROM {source} t``).
    """
    if not per_catalog:
        return f"{information_schema}.{view}"
    arms = [
        f"SELECT * FROM {_quote_identifier(name)}.information_schema.{view}"
        for name in sorted(set(catalog_names))
    ]
    return "(" + " UNION ALL ".join(arms) + ")"


def _build_double_underscore_filter(
    name_columns: list[str], *, null_safe: bool = False
) -> str:
    """Build the AND-chained predicate that excludes securables whose name — or any
    ancestor's name — starts with ``__`` (hidden, Databricks-managed system
    securables, e.g. SDP materializations). Returns a clause fragment beginning with
    `` AND `` ready to append to an existing WHERE, or `''` if no columns are given.

    When ``null_safe`` is set, each predicate is wrapped as
    ``(<col> IS NULL OR ...)`` so a NULL in the column doesn't drop the row. This is
    required for single tables of varying grain (e.g. ``abac_policy_definitions``,
    where ``schema_name``/``securable_name`` are NULL for catalog/schema-attached
    policies) — a bare ``substring(col, 1, 2) != '__'`` evaluates to NULL (not TRUE)
    there and would silently drop those rows. Columns that are always populated
    (e.g. ``catalog_name``) don't need it and should pass ``null_safe=False``."""
    if null_safe:
        return "".join(
            f" AND ({col} IS NULL OR substring({col}, 1, 2) != '__')"
            for col in name_columns
        )
    return "".join(f" AND substring({col}, 1, 2) != '__'" for col in name_columns)


def _build_tags_query(
    catalog_names: list[str],
    *,
    information_schema: str = _DEFAULT_INFORMATION_SCHEMA,
    per_catalog: bool = False,
) -> str:
    """Build a UNION ALL query across all tag system tables for the given catalogs.

    Each arm aggregates to the per-securable grain: one row per securable, with all
    of that securable's tags packed into a JSON `tags` column as an array of
    ``{tag_name, tag_value}`` objects. This cuts row count — and therefore external-
    link transfer/parse cost — from one row per tag down to one row per securable.

    ``per_catalog`` selects the FROM source per view (see ``_information_schema_source``).
    """
    in_clause = _build_catalog_in_clause(catalog_names)
    # Each arm carries the name components to exclude when '__'-prefixed. The COLUMN
    # arm deliberately omits ``column_name`` — columns may legitimately start with
    # ``__``, so their tags are kept as long as the parent table/schema/catalog isn't
    # itself hidden.
    arms = {
        "catalog_tags": (
            "CATALOG",
            "catalog_name",
            "catalog_name",
            False,
            ["catalog_name"],
        ),
        "schema_tags": (
            "SCHEMA",
            "concat(catalog_name, '.', schema_name)",
            "catalog_name, schema_name",
            True,
            ["catalog_name", "schema_name"],
        ),
        "table_tags": (
            "TABLE",
            "concat(catalog_name, '.', schema_name, '.', table_name)",
            "catalog_name, schema_name, table_name",
            True,
            ["catalog_name", "schema_name", "table_name"],
        ),
        "volume_tags": (
            "VOLUME",
            "concat(catalog_name, '.', schema_name, '.', volume_name)",
            "catalog_name, schema_name, volume_name",
            True,
            ["catalog_name", "schema_name", "volume_name"],
        ),
        "column_tags": (
            "COLUMN",
            "concat(catalog_name, '.', schema_name, '.', table_name, '.', column_name)",
            "catalog_name, schema_name, table_name, column_name",
            True,
            ["catalog_name", "schema_name", "table_name"],
        ),
    }
    parts = []
    for table, (
        sec_type,
        full_name_expr,
        group_by_cols,
        has_schema,
        name_cols,
    ) in arms.items():
        where = f"catalog_name IN {in_clause}"
        if has_schema:
            where += " AND schema_name != 'information_schema'"
        where += _build_double_underscore_filter(name_cols)
        source = _information_schema_source(
            table,
            catalog_names,
            information_schema=information_schema,
            per_catalog=per_catalog,
        )
        parts.append(
            f"SELECT '{sec_type}' AS securable_type, "
            f"{full_name_expr} AS securable_full_name, "
            f"to_json(sort_array(collect_list(struct(tag_name, tag_value)))) AS tags "
            f"FROM {source} "
            f"WHERE {where} "
            f"GROUP BY {group_by_cols}"
        )
    return " UNION ALL ".join(parts)


def _build_privileges_query(
    catalog_names: list[str],
    *,
    information_schema: str = _DEFAULT_INFORMATION_SCHEMA,
    per_catalog: bool = False,
) -> str:
    """Build a UNION ALL query across privilege system tables for the given catalogs.

    ``per_catalog`` selects the FROM source per view (see ``_information_schema_source``).
    """
    in_clause = _build_catalog_in_clause(catalog_names)

    def source(view: str) -> str:
        return _information_schema_source(
            view,
            catalog_names,
            information_schema=information_schema,
            per_catalog=per_catalog,
        )

    parts = [
        (
            f"SELECT 'CATALOG' AS securable_type, catalog_name AS securable_full_name, "
            f"grantee, privilege_type "
            f"FROM {source('catalog_privileges')} "
            f"WHERE catalog_name IN {in_clause} AND inherited_from = 'NONE'"
            f"{_build_double_underscore_filter(['catalog_name'])}"
        ),
        (
            f"SELECT 'SCHEMA' AS securable_type, "
            f"concat(catalog_name, '.', schema_name) AS securable_full_name, "
            f"grantee, privilege_type "
            f"FROM {source('schema_privileges')} "
            f"WHERE catalog_name IN {in_clause} AND inherited_from = 'NONE' AND schema_name != 'information_schema'"
            f"{_build_double_underscore_filter(['catalog_name', 'schema_name'])}"
        ),
        (
            f"SELECT 'TABLE' AS securable_type, "
            f"concat(table_catalog, '.', table_schema, '.', table_name) AS securable_full_name, "
            f"grantee, privilege_type "
            f"FROM {source('table_privileges')} "
            f"WHERE table_catalog IN {in_clause} AND inherited_from = 'NONE' AND table_schema != 'information_schema'"
            f"{_build_double_underscore_filter(['table_catalog', 'table_schema', 'table_name'])}"
        ),
        (
            f"SELECT 'VOLUME' AS securable_type, "
            f"concat(volume_catalog, '.', volume_schema, '.', volume_name) AS securable_full_name, "
            f"grantee, privilege_type "
            f"FROM {source('volume_privileges')} "
            f"WHERE volume_catalog IN {in_clause} AND inherited_from = 'NONE' AND volume_schema != 'information_schema'"
            f"{_build_double_underscore_filter(['volume_catalog', 'volume_schema', 'volume_name'])}"
        ),
    ]
    inner = " UNION ALL ".join(parts)
    return f"SELECT securable_type, securable_full_name, grantee, privilege_type FROM ({inner})"


def _parse_tag_rows(rows: list[list[str]]) -> set[SecurableTag]:
    """Parse raw SQL result rows into a set of SecurableTag.

    Each row carries all tags for a single securable in a JSON-encoded array of
    ``{tag_name, tag_value}`` objects. NULL tag values decode to Python ``None`` and
    are coerced to the empty string to match SecurableTag's default.
    """
    result: set[SecurableTag] = set()
    for row in rows:
        securable_type = SecurableType(row[0])
        full_name = row[1]
        tags_json = row[2]
        if not tags_json:
            continue
        for tag in json.loads(tags_json):
            result.add(
                SecurableTag(
                    securable_type=securable_type,
                    securable_full_name=full_name,
                    tag_name=tag["tag_name"],
                    tag_value=tag["tag_value"] or "",
                )
            )
    return result


def _parse_privilege_rows(rows: list[list[str]]) -> set[SecurablePrivilege]:
    """Parse raw SQL result rows into a set of SecurablePrivilege with
    unresolved Principals.

    Converts privilege_type strings to PrivilegeType enums. Rows with
    unsupported privilege types are skipped with a logged error. Each
    grantee becomes an unresolved Principal carrying the raw identifier;
    resolution happens in the per-domain resolver post-fetch.
    """
    result: set[SecurablePrivilege] = set()
    for row in rows:
        try:
            privilege_type = PrivilegeType(row[3].lower())
        except ValueError:
            _logger.error(
                f"Skipping privilege from system table: unsupported type '{row[3]}'"
            )
            continue
        result.add(
            SecurablePrivilege(
                securable_type=SecurableType(row[0]),
                securable_full_name=row[1],
                principal=Principal(
                    principal_type=PrincipalType.UNKNOWN, identifier=row[2]
                ),
                privilege_type=privilege_type,
            )
        )
    return result


def _fetch_external_links_rows(response: StatementResponse) -> list[list[str]]:
    """Fetch all rows from a statement response using external links."""
    rows: list[list[str]] = []
    if not response.result or not response.result.external_links:
        return rows
    for link in response.result.external_links:
        resp = requests.get(link.external_link, headers=link.http_headers)
        resp.raise_for_status()
        try:
            rows.extend(json.loads(resp.text))
        except json.JSONDecodeError as e:
            raise OrchestratorError(
                f"Failed to parse external link response: {e}"
            ) from e
    return rows


def _build_securables_query(
    catalog_names: list[str],
    *,
    information_schema: str = _DEFAULT_INFORMATION_SCHEMA,
    per_catalog: bool = False,
) -> str:
    """Build a UNION ALL query for securable attributes, function definitions, and table columns.

    The TABLE arm joins ``information_schema.columns`` and aggregates each table's
    column names (in ``ordinal_position`` order) into a JSON string array. Only
    the column *names* are projected — ``data_type`` is intentionally excluded
    to keep the wire payload small. Column data types are only used on the desired
    side of the diff (for CREATE TABLE / ADD COLUMN SQL emission).

    The FUNCTION arm, by contrast, *does* project each parameter's type — as
    ``full_data_type`` (e.g. ``decimal(18,4)``), not the base ``data_type``
    (``DECIMAL``) — because function parameters are diffed structurally and the
    desired side declares the full, parameterized type. ``_parse_securable_rows``
    passes it through ``normalise_data_type`` (the same canonicaliser the config
    side uses) so parameterized/complex parameter types stay idempotent.

    Each arm projects 9 columns in this order:
    ``securable_type, full_name, owner, parameters, routine_definition,
    routine_comment, columns, comment, table_type``. ``comment`` is populated
    for catalogs/schemas/tables/volumes; ``table_type`` is populated for TABLE
    rows only (used to flag views so the differ can refuse comment alters on
    them, and materialised views / streaming tables for owner alters). Function
    rows use ``routine_comment`` for their comment and leave ``comment`` NULL.

    ``location`` is intentionally **not** fetched — it is a creation-only
    attribute (see ``compile_desired_securables``); the engine never diffs or
    alters it.

    Every arm excludes the ``information_schema`` schema and any securable whose
    name — or the name of an ancestor catalog/schema — starts with ``__`` (the
    ``substring(..., 1, 2) != '__'`` predicates). These are internal, hidden,
    Databricks-managed system securables (e.g. SDP materializations) that must
    never appear in a diff; filtering every name component means a
    ``__``-prefixed catalog or schema also drops its descendants.

    ``per_catalog`` selects the FROM source per view (see ``_information_schema_source``).
    """
    in_clause = _build_catalog_in_clause(catalog_names)

    def source(view: str) -> str:
        return _information_schema_source(
            view,
            catalog_names,
            information_schema=information_schema,
            per_catalog=per_catalog,
        )

    parts = [
        (
            f"SELECT 'CATALOG' AS securable_type, catalog_name AS full_name, "
            f"catalog_owner AS owner, NULL AS parameters, NULL AS routine_definition, NULL AS routine_comment, NULL AS columns, "
            f"comment AS comment, NULL AS table_type "
            f"FROM {source('catalogs')} "
            f"WHERE catalog_name IN {in_clause}"
            f"{_build_double_underscore_filter(['catalog_name'])}"
        ),
        (
            f"SELECT 'SCHEMA' AS securable_type, "
            f"concat(catalog_name, '.', schema_name) AS full_name, "
            f"schema_owner AS owner, NULL AS parameters, NULL AS routine_definition, NULL AS routine_comment, NULL AS columns, "
            f"comment AS comment, NULL AS table_type "
            f"FROM {source('schemata')} "
            f"WHERE catalog_name IN {in_clause} AND schema_name != 'information_schema'"
            f"{_build_double_underscore_filter(['catalog_name', 'schema_name'])}"
        ),
        (
            f"SELECT 'TABLE' AS securable_type, "
            f"concat(t.table_catalog, '.', t.table_schema, '.', t.table_name) AS full_name, "
            f"t.table_owner AS owner, NULL AS parameters, NULL AS routine_definition, NULL AS routine_comment, "
            f"to_json(transform(sort_array(collect_list(struct(c.ordinal_position, c.column_name))), x -> x.column_name)) AS columns, "
            f"t.comment AS comment, t.table_type AS table_type "
            f"FROM {source('tables')} t "
            f"LEFT JOIN {source('columns')} c "
            f"ON t.table_catalog = c.table_catalog "
            f"AND t.table_schema = c.table_schema "
            f"AND t.table_name = c.table_name "
            f"WHERE t.table_catalog IN {in_clause} AND t.table_schema != 'information_schema'"
            f"{_build_double_underscore_filter(['t.table_catalog', 't.table_schema', 't.table_name'])} "
            f"GROUP BY t.table_catalog, t.table_schema, t.table_name, t.table_owner, t.comment, t.table_type"
        ),
        (
            f"SELECT 'VOLUME' AS securable_type, "
            f"concat(volume_catalog, '.', volume_schema, '.', volume_name) AS full_name, "
            f"volume_owner AS owner, NULL AS parameters, NULL AS routine_definition, NULL AS routine_comment, NULL AS columns, "
            f"comment AS comment, NULL AS table_type "
            f"FROM {source('volumes')} "
            f"WHERE volume_catalog IN {in_clause} AND volume_schema != 'information_schema'"
            f"{_build_double_underscore_filter(['volume_catalog', 'volume_schema', 'volume_name'])}"
        ),
        (
            f"SELECT 'FUNCTION' AS securable_type, "
            f"concat(r.specific_catalog, '.', r.specific_schema, '.', r.specific_name) AS full_name, "
            f"r.routine_owner AS owner, "
            f"to_json(transform(sort_array(collect_list(struct(p.ordinal_position, p.parameter_name, p.full_data_type))), x -> struct(x.parameter_name, x.full_data_type))) AS parameters, "
            f"r.routine_definition AS routine_definition, "
            f"r.comment AS routine_comment, "
            f"NULL AS columns, NULL AS comment, NULL AS table_type "
            f"FROM {source('routines')} r "
            f"LEFT JOIN {source('parameters')} p "
            f"ON r.specific_catalog = p.specific_catalog "
            f"AND r.specific_schema = p.specific_schema "
            f"AND r.specific_name = p.specific_name "
            f"WHERE r.specific_catalog IN {in_clause} AND r.routine_type = 'FUNCTION' AND r.specific_schema != 'information_schema'"
            f"{_build_double_underscore_filter(['r.specific_catalog', 'r.specific_schema', 'r.specific_name'])} "
            f"GROUP BY r.specific_catalog, r.specific_schema, r.specific_name, r.routine_owner, r.routine_definition, r.comment"
        ),
    ]
    return " UNION ALL ".join(parts)


def _build_column_comments_query(
    table_full_names: list[str],
    *,
    information_schema: str = _DEFAULT_INFORMATION_SCHEMA,
    per_catalog: bool = False,
) -> str:
    """Build a targeted query for the **non-empty** comments on the columns of the given tables.

    Keyed on the **parent table** (``concat(catalog, schema, table) IN (...)``) rather
    than on individual column full names: this keeps the ``IN`` clause bounded by the
    number of tables that declare a column comment (small) instead of exploding with one
    entry per declared column. It returns one row ``(full_name, comment)`` only for columns
    that actually carry a comment (``comment IS NOT NULL AND comment <> ''``) — uncommented
    columns are not transferred; their ``comment=None`` baseline comes from the standard
    securables fetch (see ``_build_column_comment_baselines``). Sibling columns not under
    management are harmless: the diff is desired-driven and never looks them up.

    Empty comments are treated as absent (symmetric with the desired side, which collapses
    ``""`` to a no-op); we do not trim, so a whitespace-only comment counts as real.

    **Pruning:** the ``concat(...)`` predicate is opaque to the query optimizer, so on its
    own it forces a full scan of ``information_schema.columns`` across the entire metastore
    (which times out on large estates). We therefore filter on the **raw** ``table_catalog``
    and ``table_schema`` columns first (derived from the target tables) so Spark can prune
    to just the relevant catalogs/schemas; the exact ``concat(...)`` filter then narrows the
    pruned rows down to precisely the requested tables. Names are assumed dot-free (the same
    assumption the rest of the engine makes for dot-joined full names).

    In per-catalog mode the source is the columns view of each catalog named by the tables
    (the same catalogs the pruning predicate already derives), not the system catalog.
    """
    catalogs = sorted({name.split(".")[0] for name in table_full_names})
    schemas = sorted({name.split(".")[1] for name in table_full_names})
    catalog_in = _build_catalog_in_clause(catalogs)
    schema_in = _build_catalog_in_clause(schemas)
    table_in = _build_catalog_in_clause(table_full_names)
    source = _information_schema_source(
        "columns",
        catalogs,
        information_schema=information_schema,
        per_catalog=per_catalog,
    )
    return (
        "SELECT concat(table_catalog, '.', table_schema, '.', table_name, '.', column_name) "
        "AS full_name, comment "
        f"FROM {source} "
        f"WHERE table_catalog IN {catalog_in} "
        f"AND table_schema IN {schema_in} "
        f"AND concat(table_catalog, '.', table_schema, '.', table_name) IN {table_in} "
        "AND comment IS NOT NULL AND comment <> '' "
        "AND table_schema != 'information_schema'"
        f"{_build_double_underscore_filter(['table_catalog', 'table_schema', 'table_name'])}"
    )


def _build_column_comment_baselines(
    securables: set[Securable],
    managed_tables: set[str],
) -> set[SecurableAttributes]:
    """Emit a ``comment=None`` COLUMN baseline for every column of each managed table.

    Reuses the column enumeration the standard securables fetch already produced
    (``_parse_securable_rows`` builds ``Table.columns``) — no extra query. Sourcing
    baselines from **actual** ``Table.columns`` (not from config) means we baseline only
    columns that genuinely exist, so a config-declared column absent from UC gets no
    baseline (its absence is handled by the differ's column-creation path). The filtered
    comments fetch then overlays real comments onto these baselines, so a column being
    commented for the first time still has an actual-state row to diff against.
    """
    return {
        SecurableAttributes(
            securable_type=SecurableType.COLUMN,
            full_name=column.full_name,
            comment=None,
        )
        for securable in securables
        if isinstance(securable, Table) and securable.full_name in managed_tables
        for column in securable.columns
    }


def _merge_column_comments_into_attributes(
    attributes: set[SecurableAttributes],
    rows: list[list[str]],
) -> set[SecurableAttributes]:
    """Overlay fetched column comments onto the existing attributes, keyed by full name.

    Each row is ``[column_full_name, comment]``. The COLUMN baseline (``comment=None``)
    for the column is expected to already be present (from
    ``_build_column_comment_baselines``); we **replace** it with the commented version so
    the set never holds both the ``None`` baseline and the commented row for the same
    column (which would make the differ's ``actual_by_key`` pick one arbitrarily). If no
    baseline exists (shouldn't happen — every commented column is enumerated by the
    standard fetch's ``Table.columns``), we insert the row defensively.
    """
    by_key = {(a.securable_type, a.full_name): a for a in attributes}
    for row in rows:
        full_name = row[0]
        comment = (row[1] if len(row) > 1 else None) or None
        key = (SecurableType.COLUMN, full_name)
        existing = by_key.get(key)
        if existing is not None:
            by_key[key] = dataclasses.replace(existing, comment=comment)
        else:
            by_key[key] = SecurableAttributes(
                securable_type=SecurableType.COLUMN,
                full_name=full_name,
                comment=comment,
            )
    return set(by_key.values())


def _parse_securable_rows(
    rows: list[list[str]],
) -> tuple[set[Securable], set[SecurableAttributes]]:
    """Parse raw SQL rows into securables and attributes.

    Row columns (positional):
      0. securable_type
      1. full_name
      2. owner
      3. parameters_json (functions)
      4. routine_definition (functions)
      5. routine_comment (functions)
      6. columns_json (tables)
      7. comment (catalogs/schemas/tables/volumes)
      8. table_type (tables only — e.g. ``"MANAGED"``, ``"EXTERNAL"``, ``"VIEW"``)

    ``location`` is intentionally not in the projection — it is a creation-only
    attribute, never diffed.

    Function parameter types come from the projection's ``full_data_type``, which
    carries the parameterized/complex type (e.g. ``decimal(18,4)``,
    ``array<string>``, ``struct<...>``) rather than the base ``data_type``
    (``DECIMAL``), so they round-trip against the desired side. Each is passed
    through ``normalise_data_type`` — the same canonicaliser the config side uses —
    so UC's canonical rendering (injected default collation, casing, incidental
    whitespace) matches the hand-written config and stays idempotent.

    For a zero-argument function, the LEFT JOIN against ``parameters`` still contributes
    one all-null struct. Databricks omits those null fields during JSON serialization, so
    the aggregate arrives as ``[{}]``. Empty parameter objects are join placeholders and
    are ignored; non-empty objects remain strict and must contain both projected fields.
    """
    securables: set[Securable] = set()
    attributes: set[SecurableAttributes] = set()
    for row in rows:
        securable_type = SecurableType(row[0])
        full_name = row[1]
        owner = row[2]
        parameters_json = row[3]
        routine_definition = row[4]
        routine_comment = row[5] if len(row) > 5 else None
        columns_json = row[6] if len(row) > 6 else None
        comment = row[7] if len(row) > 7 else None
        table_type = row[8] if len(row) > 8 else None

        owner_principal = (
            Principal(principal_type=PrincipalType.UNKNOWN, identifier=owner)
            if owner
            else None
        )
        attributes.add(
            SecurableAttributes(
                securable_type=securable_type,
                full_name=full_name,
                owner=owner_principal,
                comment=comment if comment else None,
            )
        )

        if securable_type == SecurableType.FUNCTION:
            if parameters_json:
                parsed_params = json.loads(parameters_json)
                params = tuple(
                    (p["parameter_name"], normalise_data_type(p["full_data_type"]))
                    for p in parsed_params
                    if p != {}
                )
            else:
                params = ()
            securables.add(
                Function(
                    securable_type=SecurableType.FUNCTION,
                    full_name=full_name,
                    parameters=params,
                    definition=routine_definition,
                    comment=routine_comment if routine_comment else None,
                )
            )
        elif securable_type == SecurableType.TABLE:
            column_names = json.loads(columns_json) if columns_json else []
            columns = tuple(
                Column(
                    securable_type=SecurableType.COLUMN,
                    full_name=f"{full_name}.{name}",
                    data_type=None,
                )
                for name in column_names
            )
            securables.add(
                Table(
                    securable_type=SecurableType.TABLE,
                    full_name=full_name,
                    columns=columns,
                    table_type=table_type if table_type else None,
                )
            )
        else:
            securables.add(
                Securable(securable_type=securable_type, full_name=full_name)
            )

    return securables, attributes


def _build_policy_securables_query(
    catalog_names: list[str],
    *,
    information_schema: str = _DEFAULT_INFORMATION_SCHEMA,
    per_catalog: bool = False,
) -> str:
    """Build a single-scan discovery query against the system table for securables carrying mask/filter policies.

    Returns all catalogs, schemas, and tables that have ROW_FILTER or COLUMN_MASK
    policies attached, using the system.information_schema.abac_policy_definitions table.

    **NULL-safety notes:**
    The ``abac_policy_definitions`` table has varying grain across rows:
    - CATALOG-level policies have schema_name=NULL and securable_name=NULL
    - SCHEMA-level policies have securable_name=NULL
    - TABLE-level policies have all three name components populated

    A bare predicate like ``substring(schema_name, 1, 2) != '__'`` or
    ``schema_name != 'information_schema'`` evaluates to NULL (not TRUE) when
    schema_name is NULL, causing the row to be silently dropped. Predicates on
    nullable name columns are therefore made NULL-safe, so catalog-level policies
    survive schema predicates and schema-level policies survive securable
    predicates. ``catalog_name`` is always non-NULL, so its ``__``-prefix
    predicate needs no guard (``_build_double_underscore_filter`` with
    ``null_safe=False``); ``securable_name`` uses the same helper with
    ``null_safe=True`` (an ``IS NULL OR`` guard). ``schema_name`` predicates
    instead wrap the column as ``coalesce(schema_name, '')``, which passes both
    checks for NULL, because DBSQL fails with INTERNAL_ERROR on any bare
    predicate on that column of this view (issue #24).
    ``ROW_FILTER``/``COLUMN_MASK`` are the system-table spellings — distinct from
    the SDK's ``POLICY_TYPE_*`` used in ``_normalise_policy_info``.

    ``per_catalog`` selects the FROM source (see ``_information_schema_source``).
    """
    in_clause = _build_catalog_in_clause(catalog_names)
    hidden_filter = (
        _build_double_underscore_filter(["catalog_name"])
        + " AND substring(coalesce(schema_name, ''), 1, 2) != '__'"
        + _build_double_underscore_filter(["securable_name"], null_safe=True)
    )
    source = _information_schema_source(
        "abac_policy_definitions",
        catalog_names,
        information_schema=information_schema,
        per_catalog=per_catalog,
    )
    return (
        "SELECT DISTINCT "
        "  on_securable_type AS securable_type, "
        "  CASE on_securable_type "
        "    WHEN 'CATALOG' THEN catalog_name "
        "    WHEN 'SCHEMA'  THEN concat(catalog_name, '.', schema_name) "
        "    WHEN 'TABLE'   THEN concat(catalog_name, '.', schema_name, '.', securable_name) "
        "  END AS securable_full_name "
        f"FROM {source} "
        "WHERE catalog_name IN " + in_clause + " "
        "  AND policy_type IN ('ROW_FILTER', 'COLUMN_MASK') "
        "  AND on_securable_type IN ('CATALOG', 'SCHEMA', 'TABLE') "
        "  AND coalesce(schema_name, '') != 'information_schema'" + hidden_filter
    )


def _parse_policy_securable_rows(
    rows: list[list[str]],
) -> set[tuple[SecurableType, str]]:
    """Parse discovery rows into (SecurableType, full_name) pairs.

    Positional row format: [securable_type_str, full_name_str]. Converts
    securable_type_str to SecurableType enum. Rows with unrecognised
    securable types (e.g., "MODEL") are skipped with a logged warning.
    """
    result: set[tuple[SecurableType, str]] = set()
    for row in rows:
        try:
            securable_type = SecurableType(row[0])
        except ValueError:
            _logger.warning(
                f"Skipping policy securable from system table: unsupported type '{row[0]}'"
            )
            continue
        result.add((securable_type, row[1]))
    return result


def _for_securable_type_from_info(info: PolicyInfo) -> SecurableType:
    """Map an SDK PolicyInfo's ``for_securable_type`` onto the internal
    SecurableType, defaulting to TABLE when it is absent or unrecognised
    (mask/filter policies are always table-scoped)."""
    raw = getattr(info, "for_securable_type", None)
    value = getattr(raw, "value", raw)
    try:
        return SecurableType(value)
    except (ValueError, TypeError):
        return SecurableType.TABLE


def _governed_tags_from_info(info: PolicyInfo) -> tuple[tuple[str, str | None], ...]:
    """The ``(tag_key, tag_value)`` governed tags an SDK PolicyInfo reports, in API
    order; empty when the field is absent."""
    return tuple((ref.tag_key, ref.tag_value) for ref in info.governed_tags or ())


def _normalise_policy_info(
    info: PolicyInfo,
    securable_type: SecurableType,
    securable_full_name: str,
) -> Policy | None:
    """Convert an SDK PolicyInfo to a Policy. Returns None for unsupported types."""
    sdk_type = getattr(info.policy_type, "value", info.policy_type)
    if sdk_type == SdkPolicyType.POLICY_TYPE_COLUMN_MASK.value:
        policy_type = PolicyType.MASK
        function_name = info.column_mask.function_name
        on_column = info.column_mask.on_column
        using_columns = _extract_using_columns(info.column_mask.using)
    elif sdk_type == SdkPolicyType.POLICY_TYPE_ROW_FILTER.value:
        policy_type = PolicyType.FILTER
        function_name = info.row_filter.function_name
        on_column = None
        using_columns = _extract_using_columns(info.row_filter.using)
    else:
        return None

    to_principals = tuple(
        Principal(principal_type=PrincipalType.UNKNOWN, identifier=p)
        for p in (info.to_principals or [])
    )
    except_principals = tuple(
        Principal(principal_type=PrincipalType.UNKNOWN, identifier=p)
        for p in (info.except_principals or [])
    )
    match_columns = tuple((mc.alias, mc.condition) for mc in (info.match_columns or []))
    return Policy(
        securable_type=securable_type,
        securable_full_name=securable_full_name,
        name=info.name,
        policy_type=policy_type,
        function_name=function_name,
        to_principals=to_principals,
        except_principals=except_principals,
        when_condition=info.when_condition,
        match_columns=match_columns,
        on_column=on_column,
        using_columns=using_columns,
        comment=info.comment,
        for_securable_type=_for_securable_type_from_info(info),
        governed_tags=_governed_tags_from_info(info),
    )


def _extract_using_columns(using) -> tuple[str, ...]:
    """Project each USING COLUMNS function argument to its token, preserving
    declaration order. A column reference contributes its ``alias``; a constant
    contributes its ``constant`` literal verbatim (e.g. ``'####'``); a
    tag-introspection expression is rendered with the same compiler helpers the
    desired side uses — all so args don't look changed on every run.
    """
    if not using:
        return ()
    tokens: list[str] = []
    for arg in using:
        if arg.alias is not None:
            tokens.append(arg.alias)
        elif arg.constant is not None:
            tokens.append(arg.constant)
        else:
            expr_token = _render_using_expression(arg)
            if expr_token is not None:
                tokens.append(expr_token)
    return tuple(tokens)


def _render_using_expression(arg) -> str | None:
    """Render a tag-introspection USING COLUMNS argument to the same token the
    compiler emits, so a round-tripped expression arg matches the desired state.
    Returns None for an argument carrying no recognised expression."""
    expr = getattr(arg, "function_arg_expression", None)
    introspection = getattr(expr, "tag_introspection", None)
    if introspection is None:
        return None
    if introspection.column_tag_value is not None:
        col = introspection.column_tag_value
        return render_column_tag_value(col.column_alias, col.tag_key)
    if introspection.tag_value is not None:
        return render_tag_value(introspection.tag_value.tag_key)
    return None


_RFA_KIND_TO_SDK_TYPE: dict[str, DestinationType] = {
    "EMAIL": DestinationType.EMAIL,
    "URL": DestinationType.URL,
    "GUID": DestinationType.GENERIC_WEBHOOK,
}


def _to_sdk_securable_type(securable_type: SecurableType) -> SdkSecurableType:
    """Map our SecurableType enum to the SDK's catalog.SecurableType enum."""
    return SdkSecurableType[securable_type.name]


def _build_notification_destination(destination_id: str) -> NotificationDestination:
    """Build an SDK NotificationDestination, classifying the id to set destination_type.

    GUIDs leave ``destination_type`` as ``None`` — the API infers the underlying
    destination's type (Slack / Teams / GenericWebhook) from the registered
    destination id. EMAIL and URL get their explicit SDK enum values.
    """
    kind = classify_rfa_destination(destination_id)
    return NotificationDestination(
        destination_id=destination_id,
        destination_type=_RFA_KIND_TO_SDK_TYPE[kind],
    )


def _merge_attribute_values(
    attributes: set[SecurableAttributes],
    field: str,
    values_by_key: dict[tuple[SecurableType, str], object],
) -> set[SecurableAttributes]:
    """Return a new SecurableAttributes set with ``field`` populated per target.

    Used for attributes fetched per target via the SDK rather than from
    info_schema (``rfa_destinations``, ``data_classification_enabled``). For each
    ``(securable_type, full_name)`` in ``values_by_key``:

    - If a matching row exists in ``attributes``, replace it with one carrying
      the fetched value (every other field is preserved).
    - Otherwise (target securable absent from info_schema — typically because
      it's about to be created), insert a fresh row so the differ sees an
      actual-side baseline.
    """
    by_key = {(a.securable_type, a.full_name): a for a in attributes}
    for key, value in values_by_key.items():
        existing = by_key.get(key)
        if existing is not None:
            by_key[key] = dataclasses.replace(existing, **{field: value})
        else:
            sec_type, full_name = key
            by_key[key] = SecurableAttributes(
                securable_type=sec_type, full_name=full_name, **{field: value}
            )
    return set(by_key.values())


def _schema_name_set(schema_names: CatalogConfigSchemaNames | None) -> frozenset[str]:
    """Return a CatalogConfig schema-list field as a frozenset (empty when unset)."""
    if schema_names is None:
        return frozenset()
    return frozenset(schema_names.names or ())


def _auto_tagged_tags(configs: list[AutoTaggingConfig] | None) -> frozenset[str]:
    """Return the classification tags with auto-tagging enabled (DISABLED entries
    count as not auto-tagged)."""
    enabled = AutoTaggingConfigAutoTaggingMode.AUTO_TAGGING_ENABLED
    return frozenset(
        c.classification_tag for c in configs or () if c.auto_tagging_mode == enabled
    )


def _data_classification_state(config: SdkCatalogConfig | None) -> dict[str, object]:
    """Build one catalog's Data Classification attributes, keyed by field name.

    ``config`` is ``None`` when the catalog has no Data Classification config
    (disabled, with empty lists).
    """
    if config is None:
        config = SdkCatalogConfig()
        enabled = False
    else:
        enabled = True
    return {
        "data_classification_enabled": enabled,
        "data_classification_excluded_schemas": _schema_name_set(
            config.excluded_schemas
        ),
        "data_classification_included_schemas": _schema_name_set(
            config.included_schemas
        ),
        "data_classification_auto_tagging_tags": _auto_tagged_tags(
            config.auto_tag_configs
        ),
    }


def _validate_system_catalog(system_catalog: str) -> str:
    """Validate and return a plain, unquoted Unity Catalog identifier."""
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", system_catalog) is None:
        raise ValueError(
            "system_catalog must be a plain, unquoted Unity Catalog identifier"
        )
    return system_catalog


def _validate_information_schema(information_schema: str) -> str:
    """Validate a fully qualified information-schema source.

    Both parts must be plain, unquoted identifiers because the source is interpolated
    into SQL as ``<catalog>.<schema>``. Custom schemas are valid sources, including a
    schema literally named ``information_schema``.
    """
    parts = information_schema.split(".")
    ident = r"[A-Za-z_][A-Za-z0-9_]*"
    if len(parts) != 2 or not all(re.fullmatch(ident, p) for p in parts):
        raise ValueError(
            "information_schema must be a two-part <catalog>.<schema> name "
            "of plain, unquoted identifiers"
        )
    return information_schema


def _resolve_information_schema(
    system_catalog: str,
    information_schema: str,
    per_catalog_information_schema: bool,
) -> str:
    """Resolve the legacy catalog and new information-schema source options.

    A non-default ``system_catalog`` remains supported by mapping it to
    ``<system_catalog>.information_schema``. It cannot be combined with either new
    source option because that would make precedence ambiguous. Likewise, a custom
    single source and per-catalog mode are mutually exclusive; the public default may
    coexist with per-catalog mode because it is ignored while unions are enabled.
    """
    system_catalog = _validate_system_catalog(system_catalog)
    information_schema = _validate_information_schema(information_schema)
    custom_system_catalog = system_catalog != "system"
    custom_information_schema = information_schema != _DEFAULT_INFORMATION_SCHEMA
    if custom_system_catalog and (
        custom_information_schema or per_catalog_information_schema
    ):
        raise ValueError(
            "custom system_catalog cannot be combined with information_schema or "
            "per_catalog_information_schema"
        )
    if custom_information_schema and per_catalog_information_schema:
        raise ValueError(
            "custom information_schema cannot be combined with "
            "per_catalog_information_schema"
        )
    if custom_system_catalog:
        return f"{system_catalog}.information_schema"
    return information_schema


class UnityCatalogHelper:
    """Wraps WorkspaceClient for querying UC state and executing SQL.

    Uses the Statement Execution API with external links disposition
    for efficient result streaming. Caches results after initial fetch.

    State reads use one of two sources:

    - **Single source:** every query reads the corresponding view from the configured
      ``<catalog>.<schema>``, defaulting to ``system.information_schema``.
    - **Per-catalog:** every query reads ``<catalog>.information_schema`` for each
      requested catalog and unions the results. The metastore's catalogs are listed once
      (cached), and requested catalogs that do not exist are dropped before any SQL is
      built, since a FROM clause naming a missing catalog fails the whole statement and
      one stale name in the config would otherwise abort the run.
    """

    def __init__(
        self,
        workspace_client: WorkspaceClient,
        warehouse_id: str,
        *,
        system_catalog: str = "system",
        information_schema: str = _DEFAULT_INFORMATION_SCHEMA,
        per_catalog_information_schema: bool = False,
    ) -> None:
        self._client = workspace_client
        self._warehouse_id = warehouse_id
        self._information_schema = _resolve_information_schema(
            system_catalog,
            information_schema,
            per_catalog_information_schema,
        )
        self._per_catalog_information_schema = per_catalog_information_schema
        self._existing_catalogs_cache: frozenset[str] | None = None
        self._warned_missing_catalogs: set[str] = set()
        self._tags_cache: set[SecurableTag] | None = None
        self._privileges_cache: set[SecurablePrivilege] | None = None
        self._securables_cache: set[Securable] | None = None
        self._attributes_cache: set[SecurableAttributes] | None = None
        self._policies_cache: set[Policy] | None = None

    def _execute_and_poll(self, statement: str) -> StatementResponse:
        """Execute a SQL statement with hybrid polling for long-running queries.

        Waits up to 50s for results. If the query is still running, polls
        every 10s via get_statement until it completes.
        Raises OrchestratorError on FAILED or CANCELED states.
        """
        response = self._client.statement_execution.execute_statement(
            statement=statement,
            warehouse_id=self._warehouse_id,
            disposition=Disposition.EXTERNAL_LINKS,
            wait_timeout="50s",
            on_wait_timeout=ExecuteStatementRequestOnWaitTimeout.CONTINUE,
        )
        while response.status.state in (StatementState.PENDING, StatementState.RUNNING):
            time.sleep(_POLL_INTERVAL_SECONDS)
            response = self._client.statement_execution.get_statement(
                response.statement_id
            )

        if response.status.state != StatementState.SUCCEEDED:
            error_msg = getattr(response.status.error, "message", "Unknown error")
            raise OrchestratorError(
                f"SQL query failed ({response.status.state}): {error_msg}\nStatement: {statement}"
            )

        return response

    def _existing_catalogs(self) -> frozenset[str]:
        """Names of the catalogs in the metastore, listed once and then cached.

        Only consulted in per-catalog mode; the default mode never lists catalogs.
        """
        if self._existing_catalogs_cache is None:
            self._existing_catalogs_cache = frozenset(
                catalog.name for catalog in self._client.catalogs.list() if catalog.name
            )
        return self._existing_catalogs_cache

    def _scope_catalogs(self, catalog_names: list[str]) -> list[str]:
        """Narrow the requested catalogs to those the state reads can actually use.

        In per-catalog mode this returns the distinct requested names that exist in the
        metastore, sorted. Missing names are dropped because a per-catalog FROM clause
        naming a non-existent catalog fails the whole statement (see the class docstring).
        In the default mode the names are returned unchanged and no listing call is made.

        The listing only returns catalogs the caller can see, so a catalog that exists but
        is hidden is indistinguishable from a missing one (as in ``system.information_schema``).
        Each skipped name is warned about once per helper so a permission problem is not silent.
        """
        if not self._per_catalog_information_schema:
            return catalog_names
        existing = self._existing_catalogs()
        requested = set(catalog_names)
        for name in sorted(requested - existing - self._warned_missing_catalogs):
            _logger.warning(
                f"Catalog '{name}' was not found in the catalogs visible to this "
                "principal; it is treated as non-existent (see docstring)."
            )
            self._warned_missing_catalogs.add(name)
        return sorted(requested & existing)

    def fetch_actual_tags(self, catalog_names: list[str]) -> set[SecurableTag]:
        """Query system tables for all tags on securables in the given catalogs.

        Results are cached after the first call. Catalogs that do not exist are
        skipped in per-catalog mode (see the class docstring).
        """
        if self._tags_cache is not None:
            return self._tags_cache

        catalog_names = self._scope_catalogs(catalog_names)
        if not catalog_names:
            self._tags_cache = set()
            return self._tags_cache

        response = self._execute_and_poll(
            _build_tags_query(
                catalog_names,
                information_schema=self._information_schema,
                per_catalog=self._per_catalog_information_schema,
            )
        )
        rows = _fetch_external_links_rows(response)
        self._tags_cache = _parse_tag_rows(rows)
        return self._tags_cache

    def fetch_actual_privileges(
        self, catalog_names: list[str]
    ) -> set[SecurablePrivilege]:
        """Query system tables for all explicit privileges on securables in the given catalogs.

        Filters to inherited_from='NONE' to only return directly granted privileges.
        Results are cached after the first call. Catalogs that do not exist are
        skipped in per-catalog mode (see the class docstring).
        """
        if self._privileges_cache is not None:
            return self._privileges_cache

        catalog_names = self._scope_catalogs(catalog_names)
        if not catalog_names:
            self._privileges_cache = set()
            return self._privileges_cache

        response = self._execute_and_poll(
            _build_privileges_query(
                catalog_names,
                information_schema=self._information_schema,
                per_catalog=self._per_catalog_information_schema,
            )
        )
        rows = _fetch_external_links_rows(response)
        self._privileges_cache = _parse_privilege_rows(rows)
        return self._privileges_cache

    def fetch_actual_securables(
        self,
        catalog_names: list[str],
        rfa_targets: set[tuple[SecurableType, str]] | None = None,
        column_comment_tables: set[str] | None = None,
        data_classification_targets: set[str] | None = None,
    ) -> tuple[set[Securable], set[SecurableAttributes]]:
        """Query system tables for securable attributes and function definitions.

        Returns a tuple of (securables, attributes) for the given catalogs.
        Results are cached after the first call.

        ``rfa_targets`` is the optional set of ``(securable_type, full_name)``
        pairs that have ``rfa_destinations`` declared in config. When supplied,
        the helper fans out one RFA SDK call per target (in parallel) and
        merges the fetched ``rfa_destinations`` into the returned (and cached)
        ``SecurableAttributes`` set — including inserting fresh rows for
        targets that don't yet exist in info_schema. When omitted or empty,
        no RFA fetch fires and ``SecurableAttributes.rfa_destinations``
        remains ``None`` on every row.

        ``column_comment_tables`` is the optional set of **table** full names
        whose columns declare a comment in config. When supplied, the helper
        runs one targeted ``information_schema.columns`` query per batch of
        tables (in parallel) and merges each column's comment into the returned
        (and cached) ``SecurableAttributes`` set as a ``COLUMN`` row. The bulk
        securables query is unaffected — it never fetches column comments — so
        column-comment latency scales only with the tables that declare them.
        When omitted or empty, no column-comment query fires. Catalogs that do not
        exist are skipped in per-catalog mode, and so are their tables' comments.

        ``data_classification_targets`` is the optional set of catalog names that
        declare ``data_classification_enabled`` in config. When supplied, the helper
        fans out one ``data_classification.get_catalog_config`` call per catalog (in
        parallel) and merges ``data_classification_enabled`` and the excluded /
        included schema lists onto each CATALOG row, inserting fresh rows for
        catalogs absent from info_schema (about to be created). When omitted or
        empty, no call fires and those fields stay ``None``.
        """
        if self._securables_cache is not None and self._attributes_cache is not None:
            return self._securables_cache, self._attributes_cache

        catalog_names = self._scope_catalogs(catalog_names)
        if not catalog_names:
            self._securables_cache = set()
            self._attributes_cache = set()
            return self._securables_cache, self._attributes_cache

        response = self._execute_and_poll(
            _build_securables_query(
                catalog_names,
                information_schema=self._information_schema,
                per_catalog=self._per_catalog_information_schema,
            )
        )
        rows = _fetch_external_links_rows(response)
        securables, attributes = _parse_securable_rows(rows)

        if rfa_targets:
            rfa_map = self._fetch_rfa_destinations(rfa_targets)
            attributes = _merge_attribute_values(
                attributes, "rfa_destinations", rfa_map
            )

        if data_classification_targets:
            fetched = self._fetch_data_classification(data_classification_targets)
            for field, values_by_key in fetched.items():
                attributes = _merge_attribute_values(attributes, field, values_by_key)

        if column_comment_tables:
            # Baseline every managed table's columns to comment=None (from the columns the
            # standard fetch already enumerated), then overlay the non-empty comments the
            # filtered query returns. Invariant: every commented column is present in the
            # standard fetch's Table.columns, so each fetched comment overlays a baseline.
            attributes = attributes | _build_column_comment_baselines(
                securables, column_comment_tables
            )
            column_rows = self._fetch_column_comments(column_comment_tables)
            attributes = _merge_column_comments_into_attributes(attributes, column_rows)

        self._securables_cache = securables
        self._attributes_cache = attributes
        return self._securables_cache, self._attributes_cache

    def _fetch_column_comments(self, table_full_names: set[str]) -> list[list[str]]:
        """Fetch column comments for the given parent tables, batched and in parallel.

        The table set is chunked into ``_COLUMN_COMMENT_TABLE_BATCH``-sized batches
        (sorted for deterministic batching) and each batch runs as its own statement
        over a thread pool; the batches' rows are concatenated. Order is irrelevant —
        the merge is keyed by full name.

        In per-catalog mode, tables whose catalog does not exist are dropped first, for
        the same reason as in ``_scope_catalogs``. If none remain, no statement is run.
        """
        catalogs = self._scope_catalogs(
            sorted({name.split(".")[0] for name in table_full_names})
        )
        in_scope = set(catalogs)
        tables = sorted(
            name for name in table_full_names if name.split(".")[0] in in_scope
        )
        batches = [
            tables[i : i + _COLUMN_COMMENT_TABLE_BATCH]
            for i in range(0, len(tables), _COLUMN_COMMENT_TABLE_BATCH)
        ]
        rows: list[list[str]] = []
        with ThreadPoolExecutor(max_workers=_MAX_COLUMN_COMMENT_WORKERS) as pool:
            futures = [
                pool.submit(self._fetch_column_comment_batch, batch)
                for batch in batches
            ]
            for future in as_completed(futures):
                rows.extend(future.result())
        return rows

    def _fetch_column_comment_batch(
        self, table_full_names: list[str]
    ) -> list[list[str]]:
        """Run one batch's targeted column-comment query and return its rows."""
        response = self._execute_and_poll(
            _build_column_comments_query(
                table_full_names,
                information_schema=self._information_schema,
                per_catalog=self._per_catalog_information_schema,
            )
        )
        return _fetch_external_links_rows(response)

    def _fetch_rfa_destinations(
        self, targets: set[tuple[SecurableType, str]]
    ) -> dict[tuple[SecurableType, str], frozenset[str]]:
        """Fan out one ``rfa.get_access_request_destinations`` call per target.

        ``NotFound`` (HTTP 404) and ``InvalidParameterValue`` (HTTP 400) are
        both treated as ``frozenset()`` — the securable either has no
        configured destinations or doesn't exist yet (about to be created on
        this same run; the API surfaces a 400 in that case rather than a 404).
        Other SDK errors propagate (the run will fail rather than silently
        skip an actual-state row that might lead to false diffs).
        """
        result: dict[tuple[SecurableType, str], frozenset[str]] = {}
        with ThreadPoolExecutor(max_workers=_MAX_RFA_WORKERS) as pool:
            futures = {
                pool.submit(
                    self._get_rfa_destination_ids,
                    sec_type,
                    full_name,
                ): (sec_type, full_name)
                for sec_type, full_name in targets
            }
            for future in as_completed(futures):
                key = futures[future]
                result[key] = future.result()
        return result

    def _get_rfa_destination_ids(
        self,
        securable_type: SecurableType,
        full_name: str,
    ) -> frozenset[str]:
        """Fetch destination ids for one securable; treat 404/400 as empty.

        Both ``NotFound`` (HTTP 404 — securable exists but has no configured
        destinations) and ``InvalidParameterValue`` (HTTP 400 — securable
        doesn't exist yet, e.g. declared in YAML and scheduled for creation
        on this same run) map to an empty actual-state. The downstream
        merge/diff/execute pipeline then creates the securable first and
        attaches destinations in the attribute-update phase.
        """
        try:
            response = self._client.rfa.get_access_request_destinations(
                securable_type=securable_type.value.lower(),
                full_name=full_name,
            )
        except (NotFound, InvalidParameterValue):
            return frozenset()
        destinations = response.destinations or []
        return frozenset(d.destination_id for d in destinations)

    def update_rfa_destinations(
        self,
        securable_type: SecurableType,
        full_name: str,
        destination_ids: frozenset[str],
    ) -> None:
        """Replace the RFA destinations on a securable via the RFA SDK.

        Builds an ``AccessRequestDestinations`` payload with one
        ``NotificationDestination`` per id (destination_type classified from
        the id's shape: EMAIL/URL get the matching SDK enum; GUIDs leave it
        ``None`` so the API can look up the registered destination's type).
        Posts with ``update_mask="destinations"`` so only the destinations
        field is mutated.
        """
        notification_destinations = [
            _build_notification_destination(d) for d in destination_ids
        ]
        payload = AccessRequestDestinations(
            securable=SdkSecurable(
                full_name=full_name,
                type=_to_sdk_securable_type(securable_type),
            ),
            destinations=notification_destinations,
        )
        self._client.rfa.update_access_request_destinations(
            access_request_destinations=payload,
            update_mask="destinations",
        )

    def _fetch_data_classification(
        self, catalog_names: set[str]
    ) -> dict[str, dict[tuple[SecurableType, str], object]]:
        """Fan out one ``data_classification.get_catalog_config`` call per catalog.

        Returns ``{attribute: {(CATALOG, catalog_name): value}}`` for every
        Data Classification attribute, ready for ``_merge_attribute_values``.
        """
        with ThreadPoolExecutor(max_workers=_MAX_DATA_CLASSIFICATION_WORKERS) as pool:
            futures = {
                pool.submit(self._get_data_classification_state, name): name
                for name in catalog_names
            }
            states = {
                (SecurableType.CATALOG, futures[future]): future.result()
                for future in as_completed(futures)
            }
        by_attribute: dict[str, dict[tuple[SecurableType, str], object]] = {}
        for key, state in states.items():
            for attribute, value in state.items():
                by_attribute.setdefault(attribute, {})[key] = value
        return by_attribute

    def _get_data_classification_state(self, catalog_name: str) -> dict[str, object]:
        """Return one catalog's Data Classification attributes, keyed by field name.

        Enabled means a catalog config exists; its excluded and included schema
        names and auto-tagged tags are read from the config (empty when unset). ``NotFound`` (HTTP 404 —
        no config, i.e. disabled) and ``InvalidParameterValue`` (HTTP 400 — the
        catalog doesn't exist yet, e.g. scheduled for creation on this same run)
        both mean disabled with empty lists. Other SDK errors propagate so
        the run fails rather than diffing against a guess.
        """
        try:
            config = self._client.data_classification.get_catalog_config(
                name=f"catalogs/{catalog_name}/config"
            )
        except (NotFound, InvalidParameterValue):
            return _data_classification_state(None)
        return _data_classification_state(config)

    def _update_catalog_config_field(
        self, catalog_name: str, field: str, value: object
    ) -> None:
        """Replace one field of a catalog's Data Classification config.

        A partial update masked to ``field``, so the config's other settings are
        untouched. A ``None`` value sends the mask with no value, clearing the field.
        """
        name = f"catalogs/{catalog_name}/config"
        self._client.data_classification.update_catalog_config(
            name=name,
            catalog_config=SdkCatalogConfig(name=name, **{field: value}),
            update_mask=FieldMask([field]),
        )

    def _update_catalog_config_schemas(
        self, catalog_name: str, field: str, schema_names: frozenset[str]
    ) -> None:
        """Replace one schema-list field; the API rejects an empty names list, so an
        empty set clears the field."""
        names = (
            CatalogConfigSchemaNames(names=sorted(schema_names))
            if schema_names
            else None
        )
        self._update_catalog_config_field(catalog_name, field, names)

    def update_data_classification(self, catalog_name: str, enabled: bool) -> None:
        """Enable or disable Data Classification on a catalog.

        Enabling creates a catalog config with default settings (every schema
        scanned, no auto-tagging); disabling deletes the catalog config. The
        schema lists are managed separately by the two update methods below.
        """
        if enabled:
            self._client.data_classification.create_catalog_config(
                parent=f"catalogs/{catalog_name}",
                catalog_config=SdkCatalogConfig(),
            )
        else:
            self._client.data_classification.delete_catalog_config(
                name=f"catalogs/{catalog_name}/config"
            )

    def update_data_classification_excluded_schemas(
        self, catalog_name: str, schema_names: frozenset[str]
    ) -> None:
        """Replace the schemas excluded from a catalog's Data Classification scan.

        Fails (and is logged by the executor) if the config still uses
        ``included_schemas``, which is mutually exclusive with exclusions; the
        executor clears the include list first in the same run.
        """
        self._update_catalog_config_schemas(
            catalog_name, "excluded_schemas", schema_names
        )

    def update_data_classification_included_schemas(
        self, catalog_name: str, schema_names: frozenset[str]
    ) -> None:
        """Replace the schemas a catalog's Data Classification scan is limited to.

        The engine only ever clears this (an empty set): an enabled catalog scans
        every schema not explicitly excluded.
        """
        self._update_catalog_config_schemas(
            catalog_name, "included_schemas", schema_names
        )

    def update_data_classification_auto_tagging(
        self, catalog_name: str, tag_names: frozenset[str]
    ) -> None:
        """Replace the governed tags a catalog's Data Classification auto-applies.

        Every listed tag is written in ``AUTO_TAGGING_ENABLED`` mode; the list is
        replaced wholesale, so tags no longer listed (including any in
        ``AUTO_TAGGING_DISABLED`` mode) are removed. An empty set clears it.
        """
        enabled = AutoTaggingConfigAutoTaggingMode.AUTO_TAGGING_ENABLED
        configs = [AutoTaggingConfig(tag, enabled) for tag in sorted(tag_names)]
        self._update_catalog_config_field(
            catalog_name, "auto_tag_configs", configs or None
        )

    def update_owner(
        self, securable_type: SecurableType, full_name: str, new_owner: str
    ) -> None:
        """Update the owner of a securable via the WorkspaceClient API."""
        match securable_type:
            case SecurableType.CATALOG:
                self._client.catalogs.update(full_name, owner=new_owner)
            case SecurableType.SCHEMA:
                self._client.schemas.update(full_name, owner=new_owner)
            case SecurableType.TABLE:
                self._client.tables.update(full_name, owner=new_owner)
            case SecurableType.VOLUME:
                self._client.volumes.update(full_name, owner=new_owner)
            case SecurableType.FUNCTION:
                self._client.functions.update(full_name, owner=new_owner)

    def fetch_actual_policies(self, catalog_names: list[str]) -> set[Policy]:
        """Return mask/filter policies attached to any securable in the catalogs.

        Uses a two-phase discovery:
        1. **Discovery via system table** (catalog-scoped): Scans
           system.information_schema.abac_policy_definitions to find all
           securables carrying ROW_FILTER or COLUMN_MASK policies.
        2. **Fetch full detail via list_policies**: For each discovered
           securable, calls the SDK's ``list_policies`` to retrieve complete
           policy metadata (function_name, on_column, using_columns,
           match_columns, comment, etc.) that is not available in the system
           table.

        The system table lacks function_name/on_column/using_columns/comment
        and stores match_columns as a flat array, so it can only discover
        securables carrying policies, not reconstruct the policies themselves.

        Results are cached after the first call; subsequent calls return the
        cached set without executing SQL or calling list_policies.

        If the catalog_names list is empty, returns an empty set without
        executing any SQL. If discovery finds no securables, returns an
        empty set without calling list_policies (avoids spinning up an idle
        thread pool).
        """
        if self._policies_cache is not None:
            return self._policies_cache

        catalog_names = self._scope_catalogs(catalog_names)
        if not catalog_names:
            self._policies_cache = set()
            return self._policies_cache

        response = self._execute_and_poll(
            _build_policy_securables_query(
                catalog_names,
                information_schema=self._information_schema,
                per_catalog=self._per_catalog_information_schema,
            )
        )
        rows = _fetch_external_links_rows(response)
        securables = _parse_policy_securable_rows(rows)

        if not securables:
            self._policies_cache = set()
            return self._policies_cache

        result: set[Policy] = set()
        with ThreadPoolExecutor(max_workers=_MAX_POLICY_LIST_WORKERS) as pool:
            futures = {
                pool.submit(self._list_policies, sec_type, full_name): (
                    sec_type,
                    full_name,
                )
                for sec_type, full_name in securables
            }
            for future in as_completed(futures):
                result.update(future.result())

        self._policies_cache = result
        return self._policies_cache

    def _list_policies(
        self, securable_type: SecurableType, full_name: str
    ) -> set[Policy]:
        """List policies attached to one securable; treat 404 as empty.

        ``NotFound`` here means the parent securable doesn't exist yet —
        e.g., declared in YAML and scheduled for creation on this same run.
        Mapping to an empty set lets the diff/execute pipeline create the
        securable first and attach policies in the policies phase. Other
        SDK errors propagate.

        The SDK's ``list_policies`` returns a lazy paginator: the HTTP
        request fires on iteration, not on the call. Both the call and
        the iteration must sit inside the ``try`` block.
        """
        result: set[Policy] = set()
        try:
            infos = self._client.policies.list_policies(
                on_securable_type=securable_type.value,
                on_securable_fullname=full_name,
                include_inherited=False,
            )
            for info in infos:
                normalised = _normalise_policy_info(info, securable_type, full_name)
                if normalised is not None:
                    result.add(normalised)
        except NotFound:
            return set()
        return result

    def execute_sql(self, statement: str) -> None:
        """Execute a SQL statement via the Statement Execution API."""
        self._execute_and_poll(statement)
