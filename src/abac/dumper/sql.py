"""SQL rendering for ``abac dump``: table DDL and chunked INSERT statements."""

from __future__ import annotations

from dataclasses import dataclass

from abac.dumper.tables import Row, RowValue, SqlStruct, TableSpec
from abac.utils import quote_securable, sql_string_literal

INSERT_MAX_ROWS = 1000
INSERT_MAX_BYTES = 4 * 1024 * 1024
_ROW_SEPARATOR = ",\n"
_ROW_SEPARATOR_BYTES = len(_ROW_SEPARATOR.encode("utf-8"))


@dataclass(frozen=True)
class InsertBatch:
    """One INSERT statement and the number of rows it loads."""

    sql: str
    row_count: int


def render_sql_literal(value: RowValue, *, sql_type: str = "ARRAY<STRING>") -> str:
    """Render one row value as a Databricks SQL literal.

    ``bool`` is checked before ``int`` (it is an ``int`` subclass). A tuple is an
    array. An empty array, or one holding NULL elements, is cast to ``sql_type`` — the
    column's declared type — because a bare ``array()`` or ``array(NULL)`` carries no
    element type. A dict is a map, rendered ``map(k1, v1, k2, v2, ...)`` in insertion
    order with each key and value rendered recursively; an empty map is likewise cast
    to ``sql_type``, because a bare ``map()`` carries no key/value types. A
    ``SqlStruct`` renders as ``named_struct(name1, value1, ...)``; an array holding
    structs is always cast to ``sql_type``, since an all-NULL struct field would
    otherwise be typed VOID.
    """
    if value is None:
        return "NULL"
    if isinstance(value, SqlStruct):
        fields = ", ".join(
            f"{sql_string_literal(name)}, {render_sql_literal(field_value)}"
            for name, field_value in value.fields
        )
        return f"named_struct({fields})"
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return sql_string_literal(value)
    if isinstance(value, dict):
        entries = ", ".join(
            f"{render_sql_literal(k)}, {render_sql_literal(v)}"
            for k, v in value.items()
        )
        return f"map({entries})" if value else f"CAST(map() AS {sql_type})"
    if isinstance(value, tuple):
        rendered = f"array({', '.join(render_sql_literal(v) for v in value)})"
        if not value or None in value or any(isinstance(v, SqlStruct) for v in value):
            return f"CAST({rendered} AS {sql_type})"
        return rendered
    raise TypeError(f"Unsupported row value type: {type(value).__name__}")


def build_create_table_sql(table_full_name: str, spec: TableSpec) -> str:
    """Build the ``CREATE OR REPLACE TABLE`` DDL for ``spec``, commenting the table and
    every column. Column names are always backtick-quoted (e.g. ``values`` is reserved)."""
    columns = ",\n".join(
        f"  `{col.name}` {col.sql_type} COMMENT {sql_string_literal(col.comment)}"
        for col in spec.columns
    )
    return (
        f"CREATE OR REPLACE TABLE {quote_securable(table_full_name)} (\n"
        f"{columns}\n"
        f")\n"
        f"COMMENT {sql_string_literal(spec.comment)}"
    )


def staging_table_name(table_full_name: str) -> str:
    """The staging table a dump table is loaded into before its data is swapped in:
    ``<catalog>.<schema>._tmp_<table>``."""
    head, sep, tail = table_full_name.rpartition(".")
    return f"{head}{sep}_tmp_{tail}"


def build_overwrite_from_sql(
    target_full_name: str, source_full_name: str, *, schema_evolution: bool
) -> str:
    """Build the ``INSERT ... OVERWRITE ... BY NAME SELECT * FROM <source>`` that
    swaps a staging table's rows into its target, optionally with schema evolution.

    BY NAME is required so data never lands in the wrong column when columns are added
    mid-table; schema evolution appends new columns at the end of an existing table.
    """
    evolution_clause = "WITH SCHEMA EVOLUTION " if schema_evolution else ""
    return (
        f"INSERT {evolution_clause}OVERWRITE {quote_securable(target_full_name)} "
        f"BY NAME SELECT * FROM {quote_securable(source_full_name)}"
    )


def _render_row(row: Row, spec: TableSpec) -> str:
    values = ", ".join(
        render_sql_literal(row.get(col.name), sql_type=col.sql_type)
        for col in spec.columns
    )
    return f"({values})"


def _chunk_tuples(
    tuples: list[str], prefix_bytes: int, max_rows: int, max_bytes: int
) -> list[list[str]]:
    """Group rendered row tuples into batches under both limits.

    A batch is closed before adding a tuple when it already holds ``max_rows`` tuples
    or the tuple (plus its separator) would push the statement past ``max_bytes``. A
    tuple too large for any batch is emitted alone rather than dropped; if it exceeds
    the Statement Execution API's 16 MiB limit the API rejects it and that table is
    reported as failed.
    """
    batches: list[list[str]] = []
    current: list[str] = []
    size = prefix_bytes
    for rendered in tuples:
        rendered_bytes = len(rendered.encode("utf-8"))
        added = rendered_bytes + (_ROW_SEPARATOR_BYTES if current else 0)
        if current and (len(current) >= max_rows or size + added > max_bytes):
            batches.append(current)
            current, size, added = [], prefix_bytes, rendered_bytes
        current.append(rendered)
        size += added
    if current:
        batches.append(current)
    return batches


def build_insert_batches(
    table_full_name: str,
    spec: TableSpec,
    rows: list[Row],
    *,
    max_rows: int = INSERT_MAX_ROWS,
    max_bytes: int = INSERT_MAX_BYTES,
) -> list[InsertBatch]:
    """Build the INSERT statements that load ``rows``, chunked by row count and by
    UTF-8 statement size — whichever limit is hit first.

    ``INSERT_MAX_BYTES`` leaves 4x headroom under the Statement Execution API's 16 MiB
    ``statement`` limit. Each row is rendered once, in spec column order (a missing key
    is NULL), and is its own top-level ``VALUES`` tuple.
    """
    if not rows:
        return []
    columns = ", ".join(f"`{col.name}`" for col in spec.columns)
    prefix = f"INSERT INTO {quote_securable(table_full_name)} ({columns}) VALUES\n"
    tuples = [_render_row(row, spec) for row in rows]
    return [
        InsertBatch(sql=prefix + _ROW_SEPARATOR.join(batch), row_count=len(batch))
        for batch in _chunk_tuples(
            tuples, len(prefix.encode("utf-8")), max_rows, max_bytes
        )
    ]


def build_insert_statements(
    table_full_name: str,
    spec: TableSpec,
    rows: list[Row],
    *,
    max_rows: int = INSERT_MAX_ROWS,
    max_bytes: int = INSERT_MAX_BYTES,
) -> list[str]:
    """The SQL of ``build_insert_batches``."""
    return [
        batch.sql
        for batch in build_insert_batches(
            table_full_name, spec, rows, max_rows=max_rows, max_bytes=max_bytes
        )
    ]
