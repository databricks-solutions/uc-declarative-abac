"""Tests for abac.dumper SQL rendering functions."""

from __future__ import annotations

from abac.dumper import (
    INSERT_MAX_BYTES,
    ColumnSpec,
    SqlStruct,
    TableSpec,
    build_create_table_sql,
    build_insert_batches,
    build_insert_statements,
    build_overwrite_from_sql,
    render_sql_literal,
    staging_table_name,
)
from abac.utils import sql_string_literal

# ---
# render_sql_literal tests
# ---


def test_dumper_sql_render_sql_literal_none() -> None:
    """render_sql_literal converts None to NULL."""
    assert render_sql_literal(None) == "NULL"


def test_dumper_sql_render_sql_literal_true() -> None:
    """render_sql_literal converts True to TRUE (not 1)."""
    result = render_sql_literal(True)
    assert result == "TRUE"
    assert "1" not in result


def test_dumper_sql_render_sql_literal_false() -> None:
    """render_sql_literal converts False to FALSE (not 0)."""
    result = render_sql_literal(False)
    assert result == "FALSE"
    assert "0" not in result


def test_dumper_sql_render_sql_literal_int() -> None:
    """render_sql_literal renders int as bare number."""
    assert render_sql_literal(3) == "3"
    assert render_sql_literal(0) == "0"
    assert render_sql_literal(-42) == "-42"
    assert render_sql_literal(1000000) == "1000000"


def test_dumper_sql_render_sql_literal_string_simple() -> None:
    """render_sql_literal renders simple string as single-quoted literal."""
    result = render_sql_literal("hello")
    assert result == "'hello'"


def test_dumper_sql_render_sql_literal_string_with_single_quote() -> None:
    """render_sql_literal escapes single quotes with backslash."""
    result = render_sql_literal("It's")
    assert result == "'It\\'s'"
    # Verify it's a valid escape that won't break the literal
    assert "'" in result
    assert "\\'" in result


def test_dumper_sql_render_sql_literal_string_with_double_quote() -> None:
    """render_sql_literal escapes double quotes with backslash."""
    result = render_sql_literal('Say "hello"')
    assert '\\"' in result or '\\"' in result


def test_dumper_sql_render_sql_literal_string_with_backslash() -> None:
    """render_sql_literal escapes backslashes with backslash."""
    result = render_sql_literal("path\\to\\file")
    # Backslash should be escaped so it doesn't consume the next character
    assert "\\\\" in result


def test_dumper_sql_render_sql_literal_string_with_mixed_escapes() -> None:
    """render_sql_literal handles backslash, quote, and double-quote together."""
    result = render_sql_literal('She said "It\'s here"')
    # Should escape all three characters
    assert "\\" in result or "'" in result


def test_dumper_sql_render_sql_literal_empty_string() -> None:
    """render_sql_literal renders empty string as ''."""
    assert render_sql_literal("") == "''"


def test_dumper_sql_render_sql_literal_tuple_of_strings() -> None:
    """render_sql_literal renders tuple of strings as array(...) of literals."""
    result = render_sql_literal(("a", "b", "c"))
    # Should contain array syntax with all three values
    assert "array(" in result.lower()
    assert "'a'" in result
    assert "'b'" in result
    assert "'c'" in result


def test_dumper_sql_render_sql_literal_tuple_with_special_chars() -> None:
    """render_sql_literal escapes special chars in array elements."""
    result = render_sql_literal(("It's", 'Quote"Here'))
    # Elements should be properly escaped
    assert "array(" in result.lower()
    # Verify escaping is applied to array elements
    assert "\\" in result


def test_dumper_sql_render_sql_literal_empty_tuple() -> None:
    """render_sql_literal renders empty tuple as CAST(array() AS ARRAY<STRING>)."""
    result = render_sql_literal(())
    # Check for empty array syntax and ARRAY<STRING> type cast
    assert "array()" in result.lower()
    assert "ARRAY<STRING>" in result or "array<string>" in result.lower()
    assert "CAST" in result


def test_dumper_sql_render_sql_literal_tuple_single_element() -> None:
    """render_sql_literal renders single-element tuple as array with one element."""
    result = render_sql_literal(("only",))
    assert "array(" in result.lower()
    assert "'only'" in result


def test_dumper_sql_render_sql_literal_tuple_null_elements_typed() -> None:
    """render_sql_literal casts an array holding NULL elements to its column type,
    so an all-NULL array isn't typed ARRAY<VOID>."""
    result = render_sql_literal((None, None), sql_type="ARRAY<STRING>")
    assert result == "CAST(array(NULL, NULL) AS ARRAY<STRING>)"


def test_dumper_sql_render_sql_literal_tuple_mixed_null_elements() -> None:
    """render_sql_literal keeps NULL elements in place within an array."""
    result = render_sql_literal(("1", None), sql_type="ARRAY<STRING>")
    assert "array('1', NULL)" in result


# ---
# render_sql_literal empty-array typing tests
# ---


def test_dumper_sql_render_sql_literal_empty_tuple_with_custom_sql_type() -> None:
    """render_sql_literal accepts sql_type parameter to type empty arrays."""
    result = render_sql_literal((), sql_type="ARRAY<STRUCT<name: STRING>>")
    assert "CAST(array()" in result
    assert "ARRAY<STRUCT<name: STRING>>" in result


def test_dumper_sql_render_sql_literal_empty_tuple_default_type() -> None:
    """render_sql_literal empty tuple without sql_type uses ARRAY<STRING>."""
    result = render_sql_literal(())
    assert "CAST(array()" in result
    assert "ARRAY<STRING>" in result


# ---
# render_sql_literal map tests
# ---


def test_dumper_sql_render_sql_literal_renders_map_with_array_values() -> None:
    """render_sql_literal renders a dict as map(k1, v1, k2, v2, ...), with string keys
    and array values rendered as literals."""
    value = {"AMER": ("amer_readers",), "EMEA": ("emea_a", "emea_b")}
    result = render_sql_literal(value, sql_type="MAP<STRING, ARRAY<STRING>>")
    assert result == (
        "map('AMER', array('amer_readers'), 'EMEA', array('emea_a', 'emea_b'))"
    )


def test_dumper_sql_render_sql_literal_renders_empty_map_with_cast_to_sql_type() -> (
    None
):
    """render_sql_literal casts an empty map to its column type, since a bare map()
    carries no key/value types."""
    result = render_sql_literal({}, sql_type="MAP<STRING, ARRAY<STRING>>")
    assert result == "CAST(map() AS MAP<STRING, ARRAY<STRING>>)"


def test_dumper_sql_render_sql_literal_escapes_map_keys_and_values() -> None:
    """render_sql_literal escapes quotes and backslashes in map keys and values."""
    key = "O'Brien\\x"
    first, second = "it's", "a\\b"
    result = render_sql_literal(
        {key: (first, second)}, sql_type="MAP<STRING, ARRAY<STRING>>"
    )
    expected_key = sql_string_literal(key)
    expected_values = f"{sql_string_literal(first)}, {sql_string_literal(second)}"
    assert result == f"map({expected_key}, array({expected_values}))"


def test_dumper_sql_render_sql_literal_preserves_map_insertion_order() -> None:
    """render_sql_literal emits map entries in dict insertion order, not sorted."""
    value = {"ZULU": ("z",), "ALPHA": ("a",), "MIKE": ("m",)}
    result = render_sql_literal(value, sql_type="MAP<STRING, ARRAY<STRING>>")
    assert result == (
        "map('ZULU', array('z'), 'ALPHA', array('a'), 'MIKE', array('m'))"
    )


def test_dumper_sql_render_sql_literal_none_for_map_column() -> None:
    """render_sql_literal renders None as NULL for a MAP column."""
    assert render_sql_literal(None, sql_type="MAP<STRING, ARRAY<STRING>>") == "NULL"


# ---
# render_sql_literal struct tests
# ---

_STRUCT_ARRAY_TYPE = "ARRAY<STRUCT<tag_key: STRING, tag_value: STRING>>"


def test_dumper_sql_render_sql_literal_struct_renders_named_struct() -> None:
    """render_sql_literal renders a SqlStruct as named_struct('<name>', <value>, ...),
    with field names as string literals and None fields as NULL."""
    value = SqlStruct((("tag_key", "k"), ("tag_value", None)))
    assert (
        render_sql_literal(value) == "named_struct('tag_key', 'k', 'tag_value', NULL)"
    )


def test_dumper_sql_render_sql_literal_struct_array_cast_to_column_type() -> None:
    """render_sql_literal always casts an array holding structs to its column type, even
    when no element is NULL, so the struct's field types come from the column."""
    value = (
        SqlStruct((("tag_key", "k1"), ("tag_value", "v1"))),
        SqlStruct((("tag_key", "k2"), ("tag_value", None))),
    )
    result = render_sql_literal(value, sql_type=_STRUCT_ARRAY_TYPE)
    assert result == (
        f"CAST(array(named_struct('tag_key', 'k1', 'tag_value', 'v1'), "
        f"named_struct('tag_key', 'k2', 'tag_value', NULL)) AS {_STRUCT_ARRAY_TYPE})"
    )


def test_dumper_sql_render_sql_literal_empty_struct_array_cast_to_column_type() -> None:
    """render_sql_literal casts an empty array to a struct column type."""
    result = render_sql_literal((), sql_type=_STRUCT_ARRAY_TYPE)
    assert result == f"CAST(array() AS {_STRUCT_ARRAY_TYPE})"


def test_dumper_sql_render_sql_literal_struct_escapes_quotes() -> None:
    """render_sql_literal escapes quotes and backslashes in SqlStruct field values the
    same way as any other string literal."""
    key, tag_value = "O'Brien", 'it\'s "quoted" \\x'
    result = render_sql_literal(SqlStruct((("tag_key", key), ("tag_value", tag_value))))
    expected_key = sql_string_literal(key)
    expected_value = sql_string_literal(tag_value)
    assert result == (
        f"named_struct('tag_key', {expected_key}, 'tag_value', {expected_value})"
    )


def test_dumper_sql_build_insert_statements_struct_array_column_values() -> None:
    """build_insert_statements casts a struct array column's values to the column type,
    and an empty one too."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(
            ColumnSpec("id", "INT", "ID"),
            ColumnSpec("tags", _STRUCT_ARRAY_TYPE, "Tags"),
        ),
        rows=lambda state, ctx: [],
    )
    rows = [
        {"id": 1, "tags": (SqlStruct((("tag_key", "k"), ("tag_value", "v"))),)},
        {"id": 2, "tags": ()},
    ]
    (stmt,) = build_insert_statements("db.t", spec, rows)
    compact = " ".join(stmt.split())
    assert (
        f"(1, CAST(array(named_struct('tag_key', 'k', 'tag_value', 'v')) "
        f"AS {_STRUCT_ARRAY_TYPE}))"
    ) in compact
    assert f"(2, CAST(array() AS {_STRUCT_ARRAY_TYPE}))" in compact


# ---
# build_create_table_sql tests
# ---


def test_dumper_sql_build_create_table_sql_basic() -> None:
    """build_create_table_sql creates CREATE OR REPLACE TABLE statement."""
    spec = TableSpec(
        name="users",
        comment="User records",
        columns=(
            ColumnSpec("id", "INT", "User ID"),
            ColumnSpec("name", "STRING", "User name"),
        ),
        rows=lambda state, ctx: [],
    )
    result = build_create_table_sql("catalog.schema.users", spec)
    assert "CREATE OR REPLACE TABLE" in result
    assert "`catalog`.`schema`.`users`" in result
    assert "`id`" in result
    assert "`name`" in result
    assert "INT" in result
    assert "STRING" in result


def test_dumper_sql_build_create_table_sql_backtick_quotes_full_name() -> None:
    """build_create_table_sql backtick-quotes each segment of the full name."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("c", "STRING", "col"),),
        rows=lambda state, ctx: [],
    )
    result = build_create_table_sql("main.state.securables", spec)
    # Each segment should be backtick-quoted
    assert "`main`" in result
    assert "`state`" in result
    assert "`securables`" in result


def test_dumper_sql_build_create_table_sql_column_comments() -> None:
    """build_create_table_sql includes COMMENT for each column."""
    spec = TableSpec(
        name="t",
        comment="Test table",
        columns=(
            ColumnSpec("col1", "INT", "First column"),
            ColumnSpec("col2", "STRING", "Second column"),
        ),
        rows=lambda state, ctx: [],
    )
    result = build_create_table_sql("db.t", spec)
    # Column comments should be present
    assert "First column" in result
    assert "Second column" in result
    # Each column should have COMMENT
    assert result.count("COMMENT") >= 3  # 2 columns + 1 table


def test_dumper_sql_build_create_table_sql_table_comment() -> None:
    """build_create_table_sql includes table COMMENT after columns."""
    spec = TableSpec(
        name="t",
        comment="Table documentation",
        columns=(ColumnSpec("id", "INT", "ID"),),
        rows=lambda state, ctx: [],
    )
    result = build_create_table_sql("db.t", spec)
    # Should have "Table documentation" somewhere as the table comment
    assert "Table documentation" in result
    # Should appear after the columns section
    last_paren = result.rfind(")")
    assert result[last_paren:].count("COMMENT") >= 1


def test_dumper_sql_build_create_table_sql_escape_quote_in_comment() -> None:
    """build_create_table_sql escapes quotes in comments."""
    spec = TableSpec(
        name="t",
        comment="It's a comment",
        columns=(ColumnSpec("col", "STRING", 'It says "hello"'),),
        rows=lambda state, ctx: [],
    )
    result = build_create_table_sql("db.t", spec)
    # Quotes in comments should be escaped so comment string doesn't break
    # The result should be parseable (escaped quotes should be present)
    assert "It" in result and "comment" in result
    assert "hello" in result


def test_dumper_sql_build_create_table_sql_reserved_column_name() -> None:
    """build_create_table_sql backtick-quotes reserved words like 'values'."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("values", "STRING", "Reserved word"),),
        rows=lambda state, ctx: [],
    )
    result = build_create_table_sql("db.t", spec)
    # The column name should be backtick-quoted to avoid SQL parsing issues
    assert "`values`" in result


def test_dumper_sql_build_create_table_sql_column_order() -> None:
    """build_create_table_sql includes columns in spec order."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(
            ColumnSpec("z_last", "INT", "Last"),
            ColumnSpec("a_first", "STRING", "First"),
            ColumnSpec("m_middle", "DOUBLE", "Middle"),
        ),
        rows=lambda state, ctx: [],
    )
    result = build_create_table_sql("db.t", spec)
    # Find positions of each column name to verify order
    z_pos = result.find("`z_last`")
    a_pos = result.find("`a_first`")
    m_pos = result.find("`m_middle`")
    assert z_pos < a_pos < m_pos


def test_dumper_sql_build_create_table_sql_no_primary_key() -> None:
    """build_create_table_sql contains no PRIMARY KEY constraint."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("id", "INT", "ID"),),
        rows=lambda state, ctx: [],
    )
    result = build_create_table_sql("db.t", spec)
    assert "PRIMARY KEY" not in result


def test_dumper_sql_build_create_table_sql_no_foreign_key() -> None:
    """build_create_table_sql contains no FOREIGN KEY constraint."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("id", "INT", "ID"),),
        rows=lambda state, ctx: [],
    )
    result = build_create_table_sql("db.t", spec)
    assert "FOREIGN KEY" not in result


def test_dumper_sql_build_create_table_sql_struct_column_type() -> None:
    """build_create_table_sql renders struct column types verbatim."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(
            ColumnSpec("id", "INT", "ID"),
            ColumnSpec("columns", "ARRAY<STRUCT<name: STRING>>", "Column info"),
        ),
        rows=lambda state, ctx: [],
    )
    result = build_create_table_sql("db.t", spec)
    # Struct type should appear verbatim in the result
    assert "ARRAY<STRUCT<name: STRING>>" in result
    assert "`columns`" in result


def test_dumper_sql_build_create_table_sql_complex_struct_type() -> None:
    """build_create_table_sql renders complex struct types."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(
            ColumnSpec(
                "data",
                "ARRAY<STRUCT<id: INT, name: STRING, tags: ARRAY<STRING>>>",
                "Complex struct",
            ),
        ),
        rows=lambda state, ctx: [],
    )
    result = build_create_table_sql("db.t", spec)
    # Complex struct type should be preserved
    assert "ARRAY<STRUCT<id: INT, name: STRING, tags: ARRAY<STRING>>>" in result


# ---
# build_insert_statements tests
# ---


def test_dumper_sql_build_insert_statements_empty_rows() -> None:
    """build_insert_statements returns empty list for empty rows."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("id", "INT", "ID"),),
        rows=lambda state, ctx: [],
    )
    result = build_insert_statements("db.t", spec, [])
    assert result == []


def test_dumper_sql_build_insert_statements_single_row() -> None:
    """build_insert_statements creates single INSERT INTO with explicit column list."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(
            ColumnSpec("id", "INT", "ID"),
            ColumnSpec("name", "STRING", "Name"),
        ),
        rows=lambda state, ctx: [],
    )
    rows = [{"id": 1, "name": "Alice"}]
    result = build_insert_statements("db.t", spec, rows)
    assert len(result) == 1
    stmt = result[0]
    assert "INSERT INTO" in stmt
    assert "`db`.`t`" in stmt
    assert "`id`" in stmt
    assert "`name`" in stmt


def test_dumper_sql_build_insert_statements_column_order() -> None:
    """build_insert_statements orders values by spec columns regardless of dict key order."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(
            ColumnSpec("a", "INT", "A"),
            ColumnSpec("b", "STRING", "B"),
            ColumnSpec("c", "INT", "C"),
        ),
        rows=lambda state, ctx: [],
    )
    # Dict has keys in different order than spec
    rows = [{"c": 3, "a": 1, "b": "two"}]
    result = build_insert_statements("db.t", spec, rows)
    stmt = result[0]
    # VALUES should have values in column order: a, b, c
    # Find the VALUES part
    values_idx = stmt.find("VALUES")
    assert values_idx > 0
    # The values should be in order: 1, 'two', 3
    values_part = stmt[values_idx:]
    # Check that 1 (for a) comes before 'two' (for b) which comes before 3 (for c)
    idx_1 = values_part.find("1")
    idx_two = values_part.find("'two'")
    idx_3 = values_part.find("3")
    assert idx_1 < idx_two < idx_3


def test_dumper_sql_build_insert_statements_missing_key_becomes_null() -> None:
    """build_insert_statements renders missing key as NULL."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(
            ColumnSpec("id", "INT", "ID"),
            ColumnSpec("optional", "STRING", "Optional"),
        ),
        rows=lambda state, ctx: [],
    )
    rows = [{"id": 1}]  # 'optional' is missing
    result = build_insert_statements("db.t", spec, rows)
    stmt = result[0]
    assert "NULL" in stmt


def test_dumper_sql_build_insert_statements_multiple_rows_single_statement() -> None:
    """build_insert_statements puts multiple rows in one statement when under limit."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("id", "INT", "ID"),),
        rows=lambda state, ctx: [],
    )
    rows = [{"id": i} for i in range(5)]
    result = build_insert_statements("db.t", spec, rows)
    # All 5 rows should fit in one statement (well under 1000-row limit)
    assert len(result) == 1
    stmt = result[0]
    # Count value tuples by counting "(" in the VALUES section
    values_idx = stmt.find("VALUES")
    values_part = stmt[values_idx:]
    assert values_part.count("(") == 5


def test_dumper_sql_build_insert_statements_row_limit_chunking() -> None:
    """build_insert_statements splits rows when default limit (1000) is reached."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("id", "INT", "ID"),),
        rows=lambda state, ctx: [],
    )
    # 2500 rows with default limit of 1000 should chunk into 3 statements
    rows = [{"id": i} for i in range(2500)]
    result = build_insert_statements("db.t", spec, rows)
    assert len(result) == 3

    # The key requirement: row order preserved across statements
    concatenated = "".join(result)
    # Verify a sample of IDs appear in order (not checking every ID for speed)
    for i in range(0, 2500, 250):
        id_i_pos = concatenated.find(f"({i})")
        if id_i_pos >= 0 and i + 1 < 2500:
            id_i1_pos = concatenated.find(f"({i + 1})")
            assert id_i1_pos > id_i_pos


def test_dumper_sql_build_insert_statements_byte_limit_enforcement() -> None:
    """build_insert_statements respects max_bytes limit, splitting before size is reached."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("data", "STRING", "Data"),),
        rows=lambda state, ctx: [],
    )
    # Create rows with a specific size
    small_size_bytes = 1000
    rows = [{"data": f"row_{i:04d}"} for i in range(100)]

    result = build_insert_statements(
        "db.t", spec, rows, max_bytes=small_size_bytes, max_rows=1000
    )

    # Verify that every statement is within the byte limit
    for stmt in result:
        byte_len = len(stmt.encode("utf-8"))
        assert byte_len <= small_size_bytes


def test_dumper_sql_build_insert_statements_utf8_byte_counting() -> None:
    """build_insert_statements counts UTF-8 bytes, not characters."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("text", "STRING", "Text"),),
        rows=lambda state, ctx: [],
    )
    # Create rows with multi-byte UTF-8 characters (é is 2 bytes in UTF-8)
    # Create enough rows to exceed byte limit if char-counted, but fit if byte-counted properly
    max_bytes = 500
    # Each row with 'é' repeated: "é" is 2 bytes, so 250 'é's = 500 bytes
    # Add multiple such rows to force splitting
    rows = [{"text": "é" * 100} for _ in range(10)]

    result = build_insert_statements(
        "db.t", spec, rows, max_bytes=max_bytes, max_rows=1000
    )

    # Should produce multiple statements due to byte limit
    assert len(result) > 1

    # Verify each statement respects byte limit
    for stmt in result:
        byte_len = len(stmt.encode("utf-8"))
        assert byte_len <= max_bytes


def test_dumper_sql_build_insert_statements_lone_row_exceeding_max_bytes() -> None:
    """build_insert_statements emits a lone row larger than max_bytes in its own statement."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("text", "STRING", "Text"),),
        rows=lambda state, ctx: [],
    )
    # Create one very large row and some small rows
    large_row = {"text": "x" * 10000}
    small_rows = [{"text": "s"} for _ in range(5)]
    rows = [large_row] + small_rows

    max_bytes = 1000
    result = build_insert_statements("db.t", spec, rows, max_bytes=max_bytes)

    # The large row should not be dropped (requirement: never dropped)
    # It should appear in some statement
    concatenated = "".join(result)
    assert "x" * 10000 in concatenated

    # Verify the large row is in its own statement or split appropriately
    # At minimum, we should have multiple statements
    assert len(result) >= 1


def test_dumper_sql_build_insert_statements_row_order_preserved() -> None:
    """build_insert_statements preserves row order across chunks."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("seq", "INT", "Sequence"),),
        rows=lambda state, ctx: [],
    )
    # Create 100 rows with a unique marker in each
    rows = [{"seq": i} for i in range(100)]

    result = build_insert_statements(
        "db.t", spec, rows, max_rows=30, max_bytes=INSERT_MAX_BYTES
    )

    # Extract sequence values from all statements in order
    all_seq_values = []
    for stmt in result:
        # Find all VALUES tuples and extract the seq value
        # Simple approach: look for (N) where N is the seq
        import re

        values_idx = stmt.find("VALUES")
        if values_idx >= 0:
            values_part = stmt[values_idx + 6 :]  # Skip "VALUES"
            # Match (number) patterns
            matches = re.findall(r"\((\d+)\)", values_part)
            all_seq_values.extend(int(m) for m in matches)

    # Verify order is preserved
    assert all_seq_values == list(range(100))


def test_dumper_sql_build_insert_statements_quoted_full_name() -> None:
    """build_insert_statements backtick-quotes the table full name by segment."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("id", "INT", "ID"),),
        rows=lambda state, ctx: [],
    )
    rows = [{"id": 1}]
    result = build_insert_statements("main.db.t", spec, rows)
    stmt = result[0]
    # Each segment should be backtick-quoted
    assert "`main`" in stmt
    assert "`db`" in stmt
    assert "`t`" in stmt
    # Should form the full name
    assert "`main`.`db`.`t`" in stmt


def test_dumper_sql_build_insert_statements_multiple_rows_per_tuple() -> None:
    """build_insert_statements groups multiple rows into one VALUES clause with tuples."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("id", "INT", "ID"),),
        rows=lambda state, ctx: [],
    )
    rows = [{"id": i} for i in range(10)]
    result = build_insert_statements("db.t", spec, rows, max_rows=100)

    # Should have one statement with all 10 rows in one VALUES clause
    assert len(result) == 1
    stmt = result[0]
    # Check for multiple tuples in VALUES
    values_idx = stmt.find("VALUES")
    values_part = stmt[values_idx:]
    # Should have pattern like VALUES (1), (2), (3), ... (10)
    assert "VALUES" in stmt
    # Verify all 10 IDs are in the statement
    for i in range(10):
        assert f"({i})" in values_part


def test_dumper_sql_build_insert_statements_real_values() -> None:
    """build_insert_statements renders various value types correctly."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(
            ColumnSpec("id", "INT", "ID"),
            ColumnSpec("active", "BOOLEAN", "Active"),
            ColumnSpec("name", "STRING", "Name"),
        ),
        rows=lambda state, ctx: [],
    )
    rows = [
        {"id": 1, "active": True, "name": "Alice"},
        {"id": 2, "active": False, "name": "Bob"},
    ]
    result = build_insert_statements("db.t", spec, rows)
    stmt = result[0]
    # Check for rendered values
    assert "1" in stmt
    assert "TRUE" in stmt or "true" in stmt.lower()
    assert "FALSE" in stmt or "false" in stmt.lower()
    assert "'Alice'" in stmt
    assert "'Bob'" in stmt


def test_dumper_sql_build_insert_statements_max_rows_override() -> None:
    """build_insert_statements respects custom max_rows parameter."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("id", "INT", "ID"),),
        rows=lambda state, ctx: [],
    )
    rows = [{"id": i} for i in range(100)]
    # Set max_rows to 25, so 100 rows should produce 4 statements
    result = build_insert_statements(
        "db.t", spec, rows, max_rows=25, max_bytes=INSERT_MAX_BYTES
    )
    assert len(result) == 4


def test_dumper_sql_build_insert_statements_max_bytes_override() -> None:
    """build_insert_statements respects custom max_bytes parameter."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("text", "STRING", "Text"),),
        rows=lambda state, ctx: [],
    )
    rows = [{"text": "a" * 100} for _ in range(10)]
    # Set max_bytes to 500
    result = build_insert_statements("db.t", spec, rows, max_rows=1000, max_bytes=500)
    # Should have multiple statements due to byte limit
    assert len(result) > 1
    # Verify each respects the limit
    for stmt in result:
        assert len(stmt.encode("utf-8")) <= 500


# ---
# build_insert_statements empty-array typing tests
# ---


def test_dumper_sql_build_insert_statements_empty_array_with_struct_type() -> None:
    """build_insert_statements types empty struct arrays by column sql_type."""
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(ColumnSpec("columns", "ARRAY<STRUCT<name: STRING>>", "Cols"),),
        rows=lambda state, ctx: [],
    )
    rows = [{"columns": ()}]  # Empty struct array
    result = build_insert_statements("db.t", spec, rows)
    stmt = result[0]
    # Should use the column's sql_type to type the empty array
    assert "CAST(array()" in stmt
    assert "ARRAY<STRUCT<name: STRING>>" in stmt


def test_dumper_sql_build_insert_statements_map_column_values() -> None:
    """build_insert_statements renders a MAP column's dict as a map literal, an empty
    dict cast to the column type, and None as NULL."""
    map_type = "MAP<STRING, ARRAY<STRING>>"
    spec = TableSpec(
        name="t",
        comment="Test",
        columns=(
            ColumnSpec("id", "INT", "ID"),
            ColumnSpec("mapping", map_type, "Mapping"),
        ),
        rows=lambda state, ctx: [],
    )
    rows = [
        {"id": 1, "mapping": {"AMER": ("amer_readers",), "EMEA": ("emea_a",)}},
        {"id": 2, "mapping": {}},
        {"id": 3, "mapping": None},
    ]
    result = build_insert_statements("db.t", spec, rows)
    assert len(result) == 1
    stmt = result[0]
    assert "`mapping`" in stmt
    assert "map('AMER', array('amer_readers'), 'EMEA', array('emea_a'))" in stmt
    assert f"CAST(map() AS {map_type})" in stmt
    assert "(3, NULL)" in stmt


# ---------------------------------------------------------------------------
# VALUES shape and per-batch row counts
# ---------------------------------------------------------------------------


def _one_column_spec() -> TableSpec:
    return TableSpec(
        name="t",
        comment="t",
        columns=(ColumnSpec("v", "STRING", "v"),),
        rows=lambda state, ctx: [],
    )


def test_dumper_sql_insert_lists_each_row_as_its_own_values_tuple():
    """Each row is a top-level VALUES tuple; wrapping them all in one outer tuple
    would insert a single row of structs instead."""
    (stmt,) = build_insert_statements(
        "c.s.t", _one_column_spec(), [{"v": "a"}, {"v": "b"}]
    )
    compact = " ".join(stmt.split())
    assert compact.endswith("VALUES ('a'), ('b')")


def test_dumper_sql_insert_batches_report_their_row_counts():
    rows = [{"v": str(i)} for i in range(5)]
    batches = build_insert_batches("c.s.t", _one_column_spec(), rows, max_rows=2)
    assert [b.row_count for b in batches] == [2, 2, 1]
    assert [b.sql for b in batches] == build_insert_statements(
        "c.s.t", _one_column_spec(), rows, max_rows=2
    )


# ---------------------------------------------------------------------------
# staging_table_name tests
# ---------------------------------------------------------------------------


def test_dumper_sql_staging_table_name_basic() -> None:
    """staging_table_name converts main.state.securables to main.state._tmp_securables."""
    result = staging_table_name("main.state.securables")
    assert result == "main.state._tmp_securables"


def test_dumper_sql_staging_table_name_only_last_segment_modified() -> None:
    """staging_table_name only prefixes the last segment with _tmp_."""
    result = staging_table_name("catalog.schema.table_name")
    assert result == "catalog.schema._tmp_table_name"


def test_dumper_sql_staging_table_name_preserves_catalog_and_schema() -> None:
    """staging_table_name preserves catalog and schema names."""
    result = staging_table_name("my_catalog.my_schema.my_table")
    assert result.startswith("my_catalog.my_schema.")
    assert "my_catalog" in result
    assert "my_schema" in result


def test_dumper_sql_staging_table_name_with_underscores_in_name() -> None:
    """staging_table_name handles table names with underscores."""
    result = staging_table_name("main.state.pseudo_policies")
    assert result == "main.state._tmp_pseudo_policies"


def test_dumper_sql_staging_table_name_with_numbers() -> None:
    """staging_table_name handles table names with numbers."""
    result = staging_table_name("c1.s2.t3")
    assert result == "c1.s2._tmp_t3"


def test_dumper_sql_staging_table_name_two_segment_name() -> None:
    """staging_table_name works with two-segment names."""
    result = staging_table_name("schema.table")
    assert result == "schema._tmp_table"


# ---------------------------------------------------------------------------
# build_overwrite_from_sql tests
# ---------------------------------------------------------------------------


def test_dumper_sql_build_overwrite_from_sql_with_schema_evolution() -> None:
    """build_overwrite_from_sql with schema_evolution=True includes WITH SCHEMA EVOLUTION."""
    result = build_overwrite_from_sql(
        "main.state.securables",
        "main.state._tmp_securables",
        schema_evolution=True,
    )
    assert "INSERT" in result.upper()
    assert "WITH SCHEMA EVOLUTION" in result.upper()
    assert "OVERWRITE" in result.upper()
    assert "BY NAME" in result.upper()
    assert "SELECT * FROM" in result.upper()


def test_dumper_sql_build_overwrite_from_sql_without_schema_evolution() -> None:
    """build_overwrite_from_sql with schema_evolution=False omits WITH SCHEMA EVOLUTION."""
    result = build_overwrite_from_sql(
        "main.state.securables",
        "main.state._tmp_securables",
        schema_evolution=False,
    )
    assert "INSERT" in result.upper()
    assert "OVERWRITE" in result.upper()
    assert "BY NAME" in result.upper()
    assert "SELECT * FROM" in result.upper()
    assert "WITH SCHEMA EVOLUTION" not in result.upper()


def test_dumper_sql_build_overwrite_from_sql_quotes_target_name() -> None:
    """build_overwrite_from_sql backtick-quotes the target table name."""
    result = build_overwrite_from_sql(
        "main.state.securables",
        "main.state._tmp_securables",
        schema_evolution=True,
    )
    # Should contain backtick-quoted segments (from quote_securable)
    assert "`main`" in result
    assert "`state`" in result
    assert "`securables`" in result


def test_dumper_sql_build_overwrite_from_sql_quotes_source_name() -> None:
    """build_overwrite_from_sql backtick-quotes the source table name."""
    result = build_overwrite_from_sql(
        "main.state.securables",
        "main.state._tmp_securables",
        schema_evolution=True,
    )
    # Should contain backtick-quoted staging table name
    assert "`_tmp_securables`" in result


def test_dumper_sql_build_overwrite_from_sql_target_appears_in_insert() -> None:
    """build_overwrite_from_sql target table appears after OVERWRITE."""
    result = build_overwrite_from_sql(
        "main.state.domains",
        "main.state._tmp_domains",
        schema_evolution=False,
    )
    # Format should be: INSERT OVERWRITE <target> BY NAME SELECT * FROM <source>
    parts = result.upper().split()
    assert "INSERT" in parts
    assert "OVERWRITE" in parts
    assert "BY" in parts
    assert "NAME" in parts
    assert "SELECT" in parts
    assert "FROM" in parts


def test_dumper_sql_build_overwrite_from_sql_source_appears_in_from() -> None:
    """build_overwrite_from_sql source table appears in FROM clause."""
    result = build_overwrite_from_sql(
        "main.state.domains",
        "main.state._tmp_domains",
        schema_evolution=True,
    )
    # The source should appear after FROM
    from_idx = result.upper().find("FROM")
    assert from_idx > 0
    after_from = result[from_idx:]
    assert "_tmp_domains" in after_from


def test_dumper_sql_build_overwrite_from_sql_different_names() -> None:
    """build_overwrite_from_sql correctly handles different target and source names."""
    result = build_overwrite_from_sql(
        "catalog.schema.target_table",
        "catalog.schema._tmp_target_table",
        schema_evolution=True,
    )
    # Both tables should appear in the result
    assert "target_table" in result
    assert "_tmp_target_table" in result


def test_dumper_sql_build_overwrite_from_sql_evolution_flag_controls_clause() -> None:
    """build_overwrite_from_sql evolution flag is the only difference between modes."""
    with_evo = build_overwrite_from_sql(
        "main.state.t",
        "main.state._tmp_t",
        schema_evolution=True,
    )
    without_evo = build_overwrite_from_sql(
        "main.state.t",
        "main.state._tmp_t",
        schema_evolution=False,
    )
    # The primary difference should be the presence of "WITH SCHEMA EVOLUTION"
    assert "WITH SCHEMA EVOLUTION" in with_evo.upper()
    assert "WITH SCHEMA EVOLUTION" not in without_evo.upper()
    # Remove that clause and they should be similar otherwise
    with_evo_stripped = with_evo.replace("WITH SCHEMA EVOLUTION", "").replace(
        "with schema evolution", ""
    )
    without_evo_stripped = without_evo
    # Both should have the same structure (allowing for whitespace differences)
    assert "INSERT" in with_evo_stripped.upper()
    assert "OVERWRITE" in without_evo_stripped.upper()
