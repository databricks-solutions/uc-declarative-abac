"""Behaviour of dump table selection and its required source reads."""

from dataclasses import fields

import pytest

from abac.dumper import TABLE_SPECS, build_fetch_options, select_table_specs


def _names(specs):
    return tuple(spec.name for spec in specs)


@pytest.mark.parametrize("include", [None, "", "  , ,  "])
def test_dumper_selection_includes_all_tables_when_include_is_unset_or_empty(include):
    assert select_table_specs(include) == TABLE_SPECS


def test_dumper_selection_bounds_tables_by_include_in_spec_order():
    selected = select_table_specs("principals,securables")

    assert _names(selected) == ("securables", "principals")


def test_dumper_selection_removes_excluded_tables_from_default_selection():
    selected = select_table_specs(
        exclude_tables="governed_tag_assigners,group_assumers"
    )

    assert _names(selected) == tuple(
        spec.name
        for spec in TABLE_SPECS
        if spec.name not in {"governed_tag_assigners", "group_assumers"}
    )


def test_dumper_selection_applies_exclusion_within_include_bound():
    selected = select_table_specs("principals,securables", "principals,group_assumers")

    assert _names(selected) == ("securables",)


def test_dumper_selection_normalizes_csv_whitespace_duplicates_and_empty_segments():
    selected = select_table_specs(
        " principals, securables,principals, ,", " securables,securables, "
    )

    assert _names(selected) == ("principals",)


@pytest.mark.parametrize(
    ("include", "exclude"),
    [
        ("not_a_table", None),
        (None, "not_a_table"),
        ("not_a_table", "not_a_table"),
        ("Principals", None),
        ("main.state.principals", None),
    ],
)
def test_dumper_selection_rejects_unknown_names_even_when_also_excluded(
    include, exclude
):
    with pytest.raises(ValueError) as exc_info:
        select_table_specs(include, exclude)

    message = str(exc_info.value)
    assert (include or exclude) in message
    assert "principals" in message


def test_dumper_selection_allows_exclusions_to_remove_the_entire_selection():
    assert select_table_specs("principals", "principals") == ()


@pytest.mark.parametrize(
    ("table", "enabled"),
    [
        ("securables", {"securables", "principals"}),
        ("function_rules", {"securables", "principals"}),
        ("securable_tags", {"tags"}),
        ("securable_privileges", {"privileges", "securables", "principals"}),
        ("abac_policies", {"policies", "principals"}),
        ("pseudo_policies", {"principals"}),
        ("governed_tags", {"governed_tags"}),
        (
            "governed_tag_assigners",
            {"governed_tags", "governed_tag_assigners", "principals"},
        ),
        ("domains", {"domains", "principals"}),
        ("principals", {"principals"}),
        ("group_members", {"group_members", "principals"}),
        ("group_assumers", {"group_assumers", "principals"}),
    ],
)
def test_dumper_selection_enables_only_required_sources_for_a_table(table, enabled):
    specs = tuple(spec for spec in TABLE_SPECS if spec.name == table)

    options = build_fetch_options(specs)

    assert {
        field.name for field in fields(options) if getattr(options, field.name)
    } == enabled


def test_dumper_selection_function_rules_requires_principals():
    """function_rules resolves rule principals to internal ids, so selecting it
    requests the principal inventory."""
    specs = tuple(spec for spec in TABLE_SPECS if spec.name == "function_rules")

    options = build_fetch_options(specs)

    assert options.principals is True


def test_dumper_selection_disables_all_sources_for_no_tables():
    options = build_fetch_options(())

    assert not any(getattr(options, field.name) for field in fields(options))


def test_dumper_selection_preserves_full_fetch_when_all_tables_selected():
    options = build_fetch_options(TABLE_SPECS)

    assert all(getattr(options, field.name) for field in fields(options))
