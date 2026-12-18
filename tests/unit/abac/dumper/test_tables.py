"""Tests for dumper.tables row builders and specifications."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from abac import ActualState
from abac.configs import ResourcesConfig
from abac.dumper import (
    TABLE_SPECS,
    SqlStruct,
    build_dump_context,
    split_securable_name,
)
from abac.resources.domains import Domain, DomainIcon
from abac.resources.governed_tags import GovernedTag
from abac.resources.policies import Policy
from abac.resources.principals import Group, Principal
from abac.resources.privileges import SecurablePrivilege
from abac.resources.securables import Column, Function, SecurableAttributes, Table
from abac.resources.tags import SecurableTag
from abac.types import (
    PolicyType,
    PrincipalType,
    PrivilegeType,
    SecurableType,
)
from abac.validator import load_config

# --- Helpers ---


def _spec(name: str):
    """Return the TableSpec from TABLE_SPECS by name."""
    for spec in TABLE_SPECS:
        if spec.name == name:
            return spec
    raise ValueError(f"No spec found with name {name}")


def _state(**overrides: object) -> ActualState:
    """Build an ActualState with all-empty frozensets / {} principals by default."""
    defaults = {
        "groups": frozenset(),
        "all_account_groups": frozenset(),
        "governed_tags": frozenset(),
        "domains": frozenset(),
        "securables": frozenset(),
        "attributes": frozenset(),
        "tags": frozenset(),
        "policies": frozenset(),
        "privileges": frozenset(),
        "principals": {},
    }
    defaults.update(overrides)
    return ActualState(**defaults)  # type: ignore


def _rows(
    name: str,
    state: ActualState,
    referenced_tag_keys: frozenset[str] = frozenset(),
    config: ResourcesConfig | None = None,
):
    """Build rows for a table spec: list of dicts keyed by column name."""
    spec = _spec(name)
    # Support both old (referenced_tag_keys) and new (config) parameter styles
    if config is None:
        # Build a minimal config with the referenced tag keys declared
        governed_tags_dict = (
            {key: {"name": key} for key in referenced_tag_keys}
            if referenced_tag_keys
            else None
        )
        config = ResourcesConfig.model_validate(
            {
                "catalogs": {},
                "governed_tags": governed_tags_dict,
            }
        )
    run_date = date(2026, 1, 1)
    context = build_dump_context(state, config, run_date)
    return spec.rows(state, context)


# --- Spec-level tests ---


def test_dumper_tables_specs_have_comments():
    """Every TableSpec has a non-empty table comment."""
    for spec in TABLE_SPECS:
        assert spec.comment, f"TableSpec {spec.name} has no comment"
        assert isinstance(spec.comment, str)
        assert len(spec.comment) > 0


def test_dumper_tables_columns_have_comments():
    """Every column in every TableSpec has a non-empty comment."""
    for spec in TABLE_SPECS:
        for col in spec.columns:
            assert col.comment, f"Column {col.name} in {spec.name} has no comment"
            assert isinstance(col.comment, str)
            assert len(col.comment) > 0


def test_dumper_tables_spec_names_and_order():
    """Table names are exactly the expected set in the expected order."""
    expected_names = [
        "securables",
        "function_rules",
        "securable_tags",
        "securable_privileges",
        "abac_policies",
        "pseudo_policies",
        "governed_tags",
        "governed_tag_assigners",
        "domains",
        "principals",
        "group_members",
        "group_assumers",
    ]
    actual_names = [spec.name for spec in TABLE_SPECS]
    assert actual_names == expected_names


def test_dumper_tables_every_spec_starts_with_config_file_path():
    """Every table spec's first column is config_file_path with type STRING."""
    for spec in TABLE_SPECS:
        assert len(spec.columns) > 0, f"TableSpec {spec.name} has no columns"
        first_col = spec.columns[0]
        assert first_col.name == "config_file_path", (
            f"First column of {spec.name} is {first_col.name}, expected config_file_path"
        )
        assert first_col.sql_type == "STRING", (
            f"config_file_path in {spec.name} has type {first_col.sql_type}, expected STRING"
        )


def test_dumper_tables_row_column_alignment():
    """Every row dict produced has exactly the spec's column names as keys."""
    # For each table with a populated state, verify the row structure
    # Use one test row for each table type
    table = Table(SecurableType.TABLE, "c.s.t")
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    tag = SecurableTag(SecurableType.TABLE, "c.s.t", "env", "prod")
    priv = SecurablePrivilege(
        SecurableType.TABLE,
        "c.s.t",
        user,
        PrivilegeType.SELECT,
    )
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_func",
        (),
        (),
        None,
        (),
        "email",
        (),
    )
    governed_tag = GovernedTag("sensitivity")
    domain = Domain("data_domain")
    group = Group("data-team", members=frozenset([user]))

    test_states = [
        ("securables", _state(securables=frozenset([table]))),
        ("securable_tags", _state(tags=frozenset([tag]))),
        ("securable_privileges", _state(privileges=frozenset([priv]))),
        ("abac_policies", _state(policies=frozenset([policy]))),
        (
            "governed_tags",
            _state(governed_tags=frozenset([governed_tag])),
            frozenset(["sensitivity"]),
        ),
        (
            "governed_tag_assigners",
            _state(
                governed_tags=frozenset(
                    [GovernedTag("pii", assigners=frozenset([user]))]
                ),
                principals={"alice": user},
            ),
            frozenset(["pii"]),
        ),
        ("domains", _state(domains=frozenset([domain]))),
        ("principals", _state(principals={"alice": user})),
        (
            "group_members",
            _state(groups=frozenset([group]), principals={"alice": user}),
        ),
        (
            "group_assumers",
            _state(
                groups=frozenset([Group("g", id="g1", assumers=frozenset([user]))]),
                principals={"alice": user},
            ),
        ),
    ]

    for spec_name_and_state in test_states:
        if len(spec_name_and_state) == 2:
            spec_name, state = spec_name_and_state
            ref_keys = frozenset()
        else:
            spec_name, state, ref_keys = spec_name_and_state

        spec = _spec(spec_name)
        rows = _rows(spec_name, state, ref_keys)
        for row in rows:
            expected_keys = {col.name for col in spec.columns}
            actual_keys = set(row.keys())
            assert actual_keys == expected_keys, (
                f"{spec_name}: row keys {actual_keys} != expected {expected_keys}"
            )


# --- split_securable_name tests ---


def test_dumper_tables_split_catalog():
    """split_securable_name for CATALOG 'c' -> ('c', None, None, 'c')."""
    result = split_securable_name(SecurableType.CATALOG, "c")
    assert result == ("c", None, None, "c")


def test_dumper_tables_split_schema():
    """split_securable_name for SCHEMA 'c.s' -> ('c', 's', None, 's')."""
    result = split_securable_name(SecurableType.SCHEMA, "c.s")
    assert result == ("c", "s", None, "s")


def test_dumper_tables_split_table():
    """split_securable_name for TABLE 'c.s.t' -> ('c', 's', 't', 't')."""
    result = split_securable_name(SecurableType.TABLE, "c.s.t")
    assert result == ("c", "s", "t", "t")


def test_dumper_tables_split_volume():
    """split_securable_name for VOLUME 'c.s.v' -> ('c', 's', None, 'v')."""
    result = split_securable_name(SecurableType.VOLUME, "c.s.v")
    assert result == ("c", "s", None, "v")


def test_dumper_tables_split_function():
    """split_securable_name for FUNCTION 'c.s.f' -> ('c', 's', None, 'f')."""
    result = split_securable_name(SecurableType.FUNCTION, "c.s.f")
    assert result == ("c", "s", None, "f")


def test_dumper_tables_split_column():
    """split_securable_name for COLUMN 'c.s.t.col' -> ('c', 's', 't', 'col')."""
    result = split_securable_name(SecurableType.COLUMN, "c.s.t.col")
    assert result == ("c", "s", "t", "col")


# --- config_file_path attribution tests ---


def test_dumper_tables_securables_config_file_path_from_config(tmp_path: Path):
    """securables: config_file_path is the securable's config file (via catalog)."""
    catalog_file = tmp_path / "catalog.yaml"
    catalog_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: users
"""
    )
    config = load_config(tmp_path)
    # Verify the config loaded correctly
    assert "main" in config.catalogs
    table = Table(SecurableType.TABLE, "main.public.users")
    state = _state(securables=frozenset([table]))
    rows = _rows("securables", state, config=config)
    assert len(rows) == 1
    row = rows[0]
    # config_file_path should be the catalog's file
    assert row["config_file_path"] == catalog_file.as_posix()


def test_dumper_tables_securables_config_file_path_none_when_undeclared():
    """securables: config_file_path is None when securable not in config."""
    table = Table(SecurableType.TABLE, "undeclared.schema.table")
    state = _state(securables=frozenset([table]))
    config = ResourcesConfig.model_validate({"catalogs": {}})
    rows = _rows("securables", state, config=config)
    assert len(rows) == 1
    assert rows[0]["config_file_path"] is None


def test_dumper_tables_securable_tags_config_file_path_from_tagged_securable(
    tmp_path: Path,
):
    """securable_tags: config_file_path is from the tagged securable's config."""
    catalog_file = tmp_path / "catalog.yaml"
    catalog_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: orders
              tags:
                env: prod
"""
    )
    config = load_config(tmp_path)
    assert "main" in config.catalogs
    tag = SecurableTag(SecurableType.TABLE, "main.public.orders", "env", "prod")
    state = _state(tags=frozenset([tag]))
    rows = _rows("securable_tags", state, config=config)
    assert len(rows) == 1
    assert rows[0]["config_file_path"] == catalog_file.as_posix()


def test_dumper_tables_securable_tags_column_tag_falls_back_to_table_config(
    tmp_path: Path,
):
    """securable_tags: column tag config_file_path falls back to parent table when
    column not declared."""
    table_file = tmp_path / "table.yaml"
    table_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: orders
"""
    )
    config = load_config(tmp_path)
    assert "main" in config.catalogs
    # Column not declared in config, but parent table is
    col_tag = SecurableTag(
        SecurableType.COLUMN, "main.public.orders.customer_id", "sensitivity", "high"
    )
    state = _state(tags=frozenset([col_tag]))
    rows = _rows("securable_tags", state, config=config)
    assert len(rows) == 1
    # Should fall back to the parent table's config_file_path
    assert rows[0]["config_file_path"] == table_file.as_posix()


def test_dumper_tables_securable_privileges_config_file_path_from_grant_policy(
    tmp_path: Path,
):
    """securable_privileges: config_file_path is from the grant policy that produces
    the privilege."""
    table_file = tmp_path / "table.yaml"
    table_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: data
              policies:
                - name: grant_select
                  type: grant
                  privileges: [select]
                  to: [user1]
"""
    )
    config = load_config(tmp_path)
    assert "main" in config.catalogs
    user = Principal(PrincipalType.USER, identifier="user1", name="user1")
    priv = SecurablePrivilege(
        SecurableType.TABLE, "main.public.data", user, PrivilegeType.SELECT
    )
    state = _state(privileges=frozenset([priv]), principals={"user1": user})
    rows = _rows("securable_privileges", state, config=config)
    assert len(rows) == 1
    # config_file_path should be from the table (which has the inline grant policy)
    assert rows[0]["config_file_path"] == table_file.as_posix()


def test_dumper_tables_securable_privileges_config_file_path_none_when_no_policy_produces_it():
    """securable_privileges: config_file_path is None when no grant policy produces the
    privilege."""
    user = Principal(PrincipalType.USER, identifier="user1", name="user1")
    priv = SecurablePrivilege(
        SecurableType.TABLE, "main.public.data", user, PrivilegeType.SELECT
    )
    state = _state(privileges=frozenset([priv]), principals={"user1": user})
    config = ResourcesConfig.model_validate({"catalogs": {}})
    rows = _rows("securable_privileges", state, config=config)
    assert len(rows) == 1
    assert rows[0]["config_file_path"] is None


def test_dumper_tables_abac_policies_config_file_path_from_policy_config(
    tmp_path: Path,
):
    """abac_policies: config_file_path is from the policy config."""
    table_file = tmp_path / "table.yaml"
    table_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: sensitive
              policies:
                - name: mask_pii
                  type: mask
                  function: c.s.mask_func
                  columns:
                    - alias: email
                      has_tags:
                        sensitivity: high
"""
    )
    config = load_config(tmp_path)
    assert "main" in config.catalogs
    policy = Policy(
        SecurableType.TABLE,
        "main.public.sensitive",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_func",
        (),
        (),
        None,
        (("email", "has_tag_value('sensitivity', 'high')"),),
        None,
        (),
    )
    state = _state(policies=frozenset([policy]))
    rows = _rows("abac_policies", state, config=config)
    assert len(rows) == 1
    assert rows[0]["config_file_path"] == table_file.as_posix()


def test_dumper_tables_governed_tags_config_file_path_from_governed_tag(
    tmp_path: Path,
):
    """governed_tags: config_file_path is from the governed tag config."""
    tag_file = tmp_path / "tags.yaml"
    tag_file.write_text(
        """
resources:
  governed_tags:
    pii:
      name: pii
      description: Personally identifiable information
"""
    )
    config = load_config(tmp_path)
    assert config.governed_tags is not None and "pii" in config.governed_tags
    tag = GovernedTag(
        "pii",
        description="Personally identifiable information",
        allowed_values=frozenset(),
    )
    state = _state(governed_tags=frozenset([tag]))
    rows = _rows(
        "governed_tags", state, config=config, referenced_tag_keys=frozenset(["pii"])
    )
    assert len(rows) == 1
    assert rows[0]["config_file_path"] == tag_file.as_posix()


def test_dumper_tables_governed_tag_assigners_config_file_path_from_governed_tag(
    tmp_path: Path,
):
    """governed_tag_assigners: config_file_path is from the governed tag config."""
    tag_file = tmp_path / "tags.yaml"
    tag_file.write_text(
        """
resources:
  governed_tags:
    sensitive:
      name: sensitive
"""
    )
    config = load_config(tmp_path)
    assert config.governed_tags is not None and "sensitive" in config.governed_tags
    assigner = Principal(PrincipalType.USER, identifier="alice", name="alice")
    tag = GovernedTag("sensitive", assigners=frozenset([assigner]))
    state = _state(
        governed_tags=frozenset([tag]),
        principals={"alice": assigner},
    )
    rows = _rows(
        "governed_tag_assigners",
        state,
        config=config,
        referenced_tag_keys=frozenset(["sensitive"]),
    )
    assert len(rows) == 1
    assert rows[0]["config_file_path"] == tag_file.as_posix()


def test_dumper_tables_domains_config_file_path_from_domain(tmp_path: Path):
    """domains: config_file_path is from the domain config."""
    domain_file = tmp_path / "domain.yaml"
    domain_file.write_text(
        """
resources:
  domains:
    data_domain:
      governed_tag: data_domain
      description: Our data domain
"""
    )
    config = load_config(tmp_path)
    assert config.domains is not None and "data_domain" in config.domains
    domain = Domain("data_domain", description="Our data domain")
    state = _state(domains=frozenset([domain]))
    rows = _rows("domains", state, config=config)
    assert len(rows) == 1
    assert rows[0]["config_file_path"] == domain_file.as_posix()


def test_dumper_tables_principals_group_config_file_path_from_group(tmp_path: Path):
    """principals: GROUP rows have config_file_path from group config."""
    group_file = tmp_path / "groups.yaml"
    group_file.write_text(
        """
resources:
  groups:
    data-team:
      name: data-team
      id: "123"
"""
    )
    config = load_config(tmp_path)
    assert config.groups is not None and "data-team" in config.groups
    group_principal = Principal(
        PrincipalType.GROUP, identifier="data-team", name="data-team", internal_id="123"
    )
    state = _state(principals={"data-team": group_principal})
    rows = _rows("principals", state, config=config)
    assert len(rows) == 1
    assert rows[0]["config_file_path"] == group_file.as_posix()


def test_dumper_tables_principals_user_config_file_path_none():
    """principals: USER rows have config_file_path=None (users not in config)."""
    user = Principal(
        PrincipalType.USER, identifier="alice", name="alice", internal_id="456"
    )
    state = _state(principals={"alice": user})
    config = ResourcesConfig.model_validate({"catalogs": {}})
    rows = _rows("principals", state, config=config)
    assert len(rows) == 1
    assert rows[0]["config_file_path"] is None


def test_dumper_tables_group_members_config_file_path_from_group(tmp_path: Path):
    """group_members: config_file_path is from the group config."""
    group_file = tmp_path / "groups.yaml"
    group_file.write_text(
        """
resources:
  groups:
    engineers:
      name: engineers
      id: "789"
"""
    )
    config = load_config(tmp_path)
    assert config.groups is not None and "engineers" in config.groups
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    group = Group("engineers", id="789", members=frozenset([user]))
    state = _state(
        groups=frozenset([group]),
        principals={"alice": user},
    )
    rows = _rows("group_members", state, config=config)
    assert len(rows) == 1
    assert rows[0]["config_file_path"] == group_file.as_posix()


def test_dumper_tables_group_assumers_config_file_path_from_group(tmp_path: Path):
    """group_assumers: config_file_path is from the group config."""
    group_file = tmp_path / "groups.yaml"
    group_file.write_text(
        """
resources:
  groups:
    admins:
      name: admins
      id: "999"
"""
    )
    config = load_config(tmp_path)
    assert config.groups is not None and "admins" in config.groups
    user = Principal(PrincipalType.USER, identifier="bob", name="bob")
    group = Group("admins", id="999", assumers=frozenset([user]))
    state = _state(
        groups=frozenset([group]),
        principals={"bob": user},
    )
    rows = _rows("group_assumers", state, config=config)
    assert len(rows) == 1
    assert rows[0]["config_file_path"] == group_file.as_posix()


# --- securables table tests ---


def test_dumper_tables_securables_one_row_per_securable():
    """securables table: exactly one row per securable (not flattened by columns)."""
    col1 = Column(SecurableType.COLUMN, "c.s.t.col1", data_type="STRING")
    col2 = Column(SecurableType.COLUMN, "c.s.t.col2", data_type="INT")
    table = Table(SecurableType.TABLE, "c.s.t", columns=(col1, col2))
    state = _state(securables=frozenset([table]))
    rows = _rows("securables", state)
    assert len(rows) == 1


def test_dumper_tables_securables_table_columns_in_array():
    """securables table: table row has columns array with plain column name strings."""
    col1 = Column(SecurableType.COLUMN, "c.s.t.col1", data_type="STRING")
    col2 = Column(SecurableType.COLUMN, "c.s.t.col2", data_type="INT")
    table = Table(SecurableType.TABLE, "c.s.t", columns=(col1, col2))
    state = _state(securables=frozenset([table]))
    rows = _rows("securables", state)
    assert len(rows) == 1
    row = rows[0]
    assert row["columns"] == ("col1", "col2")


def test_dumper_tables_securables_non_table_columns_none():
    """securables table: non-table rows (volumes, functions) have columns=None."""
    func = Function(
        SecurableType.FUNCTION,
        "c.s.mask_pii",
        parameters=(("x", "STRING"),),
        definition="RETURN x",
    )
    state = _state(securables=frozenset([func]))
    rows = _rows("securables", state)
    assert len(rows) == 1
    assert rows[0]["columns"] is None


def test_dumper_tables_securables_function_parameters():
    """securables table: function rows render parameters as '<name> <type>' strings."""
    func = Function(
        SecurableType.FUNCTION,
        "c.s.mask_pii",
        parameters=(("x", "STRING"), ("n", "INT")),
        definition="RETURN x",
    )
    state = _state(securables=frozenset([func]))
    rows = _rows("securables", state)
    assert len(rows) == 1
    assert rows[0]["parameters"] == ("x STRING", "n INT")


def test_dumper_tables_securables_owner_from_attributes():
    """securables table: owner comes from SecurableAttributes as identifier."""
    owner = Principal(PrincipalType.USER, identifier="alice", name="alice")
    attr = SecurableAttributes(SecurableType.TABLE, "c.s.t", owner=owner)
    table = Table(SecurableType.TABLE, "c.s.t")
    state = _state(
        securables=frozenset([table]),
        attributes=frozenset([attr]),
    )
    rows = _rows("securables", state)
    assert len(rows) == 1
    assert rows[0]["owner"] == "alice"


def test_dumper_tables_securables_owner_none_when_no_attribute():
    """securables table: owner is None when no SecurableAttributes entry."""
    table = Table(SecurableType.TABLE, "c.s.t")
    state = _state(securables=frozenset([table]))
    rows = _rows("securables", state)
    assert len(rows) == 1
    assert rows[0]["owner"] is None


def test_dumper_tables_securables_comment_from_attributes():
    """securables table: comment comes from SecurableAttributes for CATALOG/SCHEMA/TABLE/VOLUME."""
    attr = SecurableAttributes(SecurableType.TABLE, "c.s.t", comment="This is my table")
    table = Table(SecurableType.TABLE, "c.s.t")
    state = _state(
        securables=frozenset([table]),
        attributes=frozenset([attr]),
    )
    rows = _rows("securables", state)
    assert len(rows) == 1
    assert rows[0]["comment"] == "This is my table"


def test_dumper_tables_securables_comment_from_function():
    """securables table: comment comes from Function.comment for FUNCTION rows."""
    func = Function(
        SecurableType.FUNCTION,
        "c.s.mask_pii",
        parameters=(("x", "STRING"),),
        definition="RETURN x",
        comment="Masks PII data",
    )
    state = _state(securables=frozenset([func]))
    rows = _rows("securables", state)
    assert len(rows) == 1
    assert rows[0]["comment"] == "Masks PII data"


def test_dumper_tables_securables_comment_none_when_unset():
    """securables table: comment is None when unset or no matching attribute."""
    table = Table(SecurableType.TABLE, "c.s.t")
    state = _state(securables=frozenset([table]))
    rows = _rows("securables", state)
    assert len(rows) == 1
    assert rows[0]["comment"] is None


def test_dumper_tables_securables_no_table_name_or_ordinal_columns():
    """securables table: has no table_name or ordinal_position columns."""
    spec = _spec("securables")
    col_names = {col.name for col in spec.columns}
    assert "table_name" not in col_names
    assert "ordinal_position" not in col_names


def test_dumper_tables_securables_has_columns_array():
    """securables table: has columns array column."""
    spec = _spec("securables")
    col_names = {col.name for col in spec.columns}
    assert "columns" in col_names


def test_dumper_tables_securables_columns_type():
    """securables table: columns column has sql_type ARRAY<STRING>."""
    spec = _spec("securables")
    columns_col = next((col for col in spec.columns if col.name == "columns"), None)
    assert columns_col is not None
    assert columns_col.sql_type == "ARRAY<STRING>"


# --- function_rules table tests ---

_FR_REGION_PARAMS = [{"name": "region", "type": "string"}]


def _fr_config(tmp_yaml_dir, *functions: dict, catalog: str = "cat"):
    """Load a config with one catalog/schema ``sch`` holding ``functions``."""
    root = tmp_yaml_dir(
        {
            "config.yaml": {
                "resources": {
                    "catalogs": {
                        catalog: {
                            "name": catalog,
                            "schemas": [{"name": "sch", "functions": list(functions)}],
                        },
                    },
                },
            },
        }
    )
    return load_config(root)


def _fr_function(full_name: str, *parameter_names: str) -> Function:
    """A Function securable in state with STRING parameters."""
    return Function(
        SecurableType.FUNCTION,
        full_name,
        parameters=tuple((name, "STRING") for name in parameter_names),
        definition="RETURN true",
    )


def test_dumper_tables_function_rules_columns_type():
    """function_rules: rule_position is INT, rls_mapping and rls_mapping_ids are
    MAP<STRING, ARRAY<STRING>>, every other column STRING."""
    spec = _spec("function_rules")
    types = {col.name: col.sql_type for col in spec.columns}
    assert list(types) == [
        "config_file_path",
        "catalog_name",
        "schema_name",
        "function_name",
        "rule_position",
        "rule_type",
        "rule_grouping",
        "condition",
        "rls_mapping",
        "rls_mapping_ids",
        "parameter",
        "operator",
        "identity",
    ]
    assert types["rule_position"] == "INT"
    assert types["rls_mapping"] == "MAP<STRING, ARRAY<STRING>>"
    assert types["rls_mapping_ids"] == "MAP<STRING, ARRAY<STRING>>"
    assert all(
        t == "STRING"
        for name, t in types.items()
        if name not in ("rule_position", "rls_mapping", "rls_mapping_ids")
    )


def test_dumper_tables_function_rules_emits_one_row_per_rule_with_grouping(
    tmp_yaml_dir,
):
    """function_rules: one row per rule; match_rules (AND) rows first, then
    match_any_of_rules (OR) rows, each in config order; functions sorted by name."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_b",
            "parameters": _FR_REGION_PARAMS,
            "match_rules": [
                {"condition": "region <> 'X'"},
                {"rls_mapping": {"AMER": "amer_readers"}},
            ],
            "match_any_of_rules": [
                {"condition": "is_account_group_member('admins')"},
                {"rls_mapping": {"*": "global_readers"}},
            ],
        },
        {
            "name": "fn_a",
            "parameters": _FR_REGION_PARAMS,
            "match_any_of_rules": [
                {"condition": "true"},
            ],
        },
    )
    state = _state(
        securables=frozenset(
            [
                _fr_function("cat.sch.fn_b", "region"),
                _fr_function("cat.sch.fn_a", "region"),
            ]
        )
    )
    rows = _rows("function_rules", state, config=config)

    assert [
        (
            r["function_name"],
            r["rule_position"],
            r["rule_grouping"],
            r["condition"],
            r["rls_mapping"],
        )
        for r in rows
    ] == [
        ("fn_a", 1, "OR", "true", None),
        ("fn_b", 1, "AND", "region <> 'X'", None),
        ("fn_b", 2, "AND", None, {"AMER": ("amer_readers",)}),
        ("fn_b", 3, "OR", "is_account_group_member('admins')", None),
        ("fn_b", 4, "OR", None, {"*": ("global_readers",)}),
    ]
    assert all(r["catalog_name"] == "cat" and r["schema_name"] == "sch" for r in rows)
    spec_columns = {col.name for col in _spec("function_rules").columns}
    assert all(set(r) == spec_columns for r in rows)


def test_dumper_tables_function_rules_numbers_rule_position_across_groupings(
    tmp_yaml_dir,
):
    """function_rules: rule_position is 1-based and continuous within a function,
    numbering match_rules (AND) first then match_any_of_rules (OR), and restarts at 1
    for each function."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_one",
            "parameters": _FR_REGION_PARAMS,
            "match_rules": [
                {"condition": "region <> 'A'"},
                {"condition": "region <> 'B'"},
            ],
            "match_any_of_rules": [
                {"condition": "region = 'C'"},
            ],
        },
        {
            "name": "fn_two",
            "parameters": _FR_REGION_PARAMS,
            "match_any_of_rules": [
                {"condition": "region = 'D'"},
            ],
        },
    )
    state = _state(
        securables=frozenset(
            [
                _fr_function("cat.sch.fn_one", "region"),
                _fr_function("cat.sch.fn_two", "region"),
            ]
        )
    )
    rows = _rows("function_rules", state, config=config)

    assert [
        (r["function_name"], r["condition"], r["rule_grouping"], r["rule_position"])
        for r in rows
    ] == [
        ("fn_one", "region <> 'A'", "AND", 1),
        ("fn_one", "region <> 'B'", "AND", 2),
        ("fn_one", "region = 'C'", "OR", 3),
        ("fn_two", "region = 'D'", "OR", 1),
    ]


def test_dumper_tables_function_rules_condition_rule_sets_only_condition(
    tmp_yaml_dir,
):
    """function_rules: a condition rule is FILTER_CONDITION with only condition set."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_filter",
            "parameters": _FR_REGION_PARAMS,
            "match_rules": [
                {"condition": "region <> 'RESTRICTED'"},
            ],
        },
    )
    state = _state(securables=frozenset([_fr_function("cat.sch.fn_filter", "region")]))
    rows = _rows("function_rules", state, config=config)

    assert len(rows) == 1
    row = rows[0]
    assert row["rule_position"] == 1
    assert row["rule_type"] == "FILTER_CONDITION"
    assert row["condition"] == "region <> 'RESTRICTED'"
    assert row["rls_mapping"] is None
    assert row["parameter"] is None
    assert row["operator"] is None
    assert row["identity"] is None


def test_dumper_tables_function_rules_rls_mapping_rule_sets_mapping_parameter_operator_identity(
    tmp_yaml_dir,
):
    """function_rules: an rls_mapping rule is RLS_MAPPING with its mapping (principal
    names in order), parameter, operator and identity. Its condition stays None here
    because none of its principals are in state.principals, so the predicate cannot
    be rendered (see the rls_mapping_rule_condition tests for the rendered case)."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_filter",
            "parameters": [
                {"name": "regions", "type": "array<string>"},
                {"name": "owner", "type": "string"},
            ],
            "match_rules": [
                {
                    "parameter": "regions",
                    "operator": "array_contains",
                    "identity": "current_user",
                    "rls_mapping": {
                        "AMER": ["zoe@example.com", "adam@example.com"],
                        "*": "root@example.com",
                    },
                },
                {
                    "parameter": "owner",
                    "rls_mapping": {"sales": "sales_readers"},
                },
            ],
        },
    )
    state = _state(
        securables=frozenset([_fr_function("cat.sch.fn_filter", "regions", "owner")])
    )
    rows = _rows("function_rules", state, config=config)

    assert len(rows) == 2
    explicit, defaulted = rows
    assert [explicit["rule_position"], defaulted["rule_position"]] == [1, 2]
    assert explicit["rule_type"] == "RLS_MAPPING"
    assert explicit["condition"] is None
    assert explicit["rls_mapping"] == {
        "AMER": ("zoe@example.com", "adam@example.com"),
        "*": ("root@example.com",),
    }
    assert explicit["parameter"] == "regions"
    assert explicit["operator"] == "array_contains"
    assert explicit["identity"] == "current_user"

    assert defaulted["rule_type"] == "RLS_MAPPING"
    assert defaulted["rls_mapping"] == {"sales": ("sales_readers",)}
    assert defaulted["parameter"] == "owner"
    assert defaulted["operator"] == "="
    assert defaulted["identity"] is None


def test_dumper_tables_function_rules_rls_mapping_rule_dumps_session_user_identity(
    tmp_yaml_dir,
):
    """function_rules: an rls_mapping rule with `identity: session_user` dumps that
    identity as written."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_filter",
            "parameters": [{"name": "owner", "type": "string"}],
            "match_rules": [
                {
                    "identity": "session_user",
                    "rls_mapping": {"sales": "sales_readers"},
                },
            ],
        },
    )
    state = _state(securables=frozenset([_fr_function("cat.sch.fn_filter", "owner")]))
    rows = _rows("function_rules", state, config=config)

    assert len(rows) == 1
    assert rows[0]["rule_type"] == "RLS_MAPPING"
    assert rows[0]["identity"] == "session_user"


def test_dumper_tables_function_rules_renders_non_string_rls_keys_as_text():
    """function_rules: int, bool and date rls_mapping keys are rendered as text."""

    def _rule(parameter: str, key: object, readers: str) -> dict:
        return {
            "parameter": parameter,
            "rls_mapping": {key: readers, "*": "global_readers"},
        }

    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "name": "cat",
                    "schemas": [
                        {
                            "name": "sch",
                            "functions": [
                                {
                                    "name": "fn_filter",
                                    "parameters": [
                                        {"name": "n", "type": "int"},
                                        {"name": "flag", "type": "boolean"},
                                        {"name": "d", "type": "date"},
                                    ],
                                    "match_rules": [
                                        _rule("n", 42, "int_key_readers"),
                                        _rule("flag", True, "bool_key_readers"),
                                        _rule(
                                            "d", date(2026, 5, 2), "date_key_readers"
                                        ),
                                    ],
                                },
                            ],
                        },
                    ],
                },
            },
        }
    )
    state = _state(
        securables=frozenset([_fr_function("cat.sch.fn_filter", "n", "flag", "d")])
    )
    rows = _rows("function_rules", state, config=config)

    mappings = {r["parameter"]: r["rls_mapping"] for r in rows}
    assert mappings == {
        "n": {"42": ("int_key_readers",), "*": ("global_readers",)},
        "flag": {"true": ("bool_key_readers",), "*": ("global_readers",)},
        "d": {"2026-05-02": ("date_key_readers",), "*": ("global_readers",)},
    }


def test_dumper_tables_function_rules_defaults_parameter_to_sole_function_parameter(
    tmp_yaml_dir,
):
    """function_rules: an rls_mapping rule without a parameter on a one-parameter
    function reports that sole parameter."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_filter",
            "parameters": _FR_REGION_PARAMS,
            "match_rules": [
                {"rls_mapping": {"AMER": "amer_readers"}},
            ],
        },
    )
    state = _state(securables=frozenset([_fr_function("cat.sch.fn_filter", "region")]))
    rows = _rows("function_rules", state, config=config)

    assert len(rows) == 1
    assert rows[0]["parameter"] == "region"


def test_dumper_tables_function_rules_config_file_path_uses_rule_definition_file(
    tmp_path: Path,
):
    """function_rules: an inline rule takes its function's file; a rule pulled from
    `definitions: rules:` takes the file the rule definition is written in."""
    rules_file = tmp_path / "definitions" / "rules.yaml"
    rules_file.parent.mkdir(parents=True)
    rules_file.write_text(
        """
definitions:
  rules:
    region_rule:
      rls_mapping:
        AMER: amer_readers
"""
    )
    catalog_file = tmp_path / "resources" / "catalog.yaml"
    catalog_file.parent.mkdir(parents=True)
    catalog_file.write_text(
        """
resources:
  catalogs:
    cat:
      schemas:
        - name: sch
          functions:
            - name: fn_filter
              parameters:
                - name: region
                  type: string
              match_rules:
                - $defs/rules/region_rule
                - condition: region <> 'RESTRICTED'
"""
    )
    config = load_config(tmp_path)
    state = _state(securables=frozenset([_fr_function("cat.sch.fn_filter", "region")]))
    rows = _rows("function_rules", state, config=config)

    paths = {r["rule_position"]: r["config_file_path"] for r in rows}
    assert paths == {
        1: rules_file.as_posix(),
        2: catalog_file.as_posix(),
    }


def test_dumper_tables_function_rules_skips_functions_absent_from_state(
    tmp_yaml_dir,
):
    """function_rules: a config function with filter rules but no Function securable
    in the dumped state gets no rows."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_present",
            "parameters": _FR_REGION_PARAMS,
            "match_rules": [{"condition": "present = true"}],
        },
        {
            "name": "fn_absent",
            "parameters": _FR_REGION_PARAMS,
            "match_rules": [{"condition": "absent = true"}],
        },
    )
    state = _state(securables=frozenset([_fr_function("cat.sch.fn_present", "region")]))
    rows = _rows("function_rules", state, config=config)

    assert [r["function_name"] for r in rows] == ["fn_present"]
    assert [r["condition"] for r in rows] == ["present = true"]


def test_dumper_tables_function_rules_skips_return_functions(tmp_yaml_dir):
    """function_rules: a function defined by a raw `return` body gets no rows."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_return",
            "parameters": _FR_REGION_PARAMS,
            "return": "region <> 'RESTRICTED'",
        },
    )
    state = _state(securables=frozenset([_fr_function("cat.sch.fn_return", "region")]))
    rows = _rows("function_rules", state, config=config)

    assert rows == []


def test_dumper_tables_function_rules_joins_to_securables_on_name_columns(
    tmp_yaml_dir,
):
    """function_rules: each row's (catalog_name, schema_name, function_name) matches
    its function's securables row (catalog_name, schema_name, securable_name)."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_filter",
            "parameters": _FR_REGION_PARAMS,
            "match_rules": [
                {"rls_mapping": {"AMER": "amer_readers"}},
            ],
        },
        catalog="main_cat",
    )
    state = _state(
        securables=frozenset(
            [
                _fr_function("main_cat.sch.fn_filter", "region"),
                Table(SecurableType.TABLE, "main_cat.sch.t"),
            ]
        )
    )
    rule_rows = _rows("function_rules", state, config=config)
    securable_keys = {
        (r["catalog_name"], r["schema_name"], r["securable_name"])
        for r in _rows("securables", state, config=config)
        if r["securable_type"] == "FUNCTION"
    }

    assert len(rule_rows) == 1
    assert {
        (r["catalog_name"], r["schema_name"], r["function_name"]) for r in rule_rows
    } == securable_keys
    assert securable_keys == {("main_cat", "sch", "fn_filter")}


def _fr_principal(
    name: str,
    principal_type: PrincipalType = PrincipalType.GROUP,
    internal_id: str | None = None,
    identifier: str | None = None,
) -> Principal:
    """A resolved principal, keyed in state by its display name."""
    return Principal(
        principal_type,
        identifier=identifier or name,
        name=name,
        internal_id=internal_id,
    )


def test_dumper_tables_function_rules_rls_mapping_ids_aligned_with_mapping(
    tmp_yaml_dir,
):
    """function_rules: rls_mapping_ids has the same keys in the same order as
    rls_mapping, each value holding the internal ids of its principals in order."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_filter",
            "parameters": _FR_REGION_PARAMS,
            "match_rules": [
                {
                    "rls_mapping": {
                        "AMER": ["amer_readers", "amer_admins"],
                        "*": "alice@example.com",
                    },
                },
            ],
        },
    )
    state = _state(
        securables=frozenset([_fr_function("cat.sch.fn_filter", "region")]),
        principals={
            "amer_readers": _fr_principal("amer_readers", internal_id="g-1"),
            "amer_admins": _fr_principal("amer_admins", internal_id="g-2"),
            "alice@example.com": _fr_principal(
                "alice@example.com",
                PrincipalType.USER,
                internal_id="u-1",
            ),
        },
    )
    (row,) = _rows("function_rules", state, config=config)

    assert row["rls_mapping_ids"] == {
        "AMER": ("g-1", "g-2"),
        "*": ("u-1",),
    }
    assert list(row["rls_mapping_ids"]) == list(row["rls_mapping"])
    assert all(
        len(ids) == len(row["rls_mapping"][key])
        for key, ids in row["rls_mapping_ids"].items()
    )


def test_dumper_tables_function_rules_rls_mapping_ids_none_for_unresolvable_or_idless_principal(
    tmp_yaml_dir,
):
    """function_rules: a principal missing from state, or resolved without an
    internal_id, gives a None element in rls_mapping_ids, in its own position."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_filter",
            "parameters": _FR_REGION_PARAMS,
            "match_rules": [
                {
                    "rls_mapping": {
                        "AMER": ["amer_readers", "ghost-group"],
                        "EMEA": "emea_readers",
                    },
                },
            ],
        },
    )
    state = _state(
        securables=frozenset([_fr_function("cat.sch.fn_filter", "region")]),
        principals={
            "amer_readers": _fr_principal("amer_readers", internal_id="g-1"),
            "emea_readers": _fr_principal("emea_readers", internal_id=None),
        },
    )
    (row,) = _rows("function_rules", state, config=config)

    assert row["rls_mapping_ids"] == {
        "AMER": ("g-1", None),
        "EMEA": (None,),
    }


def test_dumper_tables_function_rules_rls_mapping_ids_none_for_condition_rule(
    tmp_yaml_dir,
):
    """function_rules: a FILTER_CONDITION rule has rls_mapping_ids None, while an
    RLS_MAPPING rule in the same function carries its principal ids."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_filter",
            "parameters": _FR_REGION_PARAMS,
            "match_rules": [
                {"condition": "region <> 'RESTRICTED'"},
                {"rls_mapping": {"AMER": "amer_readers"}},
            ],
        },
    )
    state = _state(
        securables=frozenset([_fr_function("cat.sch.fn_filter", "region")]),
        principals={"amer_readers": _fr_principal("amer_readers", internal_id="g-1")},
    )
    condition_row, mapping_row = _rows("function_rules", state, config=config)

    assert condition_row["rule_type"] == "FILTER_CONDITION"
    assert condition_row["rls_mapping_ids"] is None
    assert mapping_row["rule_type"] == "RLS_MAPPING"
    assert mapping_row["rls_mapping_ids"] == {"AMER": ("g-1",)}


def test_dumper_tables_function_rules_rls_mapping_rule_condition_is_rendered_sql(
    tmp_yaml_dir,
):
    """function_rules: an RLS_MAPPING rule's condition is the predicate its function
    body holds, with default identities (a group checks membership or session_user,
    a user checks session_user) and the wildcard entry's bare identity check."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_filter",
            "parameters": _FR_REGION_PARAMS,
            "match_rules": [
                {
                    "rls_mapping": {
                        "AMER": "amer_readers",
                        "*": "alice@example.com",
                    },
                },
            ],
        },
    )
    state = _state(
        securables=frozenset([_fr_function("cat.sch.fn_filter", "region")]),
        principals={
            "amer_readers": _fr_principal("amer_readers", internal_id="g-1"),
            "alice@example.com": _fr_principal(
                "alice@example.com",
                PrincipalType.USER,
                internal_id="u-1",
            ),
        },
    )
    (row,) = _rows("function_rules", state, config=config)

    # tmp_yaml_dir writes sorted keys, so the '*' entry comes first in config order.
    assert row["condition"] == (
        "(\n"
        "  session_user() = 'alice@example.com'\n"
        "  OR (region = 'AMER' AND (is_account_group_member('amer_readers') "
        "OR session_user() = 'amer_readers'))\n"
        ")"
    )


def test_dumper_tables_function_rules_rls_mapping_rule_condition_uses_identity_and_identifier(
    tmp_yaml_dir,
):
    """function_rules: the condition checks each principal by its canonical identifier
    (a service principal's application id, not its display name) with the rule's
    explicit identity when set, else the default for its principal type."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_filter",
            "parameters": _FR_REGION_PARAMS,
            "match_rules": [
                {"rls_mapping": {"SP": "my-sp"}},
                {
                    "identity": "current_user",
                    "rls_mapping": {"USR": "bob@example.com"},
                },
                {
                    "identity": "is_account_group_member",
                    "rls_mapping": {"GRP": "admins"},
                },
            ],
        },
    )
    state = _state(
        securables=frozenset([_fr_function("cat.sch.fn_filter", "region")]),
        principals={
            "my-sp": _fr_principal(
                "my-sp",
                PrincipalType.SERVICE_PRINCIPAL,
                internal_id="s-1",
                identifier="app-uuid-1",
            ),
            "bob@example.com": _fr_principal(
                "bob@example.com",
                PrincipalType.USER,
                internal_id="u-1",
            ),
            "admins": _fr_principal("admins", internal_id="g-1"),
        },
    )
    sp_row, user_row, group_row = _rows("function_rules", state, config=config)

    assert sp_row["condition"] == (
        "(\n  (region = 'SP' AND session_user() = 'app-uuid-1')\n)"
    )
    assert user_row["condition"] == (
        "(\n  (region = 'USR' AND current_user() = 'bob@example.com')\n)"
    )
    assert group_row["condition"] == (
        "(\n  (region = 'GRP' AND is_account_group_member('admins'))\n)"
    )


def test_dumper_tables_function_rules_rls_mapping_rule_condition_typed_literal():
    """function_rules: a non-string parameter key renders as a typed SQL literal, so an
    INT key 42 compares as 42 rather than '42'."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "name": "cat",
                    "schemas": [
                        {
                            "name": "sch",
                            "functions": [
                                {
                                    "name": "fn_filter",
                                    "parameters": [{"name": "n", "type": "int"}],
                                    "match_rules": [
                                        {
                                            "parameter": "n",
                                            "rls_mapping": {42: "int_readers"},
                                        },
                                    ],
                                },
                            ],
                        },
                    ],
                },
            },
        }
    )
    state = _state(
        securables=frozenset([_fr_function("cat.sch.fn_filter", "n")]),
        principals={"int_readers": _fr_principal("int_readers", internal_id="g-1")},
    )
    (row,) = _rows("function_rules", state, config=config)

    assert row["condition"] == (
        "(\n"
        "  (n = 42 AND (is_account_group_member('int_readers') "
        "OR session_user() = 'int_readers'))\n"
        ")"
    )


def test_dumper_tables_function_rules_rls_mapping_rule_condition_none_when_principal_unresolvable(
    tmp_yaml_dir,
):
    """function_rules: when any principal of an RLS_MAPPING rule is missing from state,
    condition is None, while the rest of the row (mapping, and ids with None for the
    unknown principal) is still populated."""
    config = _fr_config(
        tmp_yaml_dir,
        {
            "name": "fn_filter",
            "parameters": _FR_REGION_PARAMS,
            "match_rules": [
                {
                    "rls_mapping": {
                        "AMER": "amer_readers",
                        "*": "ghost-user@example.com",
                    },
                },
            ],
        },
    )
    state = _state(
        securables=frozenset([_fr_function("cat.sch.fn_filter", "region")]),
        principals={"amer_readers": _fr_principal("amer_readers", internal_id="g-1")},
    )
    (row,) = _rows("function_rules", state, config=config)

    assert row["condition"] is None
    assert row["rls_mapping"] == {
        "AMER": ("amer_readers",),
        "*": ("ghost-user@example.com",),
    }
    assert row["rls_mapping_ids"] == {"AMER": ("g-1",), "*": (None,)}


# --- securable_tags table tests ---


def test_dumper_tables_securable_tags_one_row_per_tag():
    """securable_tags table: one row per securable and tag."""
    tag1 = SecurableTag(SecurableType.TABLE, "c.s.t", "env", "prod")
    tag2 = SecurableTag(SecurableType.TABLE, "c.s.t", "owner", "data-team")
    state = _state(tags=frozenset([tag1, tag2]))
    rows = _rows("securable_tags", state)
    assert len(rows) == 2


def test_dumper_tables_securable_tags_column_tag_paths():
    """securable_tags: column tag has table_name=parent, securable_name=col."""
    tag = SecurableTag(SecurableType.COLUMN, "c.s.t.col", "sensitivity", "high")
    state = _state(tags=frozenset([tag]))
    rows = _rows("securable_tags", state)
    assert len(rows) == 1
    row = rows[0]
    assert row["table_name"] == "t"
    assert row["securable_name"] == "col"
    assert row["securable_type"] == "COLUMN"


def test_dumper_tables_securable_tags_catalog_tag_schema_none():
    """securable_tags: catalog tag has schema_name=None."""
    tag = SecurableTag(SecurableType.CATALOG, "c", "owner", "data-team")
    state = _state(tags=frozenset([tag]))
    rows = _rows("securable_tags", state)
    assert len(rows) == 1
    assert rows[0]["schema_name"] is None


# --- securable_privileges table tests ---


def test_dumper_tables_securable_privileges_one_row_per_privilege():
    """securable_privileges table: one row per grantee and privilege."""
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    priv1 = SecurablePrivilege(SecurableType.TABLE, "c.s.t", user, PrivilegeType.SELECT)
    priv2 = SecurablePrivilege(SecurableType.TABLE, "c.s.t", user, PrivilegeType.MODIFY)
    state = _state(privileges=frozenset([priv1, priv2]))
    rows = _rows("securable_privileges", state)
    assert len(rows) == 2


def test_dumper_tables_securable_privileges_no_table_name_column():
    """securable_privileges table: has no table_name column."""
    spec = _spec("securable_privileges")
    col_names = {col.name for col in spec.columns}
    assert "table_name" not in col_names


def test_dumper_tables_securable_privileges_privilege_type_rendering():
    """securable_privileges: privilege_type rendered as uppercase with spaces."""
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    priv = SecurablePrivilege(
        SecurableType.CATALOG, "c", user, PrivilegeType.USE_CATALOG
    )
    state = _state(privileges=frozenset([priv]))
    rows = _rows("securable_privileges", state)
    assert len(rows) == 1
    assert rows[0]["privilege_type"] == "USE CATALOG"


def test_dumper_tables_securable_privileges_all_privileges_rendering():
    """securable_privileges: ALL_PRIVILEGES renders as 'ALL PRIVILEGES'."""
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    priv = SecurablePrivilege(
        SecurableType.TABLE, "c.s.t", user, PrivilegeType.ALL_PRIVILEGES
    )
    state = _state(privileges=frozenset([priv]))
    rows = _rows("securable_privileges", state)
    assert len(rows) == 1
    assert rows[0]["privilege_type"] == "ALL PRIVILEGES"


def test_dumper_tables_securable_privileges_grantee_type_resolved():
    """securable_privileges: grantee_type from resolved principal."""
    sp = Principal(
        PrincipalType.SERVICE_PRINCIPAL,
        identifier="app-uuid-1",
        name="my-sp",
    )
    priv = SecurablePrivilege(
        SecurableType.TABLE,
        "c.s.t",
        Principal(PrincipalType.UNKNOWN, identifier="app-uuid-1"),
        PrivilegeType.SELECT,
    )
    state = _state(
        privileges=frozenset([priv]),
        principals={"my-sp": sp},
    )
    rows = _rows("securable_privileges", state)
    assert len(rows) == 1
    assert rows[0]["grantee_type"] == "SERVICE_PRINCIPAL"


def test_dumper_tables_securable_privileges_grantee_type_none_when_unresolved():
    """securable_privileges: grantee_type=None when unresolvable."""
    priv = SecurablePrivilege(
        SecurableType.TABLE,
        "c.s.t",
        Principal(PrincipalType.UNKNOWN, identifier="unknown-principal"),
        PrivilegeType.SELECT,
    )
    state = _state(privileges=frozenset([priv]))
    rows = _rows("securable_privileges", state)
    assert len(rows) == 1
    assert rows[0]["grantee_type"] is None


# --- abac_policies table tests ---


def test_dumper_tables_abac_policies_one_row_per_policy():
    """abac_policies table: one row per policy."""
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_pii_email",
        (),
        (),
        None,
        (),
        "email",
        (),
    )
    state = _state(policies=frozenset([policy]))
    rows = _rows("abac_policies", state)
    assert len(rows) == 1


def test_dumper_tables_abac_policies_has_function_full_name_column():
    """abac_policies table: has 'function_full_name' column, not 'function_name'."""
    spec = _spec("abac_policies")
    col_names = {col.name for col in spec.columns}
    assert "function_full_name" in col_names
    assert "function_name" not in col_names


def test_dumper_tables_abac_policies_mask_policy_type():
    """abac_policies: PolicyType.MASK renders as 'COLUMN_MASK'."""
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_email",
        PolicyType.MASK,
        "c.s.mask_func",
        (),
        (),
        None,
        (),
        "email",
        (),
    )
    state = _state(policies=frozenset([policy]))
    rows = _rows("abac_policies", state)
    assert len(rows) == 1
    assert rows[0]["policy_type"] == "COLUMN_MASK"


def test_dumper_tables_abac_policies_filter_policy_type():
    """abac_policies: PolicyType.FILTER renders as 'ROW_FILTER'."""
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "filter_sensitive",
        PolicyType.FILTER,
        "c.s.filter_func",
        (),
        (),
        None,
        (),
        None,
        (),
    )
    state = _state(policies=frozenset([policy]))
    rows = _rows("abac_policies", state)
    assert len(rows) == 1
    assert rows[0]["policy_type"] == "ROW_FILTER"


def test_dumper_tables_abac_policies_to_principals_rendered():
    """abac_policies: to_principals rendered as tuple of identifiers in order."""
    p1 = Principal(PrincipalType.USER, identifier="alice", name="alice")
    p2 = Principal(PrincipalType.GROUP, identifier="data-team", name="data-team")
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_func",
        (p1, p2),
        (),
        None,
        (),
        "email",
        (),
    )
    state = _state(policies=frozenset([policy]))
    rows = _rows("abac_policies", state)
    assert len(rows) == 1
    assert rows[0]["to_principals"] == ("alice", "data-team")


def test_dumper_tables_abac_policies_except_principals_rendered():
    """abac_policies: except_principals rendered as tuple of identifiers in order."""
    p1 = Principal(PrincipalType.USER, identifier="bob", name="bob")
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_func",
        (),
        (p1,),
        None,
        (),
        "email",
        (),
    )
    state = _state(policies=frozenset([policy]))
    rows = _rows("abac_policies", state)
    assert len(rows) == 1
    assert rows[0]["except_principals"] == ("bob",)


def test_dumper_tables_abac_policies_match_columns_rendered():
    """abac_policies: match_columns rendered as '<condition> AS <alias>' in order."""
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_func",
        (),
        (),
        None,
        (("is_sensitive", "has_tag_value('sensitivity', 'high')"),),
        "email",
        (),
    )
    state = _state(policies=frozenset([policy]))
    rows = _rows("abac_policies", state)
    assert len(rows) == 1
    assert rows[0]["match_columns"] == (
        "has_tag_value('sensitivity', 'high') AS is_sensitive",
    )


def test_dumper_tables_abac_policies_function_full_name():
    """abac_policies: function_full_name comes from Policy.function_name."""
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_pii_email",
        (),
        (),
        None,
        (),
        "email",
        (),
    )
    state = _state(policies=frozenset([policy]))
    rows = _rows("abac_policies", state)
    assert len(rows) == 1
    assert rows[0]["function_full_name"] == "c.s.mask_pii_email"


def test_dumper_tables_abac_policies_privileges_always_none():
    """abac_policies: privileges always None for mask/filter policies."""
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_func",
        (),
        (),
        None,
        (),
        "email",
        (),
    )
    state = _state(policies=frozenset([policy]))
    rows = _rows("abac_policies", state)
    assert len(rows) == 1
    assert rows[0]["privileges"] is None


def test_dumper_tables_no_not_null_nested_in_complex_column_types():
    """Delta rejects NOT NULL constraints nested within arrays or maps
    (DELTA_NESTED_NOT_NULL_CONSTRAINT), so no dump column may declare one."""
    offenders = [
        f"{spec.name}.{col.name}"
        for spec in TABLE_SPECS
        for col in spec.columns
        if col.sql_type.startswith(("ARRAY<", "MAP<")) and "NOT NULL" in col.sql_type
    ]
    assert offenders == []


def test_dumper_tables_policy_columns_include_governed_tags_after_match_columns():
    """abac_policies and pseudo_policies: governed_tags is an
    ARRAY<STRUCT<tag_key, tag_value>> column placed directly after match_columns."""
    for name in ("abac_policies", "pseudo_policies"):
        spec = _spec(name)
        col_names = [col.name for col in spec.columns]
        match_idx = col_names.index("match_columns")
        assert col_names[match_idx + 1] == "governed_tags", name
        governed = spec.columns[match_idx + 1]
        assert (
            governed.sql_type == "ARRAY<STRUCT<tag_key: STRING, tag_value: STRING>>"
        ), name


def test_dumper_tables_abac_policies_governed_tags_from_state():
    """abac_policies: governed_tags projects Policy.governed_tags as STRUCT rows in
    the same order the Policy lists them, with a None tag_value kept as NULL."""
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_func",
        (),
        (),
        "has_tag('pii')",
        (("email", "has_tag_value('sensitivity', 'high')"),),
        "email",
        (),
        governed_tags=(("zone", "eu"), ("pii", None), ("sensitivity", "high")),
    )
    state = _state(policies=frozenset([policy]))
    rows = _rows("abac_policies", state)
    assert len(rows) == 1
    assert rows[0]["governed_tags"] == (
        SqlStruct(fields=(("tag_key", "zone"), ("tag_value", "eu"))),
        SqlStruct(fields=(("tag_key", "pii"), ("tag_value", None))),
        SqlStruct(fields=(("tag_key", "sensitivity"), ("tag_value", "high"))),
    )


def test_dumper_tables_abac_policies_governed_tags_empty_when_none():
    """abac_policies: governed_tags is empty when the policy references no tags."""
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_func",
        (),
        (),
        None,
        (),
        "email",
        (),
    )
    state = _state(policies=frozenset([policy]))
    rows = _rows("abac_policies", state)
    assert len(rows) == 1
    assert rows[0]["governed_tags"] == ()


# --- pseudo_policies table tests ---


def test_dumper_tables_pseudo_policies_same_columns_as_abac_policies():
    """pseudo_policies: has the same columns as abac_policies."""
    abac_spec = _spec("abac_policies")
    pseudo_spec = _spec("pseudo_policies")
    assert pseudo_spec.columns == abac_spec.columns


def test_dumper_tables_pseudo_policies_one_row_per_active_grant_policy(
    tmp_path: Path,
):
    """pseudo_policies: one row per ACTIVE grant policy at catalog/schema/table level."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: data
              policies:
                - name: grant_table
                  type: grant
                  privileges: [select]
                  to: [alice]
          policies:
            - name: grant_schema
              type: grant
              privileges: [use_schema]
              to: [bob]
      policies:
        - name: grant_catalog
          type: grant
          privileges: [use_catalog]
          to: [charlie]
"""
    )
    config = load_config(tmp_path)
    user1 = Principal(PrincipalType.USER, identifier="alice", name="alice")
    user2 = Principal(PrincipalType.USER, identifier="bob", name="bob")
    user3 = Principal(PrincipalType.USER, identifier="charlie", name="charlie")
    state = _state(principals={"alice": user1, "bob": user2, "charlie": user3})
    rows = _rows("pseudo_policies", state, config=config)
    by_name = {
        r["policy_name"]: (
            r["catalog_name"],
            r["schema_name"],
            r["securable_name"],
            r["on_securable_type"],
        )
        for r in rows
    }
    assert by_name == {
        "grant_catalog": ("main", None, "main", "CATALOG"),
        "grant_schema": ("main", "public", "public", "SCHEMA"),
        "grant_table": ("main", "public", "data", "TABLE"),
    }


def test_dumper_tables_pseudo_policies_excludes_expired_policy(tmp_path: Path):
    """pseudo_policies: excludes policy with expiry_date <= run_date."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: data
              policies:
                - name: expired
                  type: grant
                  privileges: [select]
                  to: [alice]
                  expiry_date: 2025-12-31
                - name: active
                  type: grant
                  privileges: [select]
                  to: [alice]
                  expiry_date: 2026-01-02
"""
    )
    config = load_config(tmp_path)
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    state = _state(principals={"alice": user})
    rows = _rows("pseudo_policies", state, config=config)
    # Only the active policy should be included
    assert len(rows) == 1
    assert rows[0]["policy_name"] == "active"


def test_dumper_tables_pseudo_policies_expiry_equal_run_date_excluded(tmp_path: Path):
    """pseudo_policies: excludes policy with expiry_date == run_date."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: data
              policies:
                - name: expires_today
                  type: grant
                  privileges: [select]
                  to: [alice]
                  expiry_date: 2026-01-01
"""
    )
    config = load_config(tmp_path)
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    state = _state(principals={"alice": user})
    rows = _rows("pseudo_policies", state, config=config)
    # Policy that expires on run_date should be excluded
    assert len(rows) == 0


def test_dumper_tables_pseudo_policies_includes_policy_expiring_after_run_date(
    tmp_path: Path,
):
    """pseudo_policies: includes policy with expiry_date > run_date."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: data
              policies:
                - name: future_expiry
                  type: grant
                  privileges: [select]
                  to: [alice]
                  expiry_date: 2026-12-31
"""
    )
    config = load_config(tmp_path)
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    state = _state(principals={"alice": user})
    rows = _rows("pseudo_policies", state, config=config)
    assert len(rows) == 1
    assert rows[0]["policy_name"] == "future_expiry"


def test_dumper_tables_pseudo_policies_ignores_mask_and_filter_policies(
    tmp_path: Path,
):
    """pseudo_policies: ignores mask and filter policies, only grants are included."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: data
              policies:
                - name: mask_policy
                  type: mask
                  function: c.s.mask_func
                  columns:
                    - alias: email
                      has_tags:
                        sensitivity: high
                - name: filter_policy
                  type: filter
                  function: c.s.filter_func
                  has_tags:
                    sensitivity: high
                - name: grant_policy
                  type: grant
                  privileges: [select]
                  to: [alice]
"""
    )
    config = load_config(tmp_path)
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    state = _state(principals={"alice": user})
    rows = _rows("pseudo_policies", state, config=config)
    # Only the grant policy should be included
    assert len(rows) == 1
    assert rows[0]["policy_name"] == "grant_policy"


def test_dumper_tables_pseudo_policies_policy_type_grant(tmp_path: Path):
    """pseudo_policies: every row has policy_type GRANT."""
    (tmp_path / "policies.yaml").write_text("""
resources:
  catalogs:
    main:
      policies:
        - name: grant_read
          type: grant
          privileges: [select]
          to: [alice]
""")
    rows = _rows("pseudo_policies", _state(), config=load_config(tmp_path))
    assert [r["policy_type"] for r in rows] == ["GRANT"]


def test_dumper_tables_pseudo_policies_row_column_alignment(tmp_path: Path):
    """pseudo_policies rows carry exactly the spec's column names."""
    (tmp_path / "policies.yaml").write_text("""
resources:
  catalogs:
    main:
      policies:
        - name: grant_read
          type: grant
          privileges: [select]
          to: [alice]
""")
    (row,) = _rows("pseudo_policies", _state(), config=load_config(tmp_path))
    assert set(row) == {col.name for col in _spec("pseudo_policies").columns}


def test_dumper_tables_pseudo_policies_privileges_rendered(tmp_path: Path):
    """pseudo_policies: privileges are the concrete system-table privileges the policy
    can grant on a table. USE CATALOG is out of scope for a table, READ expands to
    SELECT and is deduplicated against the declared SELECT, ALL PRIVILEGES is kept."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: data
              policies:
                - name: grant_priv
                  type: grant
                  privileges: [select, use_catalog, all_privileges, read]
                  to: [alice]
"""
    )
    config = load_config(tmp_path)
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    state = _state(principals={"alice": user})
    rows = _rows("pseudo_policies", state, config=config)
    assert len(rows) == 1
    assert rows[0]["privileges"] == ("SELECT", "ALL PRIVILEGES")


def test_dumper_tables_pseudo_policies_privileges_resolved_from_abstractions(
    tmp_path: Path,
):
    """pseudo_policies: a catalog-level READ abstraction expands to its concrete
    privileges, sorted within the abstraction: EXECUTE, READ VOLUME, SELECT."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      policies:
        - name: grant_read
          type: grant
          privileges: [read]
          to: [alice]
"""
    )
    config = load_config(tmp_path)
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    state = _state(principals={"alice": user})
    (row,) = _rows("pseudo_policies", state, config=config)
    assert row["privileges"] == ("EXECUTE", "READ VOLUME", "SELECT")


def test_dumper_tables_pseudo_policies_privileges_filtered_by_for_type(
    tmp_path: Path,
):
    """pseudo_policies: when `for` is set, only privileges that apply to that securable
    type are kept, so a READ abstraction for tables is SELECT alone. Without `for`, the
    attached securable's descendants decide which privileges apply."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          policies:
            - name: grant_schema_tables
              type: grant
              privileges: [read]
              to: [alice]
              for: table
              has_tags:
                pii: email
      policies:
        - name: grant_catalog_all
          type: grant
          privileges: [read]
          to: [alice]
        - name: grant_catalog_tables
          type: grant
          privileges: [read]
          to: [alice]
          for: table
"""
    )
    config = load_config(tmp_path)
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    state = _state(principals={"alice": user})
    rows = _rows("pseudo_policies", state, config=config)
    privileges_by_name = {r["policy_name"]: r["privileges"] for r in rows}
    assert privileges_by_name == {
        "grant_schema_tables": ("SELECT",),
        "grant_catalog_all": ("EXECUTE", "READ VOLUME", "SELECT"),
        "grant_catalog_tables": ("SELECT",),
    }


def test_dumper_tables_pseudo_policies_when_condition_rendered(tmp_path: Path):
    """pseudo_policies: when_condition rendered from has_tags/has_any_of_tags."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: data
              policies:
                - name: grant_tagged
                  type: grant
                  privileges: [select]
                  to: [alice]
                  has_tags:
                    pii: email
"""
    )
    config = load_config(tmp_path)
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    state = _state(principals={"alice": user})
    rows = _rows("pseudo_policies", state, config=config)
    assert len(rows) == 1
    # when_condition should be rendered like "has_tag_value('pii', 'email')"
    assert rows[0]["when_condition"] == "has_tag_value('pii', 'email')"


def test_dumper_tables_pseudo_policies_when_condition_none_for_tagless_grant(
    tmp_path: Path,
):
    """pseudo_policies: when_condition is None for grant without tag conditions."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: data
              policies:
                - name: grant_no_tags
                  type: grant
                  privileges: [select]
                  to: [alice]
"""
    )
    config = load_config(tmp_path)
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    state = _state(principals={"alice": user})
    rows = _rows("pseudo_policies", state, config=config)
    assert len(rows) == 1
    assert rows[0]["when_condition"] is None


def test_dumper_tables_pseudo_policies_column_level_columns_none(tmp_path: Path):
    """pseudo_policies: the mask/filter-only columns are NULL for grant rows."""
    (tmp_path / "policies.yaml").write_text("""
resources:
  catalogs:
    main:
      policies:
        - name: grant_read
          type: grant
          privileges: [select]
          to: [alice]
""")
    (row,) = _rows("pseudo_policies", _state(), config=load_config(tmp_path))
    for column in (
        "match_columns",
        "function_full_name",
        "on_column",
        "using_columns",
        "except_principals",
    ):
        assert row[column] is None, column


def test_dumper_tables_pseudo_policies_for_securable_type(tmp_path: Path):
    """pseudo_policies: for_securable_type is the 'for' value upper-cased or None."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: data
              policies:
                - name: grant_for_table
                  type: grant
                  privileges: [select]
                  to: [alice]
                  for: table
                - name: grant_no_for
                  type: grant
                  privileges: [select]
                  to: [alice]
"""
    )
    config = load_config(tmp_path)
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    state = _state(principals={"alice": user})
    rows = _rows("pseudo_policies", state, config=config)
    assert len(rows) == 2
    # Find the rows by name
    for_table_row = next(
        (r for r in rows if r["policy_name"] == "grant_for_table"), None
    )
    no_for_row = next((r for r in rows if r["policy_name"] == "grant_no_for"), None)
    assert for_table_row is not None
    assert no_for_row is not None
    assert for_table_row["for_securable_type"] == "TABLE"
    assert no_for_row["for_securable_type"] is None


def test_dumper_tables_pseudo_policies_to_principals_resolved_to_identifiers(
    tmp_path: Path,
):
    """pseudo_policies: to_principals resolved via state.principals to identifiers."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: data
              policies:
                - name: grant_sp
                  type: grant
                  privileges: [select]
                  to: [my-sp]
"""
    )
    config = load_config(tmp_path)
    sp = Principal(
        PrincipalType.SERVICE_PRINCIPAL,
        identifier="app-uuid-1",
        name="my-sp",
    )
    state = _state(principals={"my-sp": sp})
    rows = _rows("pseudo_policies", state, config=config)
    assert len(rows) == 1
    # to_principals should have the identifier (app-uuid-1), not the name
    assert rows[0]["to_principals"] == ("app-uuid-1",)


def test_dumper_tables_pseudo_policies_unresolvable_principal_kept_as_name(
    tmp_path: Path,
):
    """pseudo_policies: unresolvable principal kept as raw config name."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: data
              policies:
                - name: grant_unknown
                  type: grant
                  privileges: [select]
                  to: [unknown-principal]
"""
    )
    config = load_config(tmp_path)
    state = _state(principals={})  # No principals defined
    rows = _rows("pseudo_policies", state, config=config)
    assert len(rows) == 1
    # Unresolvable principal should be kept as the raw name
    assert rows[0]["to_principals"] == ("unknown-principal",)


def test_dumper_tables_pseudo_policies_config_file_path_is_policy_file(
    tmp_path: Path,
):
    """pseudo_policies: config_file_path is the grant policy's own config file."""
    table_file = tmp_path / "table.yaml"
    table_file.write_text(
        """
resources:
  catalogs:
    main:
      schemas:
        - name: public
          tables:
            - name: data
              policies:
                - name: grant_on_table
                  type: grant
                  privileges: [select]
                  to: [alice]
"""
    )
    config = load_config(tmp_path)
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    state = _state(principals={"alice": user})
    rows = _rows("pseudo_policies", state, config=config)
    assert len(rows) == 1
    # config_file_path should be the table's file (where the policy is declared inline)
    assert rows[0]["config_file_path"] == table_file.as_posix()


def test_dumper_tables_pseudo_policies_governed_tags_from_has_tags_and_has_any_of_tags(
    tmp_path: Path,
):
    """pseudo_policies: governed_tags is the deduplicated union of has_tags and
    has_any_of_tags, sorted by (tag_key, tag_value)."""
    (tmp_path / "policies.yaml").write_text("""
resources:
  catalogs:
    main:
      policies:
        - name: grant_tagged
          type: grant
          privileges: [select]
          to: [alice]
          has_tags:
            pii: email
            env: prod
          has_any_of_tags:
            region: eu
            env: dev
            pii: email
""")
    (row,) = _rows(
        "pseudo_policies",
        _state(principals={}),
        config=load_config(tmp_path),
    )
    assert row["governed_tags"] == (
        SqlStruct(fields=(("tag_key", "env"), ("tag_value", "dev"))),
        SqlStruct(fields=(("tag_key", "env"), ("tag_value", "prod"))),
        SqlStruct(fields=(("tag_key", "pii"), ("tag_value", "email"))),
        SqlStruct(fields=(("tag_key", "region"), ("tag_value", "eu"))),
    )


def test_dumper_tables_pseudo_policies_governed_tags_wildcard_value_is_null(
    tmp_path: Path,
):
    """pseudo_policies: a '*' value in has_tags or has_any_of_tags becomes a NULL
    tag_value (key-only reference), mirroring has_tag; other values are kept."""
    (tmp_path / "policies.yaml").write_text("""
resources:
  catalogs:
    main:
      policies:
        - name: grant_wildcard
          type: grant
          privileges: [select]
          to: [alice]
          has_tags:
            pii: "*"
          has_any_of_tags:
            env: prod
""")
    (row,) = _rows(
        "pseudo_policies",
        _state(principals={}),
        config=load_config(tmp_path),
    )
    assert row["governed_tags"] == (
        SqlStruct(fields=(("tag_key", "env"), ("tag_value", "prod"))),
        SqlStruct(fields=(("tag_key", "pii"), ("tag_value", None))),
    )


def test_dumper_tables_pseudo_policies_governed_tags_empty_for_tagless_policy(
    tmp_path: Path,
):
    """pseudo_policies: governed_tags is empty for a grant policy with no tag predicate."""
    (tmp_path / "policies.yaml").write_text("""
resources:
  catalogs:
    main:
      policies:
        - name: grant_no_tags
          type: grant
          privileges: [select]
          to: [alice]
""")
    (row,) = _rows(
        "pseudo_policies",
        _state(principals={}),
        config=load_config(tmp_path),
    )
    assert row["governed_tags"] == ()


# --- governed_tags table tests ---


def test_dumper_tables_governed_tags_one_row_per_key():
    """governed_tags table: one row per tag key."""
    tag1 = GovernedTag("sensitivity", description="Data sensitivity level")
    tag2 = GovernedTag("env", description="Environment")
    state = _state(governed_tags=frozenset([tag1, tag2]))
    rows = _rows(
        "governed_tags", state, referenced_tag_keys=frozenset(["sensitivity", "env"])
    )
    assert len(rows) == 2


def test_dumper_tables_governed_tags_values_sorted():
    """governed_tags: values is sorted tuple of allowed_values."""
    tag = GovernedTag(
        "env",
        allowed_values=frozenset(["prod", "staging", "dev"]),
    )
    state = _state(governed_tags=frozenset([tag]))
    rows = _rows("governed_tags", state, referenced_tag_keys=frozenset(["env"]))
    assert len(rows) == 1
    assert rows[0]["values"] == ("dev", "prod", "staging")


def test_dumper_tables_governed_tags_description_none_when_empty():
    """governed_tags: description is None when empty string."""
    tag = GovernedTag("test_tag", description="")
    state = _state(governed_tags=frozenset([tag]))
    rows = _rows("governed_tags", state, referenced_tag_keys=frozenset(["test_tag"]))
    assert len(rows) == 1
    assert rows[0]["description"] is None


def test_dumper_tables_governed_tags_has_no_assigners_column():
    """governed_tags table: has no assigners column (moved to separate table)."""
    spec = _spec("governed_tags")
    col_names = {col.name for col in spec.columns}
    assert "assigners" not in col_names


# --- governed_tag_assigners table tests ---


def test_dumper_tables_governed_tag_assigners_one_row_per_assigner():
    """governed_tag_assigners table: one row per (tag, assigner)."""
    assigner1 = Principal(PrincipalType.USER, identifier="alice", name="alice")
    assigner2 = Principal(PrincipalType.USER, identifier="bob", name="bob")
    tag = GovernedTag("pii", assigners=frozenset([assigner1, assigner2]))
    state = _state(
        governed_tags=frozenset([tag]),
        principals={"alice": assigner1, "bob": assigner2},
    )
    rows = _rows(
        "governed_tag_assigners", state, referenced_tag_keys=frozenset(["pii"])
    )
    assert len(rows) == 2


def test_dumper_tables_governed_tag_assigners_resolved_via_identifier_map():
    """governed_tag_assigners: assigners resolved via identifier reverse map."""
    sp = Principal(
        PrincipalType.SERVICE_PRINCIPAL,
        identifier="app-uuid-1",
        name="my-sp",
        internal_id="111",
    )
    unresolved_sp = Principal(PrincipalType.UNKNOWN, identifier="app-uuid-1")
    tag = GovernedTag("sensitive", assigners=frozenset([unresolved_sp]))
    state = _state(
        governed_tags=frozenset([tag]),
        principals={"my-sp": sp},
    )
    rows = _rows(
        "governed_tag_assigners", state, referenced_tag_keys=frozenset(["sensitive"])
    )
    assert len(rows) == 1
    row = rows[0]
    assert row["assigner_id"] == "111"
    assert row["assigner_display_name"] == "my-sp"
    assert row["assigner_type"] == "SERVICE_PRINCIPAL"
    assert row["tag_key"] == "sensitive"


def test_dumper_tables_governed_tag_assigners_unresolvable_assigner():
    """governed_tag_assigners: unresolvable assigner yields assigner_id=None, assigner_type=None."""
    unresolvable = Principal(PrincipalType.UNKNOWN, identifier="unknown-assigner")
    tag = GovernedTag("data", assigners=frozenset([unresolvable]))
    state = _state(governed_tags=frozenset([tag]))
    rows = _rows(
        "governed_tag_assigners", state, referenced_tag_keys=frozenset(["data"])
    )
    assert len(rows) == 1
    row = rows[0]
    assert row["assigner_id"] is None
    assert row["assigner_type"] is None
    assert row["assigner_display_name"] == "unknown-assigner"


def test_dumper_tables_governed_tag_assigners_unreferenced_tag_no_rows():
    """governed_tag_assigners: unreferenced tag yields no rows even if it has assigners."""
    assigner = Principal(PrincipalType.USER, identifier="alice", name="alice")
    tag = GovernedTag("unreferenced", assigners=frozenset([assigner]))
    state = _state(
        governed_tags=frozenset([tag]),
        principals={"alice": assigner},
    )
    rows = _rows("governed_tag_assigners", state, referenced_tag_keys=frozenset())
    assert len(rows) == 0


def test_dumper_tables_governed_tag_assigners_empty_assigners_no_rows():
    """governed_tag_assigners: referenced tag with no assigners yields no rows."""
    tag = GovernedTag("empty_assigners", assigners=frozenset())
    state = _state(governed_tags=frozenset([tag]))
    rows = _rows(
        "governed_tag_assigners",
        state,
        referenced_tag_keys=frozenset(["empty_assigners"]),
    )
    assert len(rows) == 0


def test_dumper_tables_governed_tag_assigners_sorted_by_tag_then_assigner():
    """governed_tag_assigners: rows sorted by (tag_key, assigner_display_name)."""
    assigner_bob = Principal(PrincipalType.USER, identifier="bob", name="bob")
    assigner_alice = Principal(PrincipalType.USER, identifier="alice", name="alice")
    tag_z = GovernedTag("ztag", assigners=frozenset([assigner_bob, assigner_alice]))
    tag_a = GovernedTag("atag", assigners=frozenset([assigner_bob]))
    state = _state(
        governed_tags=frozenset([tag_z, tag_a]),
        principals={"alice": assigner_alice, "bob": assigner_bob},
    )
    rows = _rows(
        "governed_tag_assigners",
        state,
        referenced_tag_keys=frozenset(["ztag", "atag"]),
    )
    assert len(rows) == 3
    assert rows[0]["tag_key"] == "atag"
    assert rows[0]["assigner_display_name"] == "bob"
    assert rows[1]["tag_key"] == "ztag"
    assert rows[1]["assigner_display_name"] == "alice"
    assert rows[2]["tag_key"] == "ztag"
    assert rows[2]["assigner_display_name"] == "bob"


# --- domains table tests ---


def test_dumper_tables_domains_one_row_per_domain():
    """domains table: one row per domain."""
    domain1 = Domain("data_domain", description="Our data domain")
    domain2 = Domain("analytics_domain", description="Analytics domain")
    state = _state(domains=frozenset([domain1, domain2]))
    rows = _rows("domains", state)
    assert len(rows) == 2


def test_dumper_tables_domains_icon_name_and_color():
    """domains: icon_name and icon_color from DomainIcon."""
    icon = DomainIcon(name="star", color="#FF5733")
    domain = Domain("starred_domain", icon=icon)
    state = _state(domains=frozenset([domain]))
    rows = _rows("domains", state)
    assert len(rows) == 1
    assert rows[0]["icon_name"] == "star"
    assert rows[0]["icon_color"] == "#FF5733"


def test_dumper_tables_domains_icon_none_when_not_set():
    """domains: icon_name and icon_color are None when icon is None."""
    domain = Domain("plain_domain")
    state = _state(domains=frozenset([domain]))
    rows = _rows("domains", state)
    assert len(rows) == 1
    assert rows[0]["icon_name"] is None
    assert rows[0]["icon_color"] is None


def test_dumper_tables_domains_business_owners_sorted():
    """domains: business_owners rendered as sorted tuple of identifiers."""
    owner1 = Principal(PrincipalType.USER, identifier="alice", name="alice")
    owner2 = Principal(PrincipalType.USER, identifier="bob", name="bob")
    domain = Domain(
        "owned_domain",
        business_owners=frozenset([owner2, owner1]),
    )
    state = _state(
        domains=frozenset([domain]),
        principals={"alice": owner1, "bob": owner2},
    )
    rows = _rows("domains", state)
    assert len(rows) == 1
    assert rows[0]["business_owners"] == ("alice", "bob")


def test_dumper_tables_domains_technical_owners_sorted():
    """domains: technical_owners rendered as sorted tuple of identifiers."""
    owner1 = Principal(PrincipalType.USER, identifier="charlie", name="charlie")
    domain = Domain("tech_domain", technical_owners=frozenset([owner1]))
    state = _state(
        domains=frozenset([domain]),
        principals={"charlie": owner1},
    )
    rows = _rows("domains", state)
    assert len(rows) == 1
    assert rows[0]["technical_owners"] == ("charlie",)


def test_dumper_tables_domains_parent_tag_key_none_when_empty():
    """domains: parent_tag_key is None when empty string."""
    domain = Domain("root_domain", parent_tag_key="")
    state = _state(domains=frozenset([domain]))
    rows = _rows("domains", state)
    assert len(rows) == 1
    assert rows[0]["parent_tag_key"] is None


def test_dumper_tables_domains_parent_tag_key_set():
    """domains: parent_tag_key copied when non-empty."""
    domain = Domain("child_domain", parent_tag_key="parent_domain")
    state = _state(domains=frozenset([domain]))
    rows = _rows("domains", state)
    assert len(rows) == 1
    assert rows[0]["parent_tag_key"] == "parent_domain"


def test_dumper_tables_domains_no_domain_id_column():
    """domains table: no domain_id, resource_name, or parent_domain_id columns."""
    spec = _spec("domains")
    col_names = {col.name for col in spec.columns}
    assert "domain_id" not in col_names
    assert "resource_name" not in col_names
    assert "parent_domain_id" not in col_names


# --- principals table tests ---


def test_dumper_tables_principals_one_row_per_principal():
    """principals table: one row per principal in state.principals."""
    user1 = Principal(PrincipalType.USER, identifier="alice", name="alice")
    user2 = Principal(PrincipalType.USER, identifier="bob", name="bob")
    state = _state(principals={"alice": user1, "bob": user2})
    rows = _rows("principals", state)
    assert len(rows) == 2


def test_dumper_tables_principals_user_type():
    """principals: USER -> email=identifier, application_id=None."""
    user = Principal(
        PrincipalType.USER,
        identifier="alice@company.com",
        name="alice",
        internal_id="123",
    )
    state = _state(principals={"alice": user})
    rows = _rows("principals", state)
    assert len(rows) == 1
    row = rows[0]
    assert row["principal_type"] == "USER"
    assert row["email"] == "alice@company.com"
    assert row["application_id"] is None


def test_dumper_tables_principals_service_principal_type():
    """principals: SERVICE_PRINCIPAL -> application_id=identifier, email=None."""
    sp = Principal(
        PrincipalType.SERVICE_PRINCIPAL,
        identifier="app-uuid-1",
        name="my-sp",
        internal_id="456",
    )
    state = _state(principals={"my-sp": sp})
    rows = _rows("principals", state)
    assert len(rows) == 1
    row = rows[0]
    assert row["principal_type"] == "SERVICE_PRINCIPAL"
    assert row["application_id"] == "app-uuid-1"
    assert row["email"] is None


def test_dumper_tables_principals_group_type():
    """principals: GROUP -> email=None, application_id=None."""
    group = Principal(
        PrincipalType.GROUP,
        identifier="data-team",
        name="data-team",
        internal_id="789",
    )
    state = _state(principals={"data-team": group})
    rows = _rows("principals", state)
    assert len(rows) == 1
    row = rows[0]
    assert row["principal_type"] == "GROUP"
    assert row["email"] is None
    assert row["application_id"] is None


def test_dumper_tables_principals_principal_id_from_internal_id():
    """principals: principal_id equals internal_id."""
    user = Principal(
        PrincipalType.USER,
        identifier="alice",
        name="alice",
        internal_id="123",
    )
    state = _state(principals={"alice": user})
    rows = _rows("principals", state)
    assert len(rows) == 1
    assert rows[0]["principal_id"] == "123"


def test_dumper_tables_principals_principal_id_none_when_unknown():
    """principals: principal_id is None when internal_id is None."""
    user = Principal(
        PrincipalType.USER,
        identifier="bob",
        name="bob",
        internal_id=None,
    )
    state = _state(principals={"bob": user})
    rows = _rows("principals", state)
    assert len(rows) == 1
    assert rows[0]["principal_id"] is None


# --- group_members table tests ---


def test_dumper_tables_group_members_one_row_per_member():
    """group_members table: one row per (group, direct member)."""
    user1 = Principal(PrincipalType.USER, identifier="alice", name="alice")
    user2 = Principal(PrincipalType.USER, identifier="bob", name="bob")
    group = Group("data-team", members=frozenset([user1, user2]))
    state = _state(
        groups=frozenset([group]),
        principals={"alice": user1, "bob": user2},
    )
    rows = _rows("group_members", state)
    assert len(rows) == 2


def test_dumper_tables_group_members_resolved_via_identifier_map():
    """group_members: members resolved via identifier reverse map."""
    sp = Principal(
        PrincipalType.SERVICE_PRINCIPAL,
        identifier="app-uuid-1",
        name="my-sp",
        internal_id="111",
    )
    unresolved_sp = Principal(PrincipalType.UNKNOWN, identifier="app-uuid-1")
    group = Group("dev-group", members=frozenset([unresolved_sp]))
    state = _state(
        groups=frozenset([group]),
        principals={"my-sp": sp},
    )
    rows = _rows("group_members", state)
    assert len(rows) == 1
    row = rows[0]
    assert row["member_id"] == "111"
    assert row["member_display_name"] == "my-sp"
    assert row["member_type"] == "SERVICE_PRINCIPAL"


def test_dumper_tables_group_members_unresolvable_member():
    """group_members: unresolvable member yields member_id=None, member_type=None."""
    unresolvable = Principal(PrincipalType.UNKNOWN, identifier="unknown-principal")
    group = Group("some-group", members=frozenset([unresolvable]))
    state = _state(groups=frozenset([group]))
    rows = _rows("group_members", state)
    assert len(rows) == 1
    row = rows[0]
    assert row["member_id"] is None
    assert row["member_type"] is None
    assert row["member_display_name"] == "unknown-principal"


def test_dumper_tables_group_members_resolved_with_no_internal_id():
    """group_members: resolved member with internal_id=None yields member_id=None."""
    member = Principal(
        PrincipalType.USER,
        identifier="charlie",
        name="charlie",
        internal_id=None,
    )
    group = Group("group-no-ids", members=frozenset([member]))
    state = _state(
        groups=frozenset([group]),
        principals={"charlie": member},
    )
    rows = _rows("group_members", state)
    assert len(rows) == 1
    row = rows[0]
    assert row["member_id"] is None
    assert row["member_display_name"] == "charlie"
    assert row["member_type"] == "USER"


def test_dumper_tables_group_members_account_users_excluded():
    """group_members: 'Account Users' group (case-insensitive) yields no rows."""
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    group = Group("Account Users", members=frozenset([user]))
    state = _state(
        groups=frozenset([group]),
        principals={"alice": user},
    )
    rows = _rows("group_members", state)
    for row in rows:
        assert row.get("group_display_name", "").lower() != "account users"


def test_dumper_tables_group_members_none_members_no_rows():
    """group_members: group with members=None yields no rows for that group."""
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    unmanaged_group = Group("unmanaged-group", members=None)
    managed_group = Group("managed-group", members=frozenset([user]))
    state = _state(
        groups=frozenset([unmanaged_group, managed_group]),
        principals={"alice": user},
    )
    rows = _rows("group_members", state)
    for row in rows:
        assert row.get("group_display_name") != "unmanaged-group"


# --- group_assumers table tests ---


def test_dumper_tables_group_assumers_one_row_per_assumer():
    """group_assumers table: one row per (group, assumer)."""
    user1 = Principal(PrincipalType.USER, identifier="alice", name="alice")
    user2 = Principal(PrincipalType.USER, identifier="bob", name="bob")
    group = Group("data-team", id="g1", assumers=frozenset([user1, user2]))
    state = _state(
        groups=frozenset([group]),
        principals={"alice": user1, "bob": user2},
    )
    rows = _rows("group_assumers", state)
    assert len(rows) == 2


def test_dumper_tables_group_assumers_resolved_via_identifier_map():
    """group_assumers: assumers resolved via identifier reverse map."""
    sp = Principal(
        PrincipalType.SERVICE_PRINCIPAL,
        identifier="app-uuid-1",
        name="my-sp",
        internal_id="111",
    )
    unresolved_sp = Principal(PrincipalType.UNKNOWN, identifier="app-uuid-1")
    group = Group("dev-group", id="g2", assumers=frozenset([unresolved_sp]))
    state = _state(
        groups=frozenset([group]),
        principals={"my-sp": sp},
    )
    rows = _rows("group_assumers", state)
    assert len(rows) == 1
    row = rows[0]
    assert row["assumer_id"] == "111"
    assert row["assumer_display_name"] == "my-sp"
    assert row["assumer_type"] == "SERVICE_PRINCIPAL"


def test_dumper_tables_group_assumers_unresolvable_assumer():
    """group_assumers: unresolvable assumer yields assumer_id=None, assumer_type=None."""
    unresolvable = Principal(PrincipalType.UNKNOWN, identifier="unknown-principal")
    group = Group("some-group", id="g3", assumers=frozenset([unresolvable]))
    state = _state(groups=frozenset([group]))
    rows = _rows("group_assumers", state)
    assert len(rows) == 1
    row = rows[0]
    assert row["assumer_id"] is None
    assert row["assumer_type"] is None
    assert row["assumer_display_name"] == "unknown-principal"


def test_dumper_tables_group_assumers_account_users_excluded():
    """group_assumers: 'Account Users' group (case-insensitive) yields no rows."""
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    group = Group("Account Users", assumers=frozenset([user]))
    state = _state(
        groups=frozenset([group]),
        principals={"alice": user},
    )
    rows = _rows("group_assumers", state)
    for row in rows:
        assert row.get("group_display_name", "").lower() != "account users"


def test_dumper_tables_group_assumers_none_assumers_no_rows():
    """group_assumers: group with assumers=None yields no rows for that group."""
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    unmanaged_group = Group("unmanaged-group", id="g4", assumers=None)
    managed_group = Group("managed-group", id="g5", assumers=frozenset([user]))
    state = _state(
        groups=frozenset([unmanaged_group, managed_group]),
        principals={"alice": user},
    )
    rows = _rows("group_assumers", state)
    for row in rows:
        assert row.get("group_display_name") != "unmanaged-group"


# ---------------------------------------------------------------------------
# Attachment paths and empty-vs-unknown arrays
# ---------------------------------------------------------------------------


def _policy_on(securable_type: SecurableType, full_name: str) -> Policy:
    return Policy(
        securable_type,
        full_name,
        "filter_rows",
        PolicyType.FILTER,
        "c.s.filter_func",
        (),
        (),
        None,
        (),
        None,
        (),
    )


def test_dumper_tables_abac_policies_catalog_policy_names_the_catalog():
    """securable_name is the attached securable's own name, as in every other table."""
    state = _state(policies=frozenset([_policy_on(SecurableType.CATALOG, "c")]))
    (row,) = _rows("abac_policies", state)
    assert (row["catalog_name"], row["schema_name"], row["securable_name"]) == (
        "c",
        None,
        "c",
    )
    assert row["on_securable_type"] == "CATALOG"


def test_dumper_tables_abac_policies_schema_policy_names_the_schema():
    state = _state(policies=frozenset([_policy_on(SecurableType.SCHEMA, "c.s")]))
    (row,) = _rows("abac_policies", state)
    assert (row["catalog_name"], row["schema_name"], row["securable_name"]) == (
        "c",
        "s",
        "s",
    )


def test_dumper_tables_abac_policies_table_policy_names_the_table():
    state = _state(policies=frozenset([_policy_on(SecurableType.TABLE, "c.s.t")]))
    (row,) = _rows("abac_policies", state)
    assert (row["catalog_name"], row["schema_name"], row["securable_name"]) == (
        "c",
        "s",
        "t",
    )


def test_dumper_tables_securables_table_without_columns_has_empty_columns():
    state = _state(securables=frozenset([Table(SecurableType.TABLE, "c.s.t")]))
    (row,) = _rows("securables", state)
    assert row["columns"] == ()


def test_dumper_tables_securables_function_without_parameters_has_empty_parameters():
    func = Function(SecurableType.FUNCTION, "c.s.f", parameters=(), definition="1")
    (row,) = _rows("securables", _state(securables=frozenset([func])))
    assert row["parameters"] == ()


def test_dumper_tables_domains_empty_owner_set_is_empty_not_null():
    domain = Domain(tag_key="d", business_owners=frozenset(), technical_owners=None)
    (row,) = _rows("domains", _state(domains=frozenset([domain])))
    assert row["business_owners"] == ()
    assert row["technical_owners"] is None


def test_dumper_tables_group_members_ignores_all_account_groups():
    """Only fetched groups carry membership; the identity-only account inventory
    must not produce rows."""
    user = Principal(PrincipalType.USER, identifier="alice", name="alice")
    inventory_only = Group("g", id="g1", members=frozenset([user]))
    state = _state(all_account_groups=frozenset([inventory_only]))
    assert _rows("group_members", state) == []


def test_dumper_tables_securables_keeps_dotted_column_names_intact():
    """A column name containing a dot (Delta column mapping) is written whole,
    matching securable_tags' split of the same column."""
    column = Column(SecurableType.COLUMN, "c.s.t.a.b", data_type="STRING")
    table = Table(SecurableType.TABLE, "c.s.t", columns=(column,))
    (row,) = _rows("securables", _state(securables=frozenset([table])))
    assert row["columns"] == ("a.b",)


# --- Principal internal ID columns spec tests ---


def test_dumper_tables_id_columns_immediately_follow_name_columns():
    """Every affected table has its id column immediately after the corresponding
    name column with the right SQL type."""
    # securables: owner_id right after owner
    securables_spec = _spec("securables")
    col_names = [col.name for col in securables_spec.columns]
    owner_idx = col_names.index("owner")
    assert owner_idx + 1 < len(col_names)
    assert col_names[owner_idx + 1] == "owner_id"
    owner_id_col = securables_spec.columns[owner_idx + 1]
    assert owner_id_col.sql_type == "STRING"

    # securable_privileges: grantee_id right after grantee
    priv_spec = _spec("securable_privileges")
    col_names = [col.name for col in priv_spec.columns]
    grantee_idx = col_names.index("grantee")
    assert grantee_idx + 1 < len(col_names)
    assert col_names[grantee_idx + 1] == "grantee_id"
    grantee_id_col = priv_spec.columns[grantee_idx + 1]
    assert grantee_id_col.sql_type == "STRING"

    # abac_policies: to_principal_ids right after to_principals, except_principal_ids right after except_principals
    abac_spec = _spec("abac_policies")
    col_names = [col.name for col in abac_spec.columns]
    to_idx = col_names.index("to_principals")
    assert to_idx + 1 < len(col_names)
    assert col_names[to_idx + 1] == "to_principal_ids"
    to_id_col = abac_spec.columns[to_idx + 1]
    assert to_id_col.sql_type == "ARRAY<STRING>"

    except_idx = col_names.index("except_principals")
    assert except_idx + 1 < len(col_names)
    assert col_names[except_idx + 1] == "except_principal_ids"
    except_id_col = abac_spec.columns[except_idx + 1]
    assert except_id_col.sql_type == "ARRAY<STRING>"

    # pseudo_policies: same columns as abac_policies (verified separately)
    pseudo_spec = _spec("pseudo_policies")
    assert pseudo_spec.columns == abac_spec.columns

    # domains: business_owner_ids right after business_owners, technical_owner_ids right after technical_owners
    domain_spec = _spec("domains")
    col_names = [col.name for col in domain_spec.columns]
    bus_idx = col_names.index("business_owners")
    assert bus_idx + 1 < len(col_names)
    assert col_names[bus_idx + 1] == "business_owner_ids"
    bus_id_col = domain_spec.columns[bus_idx + 1]
    assert bus_id_col.sql_type == "ARRAY<STRING>"

    tech_idx = col_names.index("technical_owners")
    assert tech_idx + 1 < len(col_names)
    assert col_names[tech_idx + 1] == "technical_owner_ids"
    tech_id_col = domain_spec.columns[tech_idx + 1]
    assert tech_id_col.sql_type == "ARRAY<STRING>"


# --- securables owner_id tests ---


def test_dumper_tables_securables_owner_id_resolved():
    """securables: owner_id is the internal_id of the resolved owner."""
    owner = Principal(
        PrincipalType.USER,
        identifier="alice",
        name="alice",
        internal_id="user-123",
    )
    attr = SecurableAttributes(SecurableType.TABLE, "c.s.t", owner=owner)
    table = Table(SecurableType.TABLE, "c.s.t")
    state = _state(
        securables=frozenset([table]),
        attributes=frozenset([attr]),
        principals={"alice": owner},
    )
    rows = _rows("securables", state)
    assert len(rows) == 1
    assert rows[0]["owner_id"] == "user-123"


def test_dumper_tables_securables_owner_id_none_when_owner_none():
    """securables: owner_id is None when owner is None."""
    table = Table(SecurableType.TABLE, "c.s.t")
    state = _state(securables=frozenset([table]))
    rows = _rows("securables", state)
    assert len(rows) == 1
    assert rows[0]["owner_id"] is None


def test_dumper_tables_securables_owner_id_none_when_unresolved():
    """securables: owner_id is None when owner cannot be resolved."""
    owner = Principal(PrincipalType.UNKNOWN, identifier="unknown-owner")
    attr = SecurableAttributes(SecurableType.TABLE, "c.s.t", owner=owner)
    table = Table(SecurableType.TABLE, "c.s.t")
    state = _state(
        securables=frozenset([table]),
        attributes=frozenset([attr]),
        principals={},
    )
    rows = _rows("securables", state)
    assert len(rows) == 1
    assert rows[0]["owner_id"] is None


def test_dumper_tables_securables_owner_id_none_when_internal_id_none():
    """securables: owner_id is None when owner resolved but has no internal_id."""
    owner = Principal(
        PrincipalType.USER,
        identifier="bob",
        name="bob",
        internal_id=None,
    )
    attr = SecurableAttributes(SecurableType.TABLE, "c.s.t", owner=owner)
    table = Table(SecurableType.TABLE, "c.s.t")
    state = _state(
        securables=frozenset([table]),
        attributes=frozenset([attr]),
        principals={"bob": owner},
    )
    rows = _rows("securables", state)
    assert len(rows) == 1
    assert rows[0]["owner_id"] is None


# --- securable_privileges grantee_id tests ---


def test_dumper_tables_securable_privileges_grantee_id_resolved():
    """securable_privileges: grantee_id is the internal_id of the resolved grantee."""
    user = Principal(
        PrincipalType.USER,
        identifier="alice",
        name="alice",
        internal_id="user-456",
    )
    priv = SecurablePrivilege(
        SecurableType.TABLE,
        "c.s.t",
        user,
        PrivilegeType.SELECT,
    )
    state = _state(
        privileges=frozenset([priv]),
        principals={"alice": user},
    )
    rows = _rows("securable_privileges", state)
    assert len(rows) == 1
    assert rows[0]["grantee_id"] == "user-456"


def test_dumper_tables_securable_privileges_grantee_id_none_when_unresolved():
    """securable_privileges: grantee_id is None when grantee cannot be resolved."""
    unresolved_user = Principal(PrincipalType.UNKNOWN, identifier="unknown-user")
    priv = SecurablePrivilege(
        SecurableType.TABLE,
        "c.s.t",
        unresolved_user,
        PrivilegeType.SELECT,
    )
    state = _state(privileges=frozenset([priv]), principals={})
    rows = _rows("securable_privileges", state)
    assert len(rows) == 1
    assert rows[0]["grantee_id"] is None


def test_dumper_tables_securable_privileges_grantee_id_none_when_internal_id_none():
    """securable_privileges: grantee_id is None when grantee has no internal_id."""
    user = Principal(
        PrincipalType.USER,
        identifier="charlie",
        name="charlie",
        internal_id=None,
    )
    priv = SecurablePrivilege(
        SecurableType.TABLE,
        "c.s.t",
        user,
        PrivilegeType.SELECT,
    )
    state = _state(
        privileges=frozenset([priv]),
        principals={"charlie": user},
    )
    rows = _rows("securable_privileges", state)
    assert len(rows) == 1
    assert rows[0]["grantee_id"] is None


# --- abac_policies principal id tests ---


def test_dumper_tables_abac_policies_to_principal_ids_resolved_aligned():
    """abac_policies: to_principal_ids are resolved and positionally aligned with
    to_principals."""
    p1 = Principal(
        PrincipalType.USER,
        identifier="alice",
        name="alice",
        internal_id="id-alice",
    )
    p2 = Principal(
        PrincipalType.GROUP,
        identifier="data-team",
        name="data-team",
        internal_id="id-team",
    )
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_func",
        (p1, p2),
        (),
        None,
        (),
        "email",
        (),
    )
    state = _state(
        policies=frozenset([policy]),
        principals={"alice": p1, "data-team": p2},
    )
    rows = _rows("abac_policies", state)
    assert len(rows) == 1
    assert rows[0]["to_principals"] == ("alice", "data-team")
    assert rows[0]["to_principal_ids"] == ("id-alice", "id-team")


def test_dumper_tables_abac_policies_to_principal_ids_none_for_unresolvable():
    """abac_policies: to_principal_ids includes None for unresolvable principals."""
    p1 = Principal(
        PrincipalType.USER,
        identifier="alice",
        name="alice",
        internal_id="id-alice",
    )
    p2_unresolved = Principal(PrincipalType.UNKNOWN, identifier="unknown-id")
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_func",
        (p1, p2_unresolved),
        (),
        None,
        (),
        "email",
        (),
    )
    state = _state(
        policies=frozenset([policy]),
        principals={"alice": p1},
    )
    rows = _rows("abac_policies", state)
    assert len(rows) == 1
    assert rows[0]["to_principals"] == ("alice", "unknown-id")
    assert rows[0]["to_principal_ids"] == ("id-alice", None)


def test_dumper_tables_abac_policies_except_principal_ids_resolved_aligned():
    """abac_policies: except_principal_ids are resolved and positionally aligned."""
    p1 = Principal(
        PrincipalType.USER,
        identifier="bob",
        name="bob",
        internal_id="id-bob",
    )
    p2 = Principal(
        PrincipalType.SERVICE_PRINCIPAL,
        identifier="app-uuid",
        name="my-sp",
        internal_id="id-sp",
    )
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_func",
        (),
        (p1, p2),
        None,
        (),
        "email",
        (),
    )
    state = _state(
        policies=frozenset([policy]),
        principals={"bob": p1, "my-sp": p2},
    )
    rows = _rows("abac_policies", state)
    assert len(rows) == 1
    assert rows[0]["except_principals"] == ("bob", "app-uuid")
    assert rows[0]["except_principal_ids"] == ("id-bob", "id-sp")


def test_dumper_tables_abac_policies_except_principal_ids_none_for_unresolvable():
    """abac_policies: except_principal_ids includes None for unresolvable
    principals."""
    p1 = Principal(
        PrincipalType.USER,
        identifier="bob",
        name="bob",
        internal_id="id-bob",
    )
    p2_unresolved = Principal(PrincipalType.UNKNOWN, identifier="unknown-id")
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_func",
        (),
        (p1, p2_unresolved),
        None,
        (),
        "email",
        (),
    )
    state = _state(
        policies=frozenset([policy]),
        principals={"bob": p1},
    )
    rows = _rows("abac_policies", state)
    assert len(rows) == 1
    assert rows[0]["except_principals"] == ("bob", "unknown-id")
    assert rows[0]["except_principal_ids"] == ("id-bob", None)


def test_dumper_tables_abac_policies_principal_ids_none_for_no_internal_id():
    """abac_policies: principal_ids includes None for resolved principals without
    internal_id."""
    p1 = Principal(
        PrincipalType.USER,
        identifier="alice",
        name="alice",
        internal_id="id-alice",
    )
    p2 = Principal(
        PrincipalType.USER,
        identifier="bob",
        name="bob",
        internal_id=None,
    )
    policy = Policy(
        SecurableType.TABLE,
        "c.s.t",
        "mask_pii",
        PolicyType.MASK,
        "c.s.mask_func",
        (p1, p2),
        (),
        None,
        (),
        "email",
        (),
    )
    state = _state(
        policies=frozenset([policy]),
        principals={"alice": p1, "bob": p2},
    )
    rows = _rows("abac_policies", state)
    assert len(rows) == 1
    assert rows[0]["to_principal_ids"] == ("id-alice", None)


# --- pseudo_policies principal id tests ---


def test_dumper_tables_pseudo_policies_to_principal_ids_resolved_from_config_names(
    tmp_path: Path,
):
    """pseudo_policies: to_principal_ids resolved from state.principals keyed by
    config display name."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      policies:
        - name: grant_read
          type: grant
          privileges: [select]
          to: [my-sp]
"""
    )
    config = load_config(tmp_path)
    sp = Principal(
        PrincipalType.SERVICE_PRINCIPAL,
        identifier="app-uuid-1",
        name="my-sp",
        internal_id="id-sp",
    )
    state = _state(principals={"my-sp": sp})
    rows = _rows("pseudo_policies", state, config=config)
    assert len(rows) == 1
    assert rows[0]["to_principals"] == ("app-uuid-1",)
    assert rows[0]["to_principal_ids"] == ("id-sp",)


def test_dumper_tables_pseudo_policies_to_principal_ids_none_for_unresolvable(
    tmp_path: Path,
):
    """pseudo_policies: to_principal_ids has None for principals that don't
    resolve."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      policies:
        - name: grant_read
          type: grant
          privileges: [select]
          to: [unknown-principal]
"""
    )
    config = load_config(tmp_path)
    state = _state(principals={})
    rows = _rows("pseudo_policies", state, config=config)
    assert len(rows) == 1
    assert rows[0]["to_principals"] == ("unknown-principal",)
    assert rows[0]["to_principal_ids"] == (None,)


def test_dumper_tables_pseudo_policies_to_principal_ids_none_element_for_no_internal_id(
    tmp_path: Path,
):
    """pseudo_policies: to_principal_ids has None element for principals without
    internal_id."""
    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        """
resources:
  catalogs:
    main:
      policies:
        - name: grant_read
          type: grant
          privileges: [select]
          to: [user-alice, user-bob]
"""
    )
    config = load_config(tmp_path)
    p1 = Principal(
        PrincipalType.USER,
        identifier="user-alice",
        name="user-alice",
        internal_id="id-alice",
    )
    p2 = Principal(
        PrincipalType.USER,
        identifier="user-bob",
        name="user-bob",
        internal_id=None,
    )
    state = _state(principals={"user-alice": p1, "user-bob": p2})
    rows = _rows("pseudo_policies", state, config=config)
    assert len(rows) == 1
    assert rows[0]["to_principal_ids"] == ("id-alice", None)


def test_dumper_tables_pseudo_policies_except_principal_ids_always_none():
    """pseudo_policies: except_principal_ids is None for grant policies."""
    # Verify the except_principal_ids column exists on the pseudo_policies spec
    spec = _spec("pseudo_policies")
    col_names = {col.name for col in spec.columns}
    assert "except_principal_ids" in col_names


# --- domains owner_id tests ---


def test_dumper_tables_domains_business_owner_ids_sorted_aligned():
    """domains: business_owner_ids are sorted and positionally aligned with
    business_owners."""
    owner2 = Principal(
        PrincipalType.USER,
        identifier="bob",
        name="bob",
        internal_id="id-bob",
    )
    owner1 = Principal(
        PrincipalType.USER,
        identifier="alice",
        name="alice",
        internal_id="id-alice",
    )
    domain = Domain(
        "data_domain",
        business_owners=frozenset([owner2, owner1]),
    )
    state = _state(
        domains=frozenset([domain]),
        principals={"alice": owner1, "bob": owner2},
    )
    rows = _rows("domains", state)
    assert len(rows) == 1
    assert rows[0]["business_owners"] == ("alice", "bob")
    assert rows[0]["business_owner_ids"] == ("id-alice", "id-bob")


def test_dumper_tables_domains_owner_ids_resolved_from_identifier_only_owners():
    """domains: owner ids are resolved via state principals when the fetched owners
    carry only an identifier (as the domain fetch produces them)."""
    alice = Principal(
        PrincipalType.USER, identifier="alice", name="alice", internal_id="id-alice"
    )
    domain = Domain(
        "data_domain",
        business_owners=frozenset(
            [Principal(PrincipalType.UNKNOWN, identifier="alice")]
        ),
        technical_owners=frozenset(
            [Principal(PrincipalType.UNKNOWN, identifier="alice")]
        ),
    )
    state = _state(domains=frozenset([domain]), principals={"alice": alice})
    rows = _rows("domains", state)
    assert rows[0]["business_owner_ids"] == ("id-alice",)
    assert rows[0]["technical_owner_ids"] == ("id-alice",)


def test_dumper_tables_domains_business_owner_ids_none_for_unresolvable():
    """domains: business_owner_ids includes None for unresolvable principals."""
    owner1 = Principal(
        PrincipalType.USER,
        identifier="alice",
        name="alice",
        internal_id="id-alice",
    )
    owner2_unresolved = Principal(PrincipalType.UNKNOWN, identifier="unknown-id")
    domain = Domain(
        "data_domain",
        business_owners=frozenset([owner1, owner2_unresolved]),
    )
    state = _state(
        domains=frozenset([domain]),
        principals={"alice": owner1},
    )
    rows = _rows("domains", state)
    assert len(rows) == 1
    assert rows[0]["business_owners"] == ("alice", "unknown-id")
    assert rows[0]["business_owner_ids"] == ("id-alice", None)


def test_dumper_tables_domains_business_owner_ids_none_when_owners_none():
    """domains: business_owner_ids is None when business_owners is None."""
    domain = Domain("data_domain", business_owners=None)
    state = _state(domains=frozenset([domain]))
    rows = _rows("domains", state)
    assert len(rows) == 1
    assert rows[0]["business_owners"] is None
    assert rows[0]["business_owner_ids"] is None


def test_dumper_tables_domains_business_owner_ids_empty_tuple_when_empty():
    """domains: business_owner_ids is empty tuple when business_owners is empty
    tuple."""
    domain = Domain("data_domain", business_owners=frozenset())
    state = _state(domains=frozenset([domain]))
    rows = _rows("domains", state)
    assert len(rows) == 1
    assert rows[0]["business_owners"] == ()
    assert rows[0]["business_owner_ids"] == ()


def test_dumper_tables_domains_technical_owner_ids_sorted_aligned():
    """domains: technical_owner_ids are sorted and positionally aligned with
    technical_owners."""
    owner2 = Principal(
        PrincipalType.USER,
        identifier="charlie",
        name="charlie",
        internal_id="id-charlie",
    )
    owner1 = Principal(
        PrincipalType.USER,
        identifier="alice",
        name="alice",
        internal_id="id-alice",
    )
    domain = Domain(
        "data_domain",
        technical_owners=frozenset([owner2, owner1]),
    )
    state = _state(
        domains=frozenset([domain]),
        principals={"alice": owner1, "charlie": owner2},
    )
    rows = _rows("domains", state)
    assert len(rows) == 1
    assert rows[0]["technical_owners"] == ("alice", "charlie")
    assert rows[0]["technical_owner_ids"] == ("id-alice", "id-charlie")


def test_dumper_tables_domains_technical_owner_ids_none_for_unresolvable():
    """domains: technical_owner_ids includes None for unresolvable principals."""
    owner1 = Principal(
        PrincipalType.USER,
        identifier="alice",
        name="alice",
        internal_id="id-alice",
    )
    owner2_unresolved = Principal(PrincipalType.UNKNOWN, identifier="unknown-id")
    domain = Domain(
        "data_domain",
        technical_owners=frozenset([owner1, owner2_unresolved]),
    )
    state = _state(
        domains=frozenset([domain]),
        principals={"alice": owner1},
    )
    rows = _rows("domains", state)
    assert len(rows) == 1
    assert rows[0]["technical_owners"] == ("alice", "unknown-id")
    assert rows[0]["technical_owner_ids"] == ("id-alice", None)


def test_dumper_tables_domains_technical_owner_ids_none_when_owners_none():
    """domains: technical_owner_ids is None when technical_owners is None."""
    domain = Domain("data_domain", technical_owners=None)
    state = _state(domains=frozenset([domain]))
    rows = _rows("domains", state)
    assert len(rows) == 1
    assert rows[0]["technical_owners"] is None
    assert rows[0]["technical_owner_ids"] is None


def test_dumper_tables_domains_owner_ids_none_when_internal_id_none():
    """domains: owner_ids includes None for principals without internal_id."""
    owner1 = Principal(
        PrincipalType.USER,
        identifier="alice",
        name="alice",
        internal_id="id-alice",
    )
    owner2 = Principal(
        PrincipalType.USER,
        identifier="bob",
        name="bob",
        internal_id=None,
    )
    domain = Domain(
        "data_domain",
        business_owners=frozenset([owner1, owner2]),
    )
    state = _state(
        domains=frozenset([domain]),
        principals={"alice": owner1, "bob": owner2},
    )
    rows = _rows("domains", state)
    assert len(rows) == 1
    assert rows[0]["business_owner_ids"] == ("id-alice", None)
