from __future__ import annotations

from datetime import date

from abac.configs import GrantPolicyConfig, ResourcesConfig, iter_policy_configs
from abac.errors import UngovernedTagError
from abac.logger import ChangeLogger
from abac.resources.principals import Principal
from abac.resources.privileges import (
    SecurablePrivilege,
    compile_desired_privileges,
    is_active_grant_policy,
    match_grant_policy_privileges,
    resolve_grant_policy_privileges,
)
from abac.resources.tags import SecurableTag
from abac.types import (
    PrincipalType,
    PrivilegeType,
    SecurableType,
)

# Permissive superset of every tag key used across the fixtures in this file.
# Tests that target the "ungoverned tag" validation pass a narrower set explicitly.
_GOVERNED_TAGS_IN_FIXTURES = {
    "sales",
    "a",
    "b",
    "env",
    "public",
    "writable",
    "pii",
    "team",
    "dept",
    "zone",
    "domain",
    "other",
    "level",
}


def _change_logger() -> ChangeLogger:
    return ChangeLogger()


def _compile(
    config: ResourcesConfig,
    desired_tags: set[SecurableTag],
    governed_tag_names: set[str] | None = None,
    change_logger: ChangeLogger | None = None,
    run_date: date | None = None,
    securable_inventory: list[tuple[SecurableType, str]] | None = None,
) -> set[SecurablePrivilege]:
    names = (
        _GOVERNED_TAGS_IN_FIXTURES if governed_tag_names is None else governed_tag_names
    )
    logger = change_logger if change_logger is not None else _change_logger()
    return compile_desired_privileges(
        config,
        desired_tags,
        names,
        logger,
        run_date=run_date,
        securable_inventory=securable_inventory or (),
    )


def _direct_volume_policy_config(
    privileges: list[str], policy_overrides: dict | None = None
) -> ResourcesConfig:
    policy = {
        "name": "read_volume",
        "type": "grant",
        "privileges": privileges,
        "to": ["team"],
        **(policy_overrides or {}),
    }
    return ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "schemas": [
                        {
                            "name": "schema",
                            "volumes": [{"name": "volume", "policies": [policy]}],
                        }
                    ],
                }
            }
        }
    )


def _direct_volume_read_privilege() -> SecurablePrivilege:
    return SecurablePrivilege(
        securable_type=SecurableType.VOLUME,
        securable_full_name="cat.schema.volume",
        principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
        privilege_type=PrivilegeType.READ_VOLUME,
    )


# ---------------------------------------------------------------------------
# Resolution of policies into privileges
# ---------------------------------------------------------------------------


def test_privilege_compiler_computes_privileges_from_policy():
    """A grant policy with tags: {sales: None} and a table tagged {sales: ""}
    produces SecurablePrivilege entries for each principal x privilege."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_catalog": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select", "modify"],
                            "to": ["analysts", "engineers"],
                            "has_tags": {"sales": None},
                        }
                    ],
                    "schemas": [
                        {
                            "name": "default",
                            "tables": [{"name": "orders"}],
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_catalog.default.orders",
            tag_name="sales",
            tag_value="",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_catalog.default.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="analysts"),
            privilege_type=PrivilegeType.SELECT,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_catalog.default.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="analysts"),
            privilege_type=PrivilegeType.MODIFY,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_catalog.default.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="engineers"),
            privilege_type=PrivilegeType.SELECT,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_catalog.default.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="engineers"),
            privilege_type=PrivilegeType.MODIFY,
        ),
    }


def test_privilege_compiler_policy_uses_and_semantics_for_multiple_tags():
    """A policy with tags: {a: x, b: y} only matches objects that have BOTH tags."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"a": "x", "b": "y"},
                        }
                    ],
                }
            }
        }
    )

    # table_both has both tags — should match
    # table_one has only one tag — should NOT match
    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.table_both",
            tag_name="a",
            tag_value="x",
        ),
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.table_both",
            tag_name="b",
            tag_value="y",
        ),
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.table_one",
            tag_name="a",
            tag_value="x",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.table_both",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        ),
    }


def test_privilege_compiler_policy_uses_or_semantics_for_has_any_of_tags():
    """A policy with has_any_of_tags: {a: x, b: y} matches an object carrying
    EITHER tag (OR semantics)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_any_of_tags": {"a": "x", "b": "y"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        # table_a has only tag a — should match
        SecurableTag(SecurableType.TABLE, "cat.s.table_a", "a", "x"),
        # table_b has only tag b — should match
        SecurableTag(SecurableType.TABLE, "cat.s.table_b", "b", "y"),
        # table_none has neither matching tag — should NOT match
        SecurableTag(SecurableType.TABLE, "cat.s.table_none", "b", "z"),
    }

    result = _compile(config, desired_tags)

    matched_names = {p.securable_full_name for p in result}
    assert matched_names == {"cat.s.table_a", "cat.s.table_b"}


def test_privilege_compiler_combines_has_tags_and_has_any_of_tags_with_and():
    """A policy with both fields requires ALL has_tags AND at least one
    has_any_of_tags (AND-of-groups)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                            "has_any_of_tags": {"zone": "landing", "domain": "sales"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        # match: env=prod AND one of the OR group
        SecurableTag(SecurableType.TABLE, "cat.s.match", "env", "prod"),
        SecurableTag(SecurableType.TABLE, "cat.s.match", "zone", "landing"),
        # no match: has the OR tag but missing required env=prod
        SecurableTag(SecurableType.TABLE, "cat.s.no_env", "zone", "landing"),
        # no match: has env=prod but none of the OR group
        SecurableTag(SecurableType.TABLE, "cat.s.no_or", "env", "prod"),
    }

    result = _compile(config, desired_tags)

    matched_names = {p.securable_full_name for p in result}
    assert matched_names == {"cat.s.match"}


def test_privilege_compiler_skips_grant_policy_with_ungoverned_has_any_of_tags():
    """An ungoverned tag key in has_any_of_tags drops the policy and logs an error."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_any_of_tags": {"ungoverned_key": "*"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.TABLE, "cat.s.t", "ungoverned_key", "whatever"),
    }
    change_logger = _change_logger()

    result = _compile(
        config,
        desired_tags,
        governed_tag_names={"env"},
        change_logger=change_logger,
    )

    assert change_logger.has_errors
    exceptions = [e.exception for e in change_logger.errors]
    assert any(isinstance(e, UngovernedTagError) for e in exceptions)
    combined = " ".join(str(e) for e in exceptions) + " ".join(
        e.context for e in change_logger.errors
    )
    assert "ungoverned_key" in combined
    assert result == set()


def test_privilege_compiler_policy_skips_objects_without_matching_tags():
    """Objects without matching tags produce no privileges."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.orders",
            tag_name="env",
            tag_value="dev",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == set()


def test_privilege_compiler_handles_multiple_policies_per_catalog():
    """Two policies on the same catalog each independently match and generate privileges."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g1",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["readers"],
                            "has_tags": {"public": None},
                        },
                        {
                            "name": "g2",
                            "type": "grant",
                            "privileges": ["modify"],
                            "to": ["writers"],
                            "has_tags": {"writable": None},
                        },
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.t1",
            tag_name="public",
            tag_value="",
        ),
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.t2",
            tag_name="writable",
            tag_value="",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.t1",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="readers"),
            privilege_type=PrivilegeType.SELECT,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.t2",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="writers"),
            privilege_type=PrivilegeType.MODIFY,
        ),
    }


def test_privilege_compiler_handles_catalog_with_no_policies():
    """A catalog with no policies produces an empty set."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "schemas": [
                        {
                            "name": "sales",
                            "tables": [{"name": "orders", "tags": {"pii": "true"}}],
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.sales.orders",
            tag_name="pii",
            tag_value="true",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == set()


def test_privilege_compiler_matches_schema_level_policy():
    """A grant policy on a schema matches against desired tags for that schema."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_catalog": {
                    "schemas": [
                        {
                            "name": "sales",
                            "tags": {"team": "data"},
                            "policies": [
                                {
                                    "name": "g",
                                    "type": "grant",
                                    "privileges": ["select"],
                                    "to": ["data_engineers"],
                                    "has_tags": {"team": "data"},
                                }
                            ],
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="my_catalog.sales",
            tag_name="team",
            tag_value="data",
        ),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="my_catalog.sales",
            principal=Principal(
                principal_type=PrincipalType.UNKNOWN, name="data_engineers"
            ),
            privilege_type=PrivilegeType.SELECT,
        )
        in result
    )


def test_privilege_compiler_matches_table_level_policy():
    """A grant policy on a table matches against desired tags for that table."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_catalog": {
                    "schemas": [
                        {
                            "name": "sales",
                            "tables": [
                                {
                                    "name": "orders",
                                    "tags": {"sales": None},
                                    "policies": [
                                        {
                                            "name": "g",
                                            "type": "grant",
                                            "privileges": ["modify"],
                                            "to": ["sales_team"],
                                            "has_tags": {"sales": None},
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_catalog.sales.orders",
            tag_name="sales",
            tag_value="",
        ),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_catalog.sales.orders",
            principal=Principal(
                principal_type=PrincipalType.UNKNOWN, name="sales_team"
            ),
            privilege_type=PrivilegeType.MODIFY,
        )
        in result
    )


def test_privilege_compiler_collects_policies_from_all_levels():
    """Policies at catalog, schema, and table levels all produce privileges."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_catalog": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use_catalog"],
                            "to": ["all_users"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                    "schemas": [
                        {
                            "name": "sales",
                            "policies": [
                                {
                                    "name": "g",
                                    "type": "grant",
                                    "privileges": ["select"],
                                    "to": ["data_engineers"],
                                    "has_tags": {"team": "data"},
                                }
                            ],
                            "tables": [
                                {
                                    "name": "orders",
                                    "policies": [
                                        {
                                            "name": "g",
                                            "type": "grant",
                                            "privileges": ["modify"],
                                            "to": ["sales_team"],
                                            "has_tags": {"sales": None},
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.CATALOG,
            securable_full_name="my_catalog",
            tag_name="env",
            tag_value="prod",
        ),
        SecurableTag(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="my_catalog.sales",
            tag_name="team",
            tag_value="data",
        ),
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_catalog.sales.orders",
            tag_name="sales",
            tag_value="",
        ),
    }

    result = _compile(config, desired_tags)

    assert len(result) >= 3
    assert (
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="my_catalog",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="all_users"),
            privilege_type=PrivilegeType.USE_CATALOG,
        )
        in result
    )
    assert (
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="my_catalog.sales",
            principal=Principal(
                principal_type=PrincipalType.UNKNOWN, name="data_engineers"
            ),
            privilege_type=PrivilegeType.SELECT,
        )
        in result
    )
    assert (
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_catalog.sales.orders",
            principal=Principal(
                principal_type=PrincipalType.UNKNOWN, name="sales_team"
            ),
            privilege_type=PrivilegeType.MODIFY,
        )
        in result
    )


# ---------------------------------------------------------------------------
# Matches against desired_tags parameter, not raw config
# ---------------------------------------------------------------------------


def test_privilege_compiler_matches_against_desired_tags():
    """The compiler uses the desired_tags parameter (not raw config) to match;
    if desired_tags is empty, no privileges are generated even if config has tags."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "tags": {"env": "prod"},
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                    "schemas": [
                        {
                            "name": "s",
                            "tags": {"env": "prod"},
                            "tables": [
                                {"name": "t", "tags": {"env": "prod"}},
                            ],
                        }
                    ],
                }
            }
        }
    )

    # Even though the config defines tags, passing an empty desired_tags set
    # means no securables can match the policy.
    result = _compile(config, desired_tags=set())

    assert result == set()


# ---------------------------------------------------------------------------
# SecurablePrivilege output type
# ---------------------------------------------------------------------------


def test_privilege_compiler_emits_securable_privileges_with_unresolved_principals():
    """The compiler emits SecurablePrivilege instances whose principals are unresolved."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["my_team"],
                            "has_tags": {"dept": "eng"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.t",
            tag_name="dept",
            tag_value="eng",
        ),
    }

    result = _compile(config, desired_tags)

    assert isinstance(result, set)
    for elem in result:
        assert isinstance(elem, SecurablePrivilege)
        assert elem.principal.principal_type == PrincipalType.UNKNOWN
        assert elem.principal.name == "my_team"
        assert elem.principal.identifier == ""


# ---------------------------------------------------------------------------
# Privilege-securable compatibility
# ---------------------------------------------------------------------------


def test_privilege_compiler_filters_incompatible_privilege_for_volume():
    """SELECT is incompatible with VOLUME and should be filtered out;
    READ_VOLUME is compatible and should remain."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select", "read_volume"],
                            "to": ["team"],
                            "has_tags": {"zone": "landing"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.VOLUME,
            securable_full_name="cat.raw.events",
            tag_name="zone",
            tag_value="landing",
        ),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.VOLUME,
            securable_full_name="cat.raw.events",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.READ_VOLUME,
        )
        in result
    )

    # SELECT is not valid on a VOLUME — must be excluded
    select_privileges = {p for p in result if p.privilege_type == PrivilegeType.SELECT}
    assert select_privileges == set()


def test_privilege_compiler_allows_select_on_table():
    """SELECT is compatible with TABLE; READ_VOLUME is not and should be filtered out."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select", "read_volume"],
                            "to": ["team"],
                            "has_tags": {"zone": "landing"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.raw.events",
            tag_name="zone",
            tag_value="landing",
        ),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.raw.events",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        )
        in result
    )

    # READ_VOLUME is not valid on a TABLE — must be excluded
    read_volume_privileges = {
        p for p in result if p.privilege_type == PrivilegeType.READ_VOLUME
    }
    assert read_volume_privileges == set()


def test_privilege_compiler_allows_all_privileges_on_any_securable():
    """ALL_PRIVILEGES is compatible with any securable type, including VOLUME."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["all_privileges"],
                            "to": ["team"],
                            "has_tags": {"zone": "landing"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.VOLUME,
            securable_full_name="cat.raw.files",
            tag_name="zone",
            tag_value="landing",
        ),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.VOLUME,
            securable_full_name="cat.raw.files",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.ALL_PRIVILEGES,
        )
        in result
    )


def test_privilege_compiler_allows_read_metadata_on_any_securable():
    """READ_METADATA is compatible with any securable type, including TABLE."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["read_metadata"],
                            "to": ["team"],
                            "has_tags": {"zone": "landing"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.raw.events",
            tag_name="zone",
            tag_value="landing",
        ),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.raw.events",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.READ_METADATA,
        )
        in result
    )


# ---------------------------------------------------------------------------
# Expiry date
# ---------------------------------------------------------------------------


def test_privilege_compiler_excludes_expired_policy():
    """A grant policy whose expiry_date <= run_date produces no privileges."""
    from datetime import date

    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                            "expiry_date": date(2025, 1, 1),
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            tag_name="env",
            tag_value="prod",
        ),
    }

    result = _compile(config, desired_tags, run_date=date(2025, 1, 1))

    assert result == set()


def test_privilege_compiler_includes_active_policy():
    """A grant policy whose expiry_date > run_date produces privileges normally."""
    from datetime import date

    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                            "expiry_date": date(2026, 12, 31),
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            tag_name="env",
            tag_value="prod",
        ),
    }

    result = _compile(config, desired_tags, run_date=date(2025, 6, 1))

    assert len(result) > 0


def test_privilege_compiler_includes_policy_with_no_expiry():
    """A grant policy with no expiry_date is always active regardless of run_date."""
    from datetime import date

    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            tag_name="env",
            tag_value="prod",
        ),
    }

    result = _compile(config, desired_tags, run_date=date(2099, 12, 31))

    assert len(result) > 0


# ---------------------------------------------------------------------------
# Tagless direct policies
# ---------------------------------------------------------------------------


def test_privilege_compiler_grants_directly_when_policy_has_no_tags():
    """A grant policy with empty tags grants directly to its attached securable (catalog)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use_catalog"],
                            "to": ["team"],
                            "has_tags": {},
                        }
                    ],
                }
            }
        }
    )

    result = _compile(config, set())

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="my_cat",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_CATALOG,
        )
        in result
    )


def test_privilege_compiler_grants_directly_to_schema_when_policy_has_no_tags():
    """A grant policy with empty tags on a schema grants directly to that schema."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "schemas": [
                        {
                            "name": "sales",
                            "policies": [
                                {
                                    "name": "g",
                                    "type": "grant",
                                    "privileges": ["use_schema"],
                                    "to": ["team"],
                                    "has_tags": {},
                                }
                            ],
                        }
                    ],
                }
            }
        }
    )

    result = _compile(config, set())

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="my_cat.sales",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_SCHEMA,
        )
        in result
    )


def test_privilege_compiler_emits_only_volume_privilege_for_direct_tagless_volume_policy():
    """A tagless policy attached to a volume grants only on that volume."""
    config = _direct_volume_policy_config(
        ["read_volume"], policy_overrides={"has_tags": {}}
    )

    result = _compile(config, desired_tags=set())

    assert result == {_direct_volume_read_privilege()}


def test_privilege_compiler_grants_directly_to_volume_when_has_tags_omitted():
    """A volume-attached policy does not require a tag match condition."""
    config = _direct_volume_policy_config(["read_volume"])

    result = _compile(config, desired_tags=set())

    assert result == {_direct_volume_read_privilege()}


def test_privilege_compiler_expands_read_abstraction_on_direct_volume_policy():
    """The read abstraction on a volume expands only to READ_VOLUME."""
    config = _direct_volume_policy_config(["read"], policy_overrides={"for": "volume"})

    result = _compile(config, desired_tags=set())

    assert result == {_direct_volume_read_privilege()}


# ---------------------------------------------------------------------------
# Scoped policy matching
# ---------------------------------------------------------------------------


def test_privilege_compiler_scopes_policy_to_attached_securable():
    """A tag-matching policy on schema 'sales' only matches objects within
    that schema, not objects in sibling schema 'hr' even if they share the
    same tags."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "schemas": [
                        {
                            "name": "sales",
                            "policies": [
                                {
                                    "name": "g",
                                    "type": "grant",
                                    "privileges": ["select"],
                                    "to": ["team"],
                                    "has_tags": {"dept": "eng"},
                                }
                            ],
                            "tables": [{"name": "orders", "tags": {"dept": "eng"}}],
                        },
                        {
                            "name": "hr",
                            "tables": [{"name": "employees", "tags": {"dept": "eng"}}],
                        },
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.sales.orders",
            tag_name="dept",
            tag_value="eng",
        ),
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.hr.employees",
            tag_name="dept",
            tag_value="eng",
        ),
    }

    result = _compile(config, desired_tags)

    # Policy is on schema 'sales' — should match its child table only
    assert (
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.sales.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        )
        in result
    )

    # Should NOT match table in sibling schema 'hr'
    assert (
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.hr.employees",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        )
        not in result
    )


def test_privilege_compiler_scopes_catalog_policy_to_all_children():
    """A tag-matching policy at catalog level matches objects in ALL schemas
    under that catalog."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                    "schemas": [
                        {
                            "name": "sales",
                            "tables": [{"name": "orders", "tags": {"env": "prod"}}],
                        },
                        {
                            "name": "hr",
                            "tables": [{"name": "employees", "tags": {"env": "prod"}}],
                        },
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.sales.orders",
            tag_name="env",
            tag_value="prod",
        ),
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.hr.employees",
            tag_name="env",
            tag_value="prod",
        ),
    }

    result = _compile(config, desired_tags)

    # Catalog-level policy should match tables in BOTH schemas
    assert (
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.sales.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        )
        in result
    )

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.hr.employees",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        )
        in result
    )


def test_privilege_compiler_and_semantics_with_scoped_policy():
    """A schema-level policy requiring TWO tags only matches tables that have
    BOTH tags; tables with only one of the two tags are excluded."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "schemas": [
                        {
                            "name": "sales",
                            "policies": [
                                {
                                    "name": "g",
                                    "type": "grant",
                                    "privileges": ["select"],
                                    "to": ["team"],
                                    "has_tags": {"dept": "eng", "level": "senior"},
                                }
                            ],
                            "tables": [
                                {
                                    "name": "orders",
                                    "tags": {"dept": "eng", "level": "senior"},
                                },
                                {"name": "users", "tags": {"dept": "eng"}},
                            ],
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        # orders has BOTH tags
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.sales.orders",
            tag_name="dept",
            tag_value="eng",
        ),
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.sales.orders",
            tag_name="level",
            tag_value="senior",
        ),
        # users has only one tag
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.sales.users",
            tag_name="dept",
            tag_value="eng",
        ),
    }

    result = _compile(config, desired_tags)

    # orders should match — has both tags
    assert (
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.sales.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        )
        in result
    )

    # users should NOT match — missing 'level: senior' tag
    assert (
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.sales.users",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        )
        not in result
    )


# ---------------------------------------------------------------------------
# Wildcard tag value ("*")
# ---------------------------------------------------------------------------


def test_privilege_compiler_wildcard_matches_any_tag_value():
    """has_tags: {domain: '*'} should match objects with any value for 'domain'."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"domain": "*"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.s.orders",
            tag_name="domain",
            tag_value="sales",
        ),
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.s.logs",
            tag_name="domain",
            tag_value="platform",
        ),
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_cat.s.untagged",
            tag_name="other",
            tag_value="x",
        ),
    }

    result = _compile(config, desired_tags)

    matched_names = {p.securable_full_name for p in result}
    # Both tagged objects match regardless of value
    assert "my_cat.s.orders" in matched_names
    assert "my_cat.s.logs" in matched_names
    # Object without the 'domain' tag does not match
    assert "my_cat.s.untagged" not in matched_names


def test_privilege_compiler_wildcard_combines_with_concrete_tags():
    """has_tags with one '*' and one concrete value uses AND semantics —
    both tags must be present, the concrete one must also have the matching value."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"domain": "*", "level": "senior"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        # Matches: has both tags, 'level' is senior
        SecurableTag(SecurableType.TABLE, "my_cat.s.orders", "domain", "sales"),
        SecurableTag(SecurableType.TABLE, "my_cat.s.orders", "level", "senior"),
        # Does not match: wrong level value
        SecurableTag(SecurableType.TABLE, "my_cat.s.logs", "domain", "platform"),
        SecurableTag(SecurableType.TABLE, "my_cat.s.logs", "level", "junior"),
        # Does not match: missing 'level' tag
        SecurableTag(SecurableType.TABLE, "my_cat.s.untagged", "domain", "sales"),
    }

    result = _compile(config, desired_tags)

    matched_names = {p.securable_full_name for p in result}
    assert matched_names == {"my_cat.s.orders"}


# ---------------------------------------------------------------------------
# USE_CATALOG / USE_SCHEMA cascading to parent securables
# ---------------------------------------------------------------------------


def test_privilege_compiler_cascades_use_catalog_up_to_parent_when_match_is_schema():
    """USE_CATALOG on a policy whose tag matches a schema is emitted on the parent catalog."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use_catalog"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.SCHEMA, "cat.sales", "env", "prod"),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_CATALOG,
        )
        in result
    )
    # USE_CATALOG must not land on the schema itself
    assert not any(
        p.securable_type == SecurableType.SCHEMA
        and p.privilege_type == PrivilegeType.USE_CATALOG
        for p in result
    )


def test_privilege_compiler_cascades_use_catalog_up_to_parent_when_match_is_table():
    """USE_CATALOG on a policy whose tag matches a table is emitted on the grandparent catalog."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use_catalog"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.TABLE, "cat.sales.orders", "env", "prod"),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_CATALOG,
        )
        in result
    )
    # USE_CATALOG must not land on the table
    assert not any(
        p.securable_type == SecurableType.TABLE
        and p.privilege_type == PrivilegeType.USE_CATALOG
        for p in result
    )


def test_privilege_compiler_cascades_use_catalog_up_to_parent_when_match_is_volume():
    """USE_CATALOG on a policy whose tag matches a volume is emitted on the grandparent catalog."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use_catalog"],
                            "to": ["team"],
                            "has_tags": {"zone": "landing"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.VOLUME, "cat.raw.events", "zone", "landing"),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_CATALOG,
        )
        in result
    )
    assert not any(
        p.securable_type == SecurableType.VOLUME
        and p.privilege_type == PrivilegeType.USE_CATALOG
        for p in result
    )


def test_privilege_compiler_cascades_use_schema_up_to_parent_when_match_is_table():
    """USE_SCHEMA on a policy whose tag matches a table is emitted on the parent schema."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use_schema"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.TABLE, "cat.sales.orders", "env", "prod"),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_SCHEMA,
        )
        in result
    )
    assert not any(
        p.securable_type == SecurableType.TABLE
        and p.privilege_type == PrivilegeType.USE_SCHEMA
        for p in result
    )


def test_privilege_compiler_cascades_use_schema_up_to_parent_when_match_is_volume():
    """USE_SCHEMA on a policy whose tag matches a volume is emitted on the parent schema."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use_schema"],
                            "to": ["team"],
                            "has_tags": {"zone": "landing"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.VOLUME, "cat.raw.events", "zone", "landing"),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.raw",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_SCHEMA,
        )
        in result
    )
    assert not any(
        p.securable_type == SecurableType.VOLUME
        and p.privilege_type == PrivilegeType.USE_SCHEMA
        for p in result
    )


def test_privilege_compiler_emits_use_catalog_on_catalog_when_match_is_catalog():
    """USE_CATALOG on a policy whose tag matches the catalog is emitted on that catalog (identity)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use_catalog"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.CATALOG, "cat", "env", "prod"),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_CATALOG,
        )
        in result
    )


def test_privilege_compiler_emits_use_schema_on_schema_when_match_is_schema():
    """USE_SCHEMA on a policy whose tag matches a schema is emitted on that schema (identity)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use_schema"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.SCHEMA, "cat.sales", "env", "prod"),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_SCHEMA,
        )
        in result
    )


def test_privilege_compiler_emits_use_schema_on_catalog_when_match_is_catalog():
    """USE_SCHEMA on a policy whose tag matches the catalog itself is emitted on the catalog
    (UC semantics: grant USE_SCHEMA across all schemas in the catalog). Preserves existing behavior."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use_schema"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.CATALOG, "cat", "env", "prod"),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_SCHEMA,
        )
        in result
    )


def test_privilege_compiler_deduplicates_cascaded_use_catalog_when_many_children_match_same_policy():
    """Multiple tables in the same catalog all cascading USE_CATALOG produce one emission, not many."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use_catalog"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.TABLE, "cat.sales.orders", "env", "prod"),
        SecurableTag(SecurableType.TABLE, "cat.sales.customers", "env", "prod"),
        SecurableTag(SecurableType.TABLE, "cat.hr.employees", "env", "prod"),
        SecurableTag(SecurableType.VOLUME, "cat.raw.events", "env", "prod"),
    }

    result = _compile(config, desired_tags)

    use_catalog_entries = [
        p for p in result if p.privilege_type == PrivilegeType.USE_CATALOG
    ]
    assert len(use_catalog_entries) == 1
    assert use_catalog_entries[0].securable_type == SecurableType.CATALOG
    assert use_catalog_entries[0].securable_full_name == "cat"


def test_privilege_compiler_deduplicates_cascaded_use_schema_when_many_tables_match_same_policy_in_one_schema():
    """Multiple tagged tables in the same schema cascade to a single USE_SCHEMA emission on that schema."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use_schema"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.TABLE, "cat.sales.orders", "env", "prod"),
        SecurableTag(SecurableType.TABLE, "cat.sales.customers", "env", "prod"),
        SecurableTag(SecurableType.TABLE, "cat.sales.invoices", "env", "prod"),
    }

    result = _compile(config, desired_tags)

    use_schema_entries = [
        p for p in result if p.privilege_type == PrivilegeType.USE_SCHEMA
    ]
    assert len(use_schema_entries) == 1
    assert use_schema_entries[0].securable_type == SecurableType.SCHEMA
    assert use_schema_entries[0].securable_full_name == "cat.sales"


def test_privilege_compiler_emits_select_on_table_and_cascades_use_catalog_and_use_schema_when_policy_lists_all_three():
    """A single policy listing [select, use_catalog, use_schema] matching a table emits:
    SELECT on the table, USE_SCHEMA on the parent schema, USE_CATALOG on the grandparent catalog."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select", "use_catalog", "use_schema"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.TABLE, "cat.sales.orders", "env", "prod"),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.sales.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        )
        in result
    )
    assert (
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_SCHEMA,
        )
        in result
    )
    assert (
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_CATALOG,
        )
        in result
    )


def test_privilege_compiler_drops_use_catalog_when_policy_attached_at_table_level():
    """A grant policy attached to a table cannot reach up to the catalog — USE_CATALOG
    and USE_SCHEMA targets fall outside the policy's scope and are dropped; only
    table-level privileges survive."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "schemas": [
                        {
                            "name": "sales",
                            "tables": [
                                {
                                    "name": "orders",
                                    "policies": [
                                        {
                                            "name": "g",
                                            "type": "grant",
                                            "privileges": [
                                                "select",
                                                "use_catalog",
                                                "use_schema",
                                            ],
                                            "to": ["team"],
                                            "has_tags": {},
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            }
        }
    )

    result = _compile(config, set())

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.sales.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        )
        in result
    )
    # USE_CATALOG and USE_SCHEMA must not leak outside the table-level scope.
    assert not any(p.privilege_type == PrivilegeType.USE_CATALOG for p in result)
    assert not any(p.privilege_type == PrivilegeType.USE_SCHEMA for p in result)


def test_privilege_compiler_drops_use_catalog_when_policy_attached_at_schema_level_matches_child_table():
    """A schema-attached grant policy that matches a tagged child table still cannot
    reach the catalog — USE_CATALOG is dropped, while USE_SCHEMA (target = the schema
    itself, which is in scope) is emitted on the schema."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "schemas": [
                        {
                            "name": "sales",
                            "policies": [
                                {
                                    "name": "g",
                                    "type": "grant",
                                    "privileges": [
                                        "select",
                                        "use_catalog",
                                        "use_schema",
                                    ],
                                    "to": ["team"],
                                    "has_tags": {"env": "prod"},
                                }
                            ],
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.TABLE, "cat.sales.orders", "env", "prod"),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.sales.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        )
        in result
    )
    assert (
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_SCHEMA,
        )
        in result
    )
    # Parent catalog is outside the policy's scope.
    assert not any(p.privilege_type == PrivilegeType.USE_CATALOG for p in result)


def test_privilege_compiler_cascades_use_catalog_for_each_principal_when_policy_has_multiple_principals():
    """A policy listing multiple principals cascades USE_CATALOG to the parent catalog for each."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use_catalog"],
                            "to": ["analysts", "engineers", "auditors"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.TABLE, "cat.sales.orders", "env", "prod"),
    }

    result = _compile(config, desired_tags)

    for principal_name in ("analysts", "engineers", "auditors"):
        assert (
            SecurablePrivilege(
                securable_type=SecurableType.CATALOG,
                securable_full_name="cat",
                principal=Principal(
                    principal_type=PrincipalType.UNKNOWN, name=principal_name
                ),
                privilege_type=PrivilegeType.USE_CATALOG,
            )
            in result
        )


# ---------------------------------------------------------------------------
# Columns don't support grants in UC — never emit privileges on COLUMN securables
# ---------------------------------------------------------------------------


def test_privilege_compiler_does_not_emit_privileges_on_columns():
    """Unity Catalog does not support column-level GRANT/REVOKE. A policy whose
    tag matches a COLUMN must never produce a SecurablePrivilege with
    securable_type=COLUMN — such an entry would cause the executor to emit
    invalid ``GRANT ... ON COLUMN ...`` SQL."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select", "modify"],
                            "to": ["analysts"],
                            "has_tags": {"pii": "email"},
                        }
                    ],
                }
            }
        }
    )
    # A column (not a table) carries the tag.
    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.COLUMN,
            securable_full_name="cat.sales.orders.email",
            tag_name="pii",
            tag_value="email",
        ),
    }

    result = _compile(config, desired_tags)

    # No COLUMN-targeted privileges — UC would reject them at execute time.
    column_privileges = {p for p in result if p.securable_type == SecurableType.COLUMN}
    assert column_privileges == set(), (
        f"Expected no COLUMN-targeted privileges, got: {column_privileges}"
    )


def test_privilege_compiler_ignores_column_tags_for_use_catalog_and_use_schema_cascade():
    """Column-level tags are ignored completely by the privileges domain. A grant
    policy whose tag matches only a COLUMN emits nothing — not even the
    USE_CATALOG / USE_SCHEMA traverse grants that would otherwise cascade to the
    column's ancestor catalog and schema."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use_catalog", "use_schema", "select"],
                            "to": ["analysts"],
                            "has_tags": {"pii": "email"},
                        }
                    ],
                }
            }
        }
    )
    # The matching tag exists ONLY on a column.
    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.COLUMN,
            securable_full_name="cat.sales.orders.email",
            tag_name="pii",
            tag_value="email",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == set(), (
        f"Expected no privileges from a column-only tag match, got: {result}"
    )


def test_privilege_compiler_ignores_column_tags_but_still_matches_sibling_table():
    """Excluding columns from matching is column-specific: a table carrying the
    same tag still matches and grants normally, while the column contributes
    nothing."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["analysts"],
                            "has_tags": {"pii": "email"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.COLUMN,
            securable_full_name="cat.sales.orders.email",
            tag_name="pii",
            tag_value="email",
        ),
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.sales.orders",
            tag_name="pii",
            tag_value="email",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.sales.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="analysts"),
            privilege_type=PrivilegeType.SELECT,
        ),
    }


# ---------------------------------------------------------------------------
# Governed-tag validation
# ---------------------------------------------------------------------------


def test_privilege_compiler_logs_error_when_grant_policy_tag_is_ungoverned():
    """A grant policy whose has_tags references an ungoverned tag key logs
    an error identifying the offending key."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"ungoverned_key": "*"},
                        }
                    ],
                }
            }
        }
    )
    change_logger = _change_logger()

    _compile(
        config,
        desired_tags=set(),
        governed_tag_names={"env"},
        change_logger=change_logger,
    )

    assert change_logger.has_errors
    exceptions = [e.exception for e in change_logger.errors]
    assert any(isinstance(e, UngovernedTagError) for e in exceptions)
    combined = " ".join(str(e) for e in exceptions) + " ".join(
        e.context for e in change_logger.errors
    )
    assert "ungoverned_key" in combined


def test_privilege_compiler_skips_grant_policy_with_ungoverned_tag():
    """A grant policy referencing an ungoverned tag emits no privileges, while
    other grant policies in the same config compile normally."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g1",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["bad_team"],
                            "has_tags": {"ungoverned_key": "*"},
                        },
                        {
                            "name": "g2",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["good_team"],
                            "has_tags": {"env": "prod"},
                        },
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.TABLE, "cat.s.t", "env", "prod"),
        SecurableTag(SecurableType.TABLE, "cat.s.t", "ungoverned_key", "whatever"),
    }

    result = _compile(
        config,
        desired_tags,
        governed_tag_names={"env"},
    )

    principals_in_result = {p.principal.name for p in result}
    assert "good_team" in principals_in_result
    assert "bad_team" not in principals_in_result


def test_privilege_compiler_accepts_tag_in_union_of_desired_and_actual_governed_tags():
    """A grant policy whose tag key is declared as a governed tag (via the
    desired+actual union) compiles without errors."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"only_actual_tag": "*"},
                        }
                    ],
                }
            }
        }
    )
    desired_tags = {
        SecurableTag(SecurableType.TABLE, "cat.s.t", "only_actual_tag", "v"),
    }
    change_logger = _change_logger()

    result = _compile(
        config,
        desired_tags,
        governed_tag_names={"only_actual_tag"},
        change_logger=change_logger,
    )

    assert not change_logger.has_errors
    assert any(p.principal.name == "team" for p in result)


# ---------------------------------------------------------------------------
# Abstract privilege expansion
# ---------------------------------------------------------------------------


def test_privilege_compiler_expands_read_abstraction_on_table_match():
    """A grant policy with privileges: ['read'] applied to a TABLE-tagged match
    expands to {SELECT, READ_VOLUME, EXECUTE, READ_FEATURE}, then the securable
    compatibility filter drops READ_VOLUME, EXECUTE, and READ_FEATURE (invalid on
    TABLE), leaving only SELECT."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_catalog": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["read"],
                            "to": ["team"],
                            "has_tags": {"sales": None},
                        }
                    ],
                    "schemas": [
                        {
                            "name": "default",
                            "tables": [{"name": "orders"}],
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_catalog.default.orders",
            tag_name="sales",
            tag_value="",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="my_catalog.default.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        ),
    }


def test_privilege_compiler_expands_read_abstraction_on_volume_match():
    """A grant policy with privileges: ['read'] applied to a VOLUME-tagged match
    expands to {SELECT, READ_VOLUME, EXECUTE, READ_FEATURE}; the VOLUME compatibility
    filter drops SELECT, EXECUTE, and READ_FEATURE, leaving only READ_VOLUME."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["read"],
                            "to": ["team"],
                            "has_tags": {"zone": "landing"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.VOLUME,
            securable_full_name="cat.raw.events",
            tag_name="zone",
            tag_value="landing",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.VOLUME,
            securable_full_name="cat.raw.events",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.READ_VOLUME,
        ),
    }


def test_privilege_compiler_expands_read_abstraction_on_catalog_match():
    """A grant policy with privileges: ['read'] applied to a CATALOG-tagged match
    expands to {SELECT, READ_VOLUME, EXECUTE, READ_FEATURE}, all valid on CATALOG."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["read"],
                            "to": ["team"],
                            "has_tags": {"sales": None},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            tag_name="sales",
            tag_value="",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.READ_VOLUME,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.EXECUTE,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.READ_FEATURE,
        ),
    }


def test_privilege_compiler_expands_read_abstraction_to_read_feature_on_schema_match():
    """A grant policy with privileges: ['read'] applied to a SCHEMA-tagged match
    includes READ_FEATURE on the schema, since READ_FEATURE is valid on SCHEMA."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["read"],
                            "to": ["team"],
                            "has_tags": {"sales": None},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            tag_name="sales",
            tag_value="",
        ),
    }

    result = _compile(config, desired_tags)

    assert (
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.READ_FEATURE,
        )
        in result
    )


def test_privilege_compiler_read_abstraction_omits_read_feature_on_table_match():
    """A grant policy with privileges: ['read'] applied to a TABLE-tagged match
    never emits READ_FEATURE, which is not valid on TABLE."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["read"],
                            "to": ["team"],
                            "has_tags": {"sales": None},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.sales.orders",
            tag_name="sales",
            tag_value="",
        ),
    }

    result = _compile(config, desired_tags)

    assert not any(p.privilege_type == PrivilegeType.READ_FEATURE for p in result)


def test_privilege_compiler_expands_write_abstraction_on_schema_match():
    """A grant policy with privileges: ['write'] applied to a SCHEMA-tagged match
    expands to {MODIFY, WRITE_VOLUME, REFRESH}, all of which are valid on SCHEMA."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["write"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            tag_name="env",
            tag_value="prod",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.MODIFY,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.WRITE_VOLUME,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.REFRESH,
        ),
    }


def test_privilege_compiler_expands_edit_abstraction_on_schema_match():
    """A grant policy with privileges: ['edit'] applied to a SCHEMA-tagged match
    expands to {MODIFY, WRITE_VOLUME, REFRESH}, all of which are valid on SCHEMA."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["edit"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            tag_name="env",
            tag_value="prod",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.MODIFY,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.WRITE_VOLUME,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.REFRESH,
        ),
    }


def test_privilege_compiler_expands_use_abstraction_on_tagless_catalog_policy():
    """A tagless grant policy with privileges: ['use'] applied directly to a catalog
    expands to {USE_CATALOG, USE_SCHEMA}, both of which are valid on CATALOG."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use"],
                            "to": ["team"],
                        }
                    ],
                }
            }
        }
    )

    result = _compile(config, set())

    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_CATALOG,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_SCHEMA,
        ),
    }


def test_privilege_compiler_expands_use_abstraction_cascades_from_table_match():
    """A catalog-attached grant policy with privileges: ['use'] whose tag matches
    a table cascades USE_CATALOG up to the catalog and USE_SCHEMA up to the
    containing schema; neither lands on the table itself."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.t",
            tag_name="env",
            tag_value="prod",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_CATALOG,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.s",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.USE_SCHEMA,
        ),
    }


def test_privilege_compiler_expands_use_abstraction_dropped_by_scope_when_attached_at_table():
    """A table-attached grant policy with privileges: ['use'] cascades both
    USE_CATALOG and USE_SCHEMA to ancestors, but both are outside the table's
    attachment scope and so are dropped — result is empty."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "schemas": [
                        {
                            "name": "s",
                            "tables": [
                                {
                                    "name": "t",
                                    "tags": {"env": "prod"},
                                    "policies": [
                                        {
                                            "name": "g",
                                            "type": "grant",
                                            "privileges": ["use"],
                                            "to": ["team"],
                                            "has_tags": {"env": "prod"},
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.t",
            tag_name="env",
            tag_value="prod",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == set()


def test_privilege_compiler_expands_create_abstraction_on_catalog_match():
    """A grant policy with privileges: ['create'] applied to a CATALOG-tagged
    match expands to all 9 CREATE_* privileges; all are valid on CATALOG."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["create"],
                            "to": ["team"],
                            "has_tags": {"sales": None},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            tag_name="sales",
            tag_value="",
        ),
    }

    result = _compile(config, desired_tags)

    principal = Principal(principal_type=PrincipalType.UNKNOWN, name="team")
    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_TABLE,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_SCHEMA,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_FUNCTION,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_VOLUME,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_MATERIALIZED_VIEW,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_MODEL,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_MODEL_VERSION,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_FEATURE,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_SERVICE,
        ),
    }


def test_privilege_compiler_expands_create_abstraction_to_feature_and_service_on_catalog_match():
    """A grant policy with privileges: ['create'] applied to a CATALOG-tagged
    match includes CREATE_FEATURE and CREATE_SERVICE on the catalog."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["create"],
                            "to": ["team"],
                            "has_tags": {"sales": None},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            tag_name="sales",
            tag_value="",
        ),
    }

    result = _compile(config, desired_tags)

    principal = Principal(principal_type=PrincipalType.UNKNOWN, name="team")
    assert (
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_FEATURE,
        )
        in result
    )
    assert (
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_SERVICE,
        )
        in result
    )


def test_privilege_compiler_expands_create_abstraction_on_schema_match_drops_create_schema():
    """A grant policy with privileges: ['create'] applied to a SCHEMA-tagged
    match expands to all 9 CREATE_* privileges; the SCHEMA compatibility filter
    drops CREATE_SCHEMA (catalog-only), leaving 8 emitted privileges."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["create"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            tag_name="env",
            tag_value="prod",
        ),
    }

    result = _compile(config, desired_tags)

    principal = Principal(principal_type=PrincipalType.UNKNOWN, name="team")
    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_TABLE,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_FUNCTION,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_VOLUME,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_MATERIALIZED_VIEW,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_MODEL,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_MODEL_VERSION,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_FEATURE,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.sales",
            principal=principal,
            privilege_type=PrivilegeType.CREATE_SERVICE,
        ),
    }


def test_privilege_compiler_mixes_abstractions_and_concrete_privileges():
    """A grant policy with privileges: ['read', 'manage'] applied to a TABLE-tagged
    match emits SELECT (from 'read', other expansions dropped by TABLE filter) and
    MANAGE (universal, valid on any securable)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["read", "manage"],
                            "to": ["team"],
                            "has_tags": {"sales": None},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.orders",
            tag_name="sales",
            tag_value="",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.MANAGE,
        ),
    }


def test_privilege_compiler_dedupes_overlapping_abstraction_and_concrete():
    """A grant policy with privileges: ['read', 'select'] applied to a TABLE-tagged
    match emits exactly one SELECT — set semantics deduplicate the overlap."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["read", "select"],
                            "to": ["team"],
                            "has_tags": {"sales": None},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.orders",
            tag_name="sales",
            tag_value="",
        ),
    }

    result = _compile(config, desired_tags)

    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.orders",
            principal=Principal(principal_type=PrincipalType.UNKNOWN, name="team"),
            privilege_type=PrivilegeType.SELECT,
        ),
    }


def test_privilege_compiler_expands_use_and_read_combination():
    """A catalog-attached grant policy with privileges: ['use', 'read'] whose tag
    matches a table emits USE_CATALOG on the catalog, USE_SCHEMA on the schema,
    and SELECT on the table (other 'read' expansions dropped by TABLE filter)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["use", "read"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        }
                    ],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.t",
            tag_name="env",
            tag_value="prod",
        ),
    }

    result = _compile(config, desired_tags)

    principal = Principal(principal_type=PrincipalType.UNKNOWN, name="team")
    assert result == {
        SecurablePrivilege(
            securable_type=SecurableType.CATALOG,
            securable_full_name="cat",
            principal=principal,
            privilege_type=PrivilegeType.USE_CATALOG,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.SCHEMA,
            securable_full_name="cat.s",
            principal=principal,
            privilege_type=PrivilegeType.USE_SCHEMA,
        ),
        SecurablePrivilege(
            securable_type=SecurableType.TABLE,
            securable_full_name="cat.s.t",
            principal=principal,
            privilege_type=PrivilegeType.SELECT,
        ),
    }


# ---------------------------------------------------------------------------
# 'for' (for_securable_type) scope filtering
# ---------------------------------------------------------------------------


def _scope_config(policy_for: str | None) -> ResourcesConfig:
    """A catalog-attached grant policy matching the 'sales' tag, optionally
    restricted to a securable type via 'for'. The catalog has a schema and a
    nested table, both of which carry the tag in the fixtures below."""
    policy = {
        "name": "g",
        "type": "grant",
        "privileges": ["manage"],  # valid on every securable type
        "to": ["analysts"],
        "has_tags": {"sales": "*"},
    }
    if policy_for is not None:
        policy["for"] = policy_for
    return ResourcesConfig.model_validate(
        {
            "catalogs": {
                "c": {
                    "policies": [policy],
                    "schemas": [{"name": "s", "tables": [{"name": "t"}]}],
                }
            }
        }
    )


_SCOPE_TAGS = {
    SecurableTag(
        securable_type=SecurableType.SCHEMA,
        securable_full_name="c.s",
        tag_name="sales",
        tag_value="x",
    ),
    SecurableTag(
        securable_type=SecurableType.TABLE,
        securable_full_name="c.s.t",
        tag_name="sales",
        tag_value="x",
    ),
}


def test_privilege_compiler_restricts_grant_to_for_securable_type():
    """A grant policy with for: schema only emits privileges on the matched schema."""
    result = _compile(_scope_config("schema"), _SCOPE_TAGS)

    targets = {(p.securable_type, p.securable_full_name) for p in result}
    assert targets == {(SecurableType.SCHEMA, "c.s")}


def test_privilege_compiler_ignores_objects_outside_for_securable_type():
    """A table that matches the tag is dropped when for: schema is set."""
    result = _compile(_scope_config("schema"), _SCOPE_TAGS)

    assert not any(p.securable_full_name == "c.s.t" for p in result)


def test_privilege_compiler_grants_all_matched_types_when_for_omitted():
    """With 'for' omitted, every matched securable type receives the grant."""
    result = _compile(_scope_config(None), _SCOPE_TAGS)

    targets = {(p.securable_type, p.securable_full_name) for p in result}
    assert (SecurableType.SCHEMA, "c.s") in targets
    assert (SecurableType.TABLE, "c.s.t") in targets


# ---------------------------------------------------------------------------
# is_active_grant_policy
# ---------------------------------------------------------------------------


def test_privilege_compiler_is_active_grant_policy_when_no_expiry():
    """A grant policy with no expiry_date is always active."""
    policy = GrantPolicyConfig.model_validate(
        {
            "catalog_name": "cat",
            "name": "g",
            "type": "grant",
            "privileges": ["select"],
            "to": ["team"],
            "has_tags": {"env": "prod"},
        }
    )

    assert is_active_grant_policy(policy, date(2025, 1, 1))
    assert is_active_grant_policy(policy, date(2099, 12, 31))


def test_privilege_compiler_is_active_grant_policy_when_expiry_after_run_date():
    """A grant policy whose expiry_date > run_date is active."""
    policy = GrantPolicyConfig.model_validate(
        {
            "catalog_name": "cat",
            "name": "g",
            "type": "grant",
            "privileges": ["select"],
            "to": ["team"],
            "has_tags": {"env": "prod"},
            "expiry_date": date(2026, 12, 31),
        }
    )

    assert is_active_grant_policy(policy, date(2025, 1, 1))
    assert is_active_grant_policy(policy, date(2026, 12, 30))


def test_privilege_compiler_is_inactive_grant_policy_when_expiry_on_or_before_run_date():
    """A grant policy whose expiry_date <= run_date is inactive."""
    policy_expiry = GrantPolicyConfig.model_validate(
        {
            "catalog_name": "cat",
            "name": "g",
            "type": "grant",
            "privileges": ["select"],
            "to": ["team"],
            "has_tags": {"env": "prod"},
            "expiry_date": date(2025, 1, 1),
        }
    )

    assert not is_active_grant_policy(policy_expiry, date(2025, 1, 1))
    assert not is_active_grant_policy(policy_expiry, date(2025, 1, 2))


# ---------------------------------------------------------------------------
# match_grant_policy_privileges
# ---------------------------------------------------------------------------


def test_privilege_compiler_match_grant_policy_privileges_pairs_each_policy_with_its_privileges():
    """Each policy is paired only with its own privileges."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g1",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team_a"],
                            "has_tags": {"env": "prod"},
                        },
                        {
                            "name": "g2",
                            "type": "grant",
                            "privileges": ["modify"],
                            "to": ["team_b"],
                            "has_tags": {"env": "dev"},
                        },
                    ],
                    "schemas": [
                        {"name": "s", "tables": [{"name": "prod_t"}, {"name": "dev_t"}]}
                    ],
                }
            }
        }
    )
    tags = {
        SecurableTag(SecurableType.TABLE, "cat.s.prod_t", "env", "prod"),
        SecurableTag(SecurableType.TABLE, "cat.s.dev_t", "env", "dev"),
    }

    result = match_grant_policy_privileges(config, tags, date(2025, 1, 1))
    by_name = {policy.name: privileges for policy, privileges in result}

    assert {(p.securable_full_name, p.privilege_type) for p in by_name["g1"]} >= {
        ("cat.s.prod_t", PrivilegeType.SELECT)
    }
    assert all(p.securable_full_name != "cat.s.dev_t" for p in by_name["g1"])
    assert {(p.securable_full_name, p.privilege_type) for p in by_name["g2"]} >= {
        ("cat.s.dev_t", PrivilegeType.MODIFY)
    }
    assert all(p.securable_full_name != "cat.s.prod_t" for p in by_name["g2"])


def test_privilege_compiler_match_grant_policy_privileges_keeps_overlapping_policies_separate():
    """Two policies producing the same privilege are kept as separate pairs, in
    hierarchy order (catalog-level before schema-level)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "catalog_grant",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["readers"],
                            "has_tags": {"public": None},
                        },
                    ],
                    "schemas": [
                        {
                            "name": "s",
                            "policies": [
                                {
                                    "name": "schema_grant",
                                    "type": "grant",
                                    "privileges": ["select"],
                                    "to": ["readers"],
                                    "has_tags": {"public": None},
                                }
                            ],
                            "tables": [{"name": "t"}],
                        }
                    ],
                }
            }
        }
    )
    tags = {SecurableTag(SecurableType.TABLE, "cat.s.t", "public", "")}
    expected = SecurablePrivilege(
        SecurableType.TABLE,
        "cat.s.t",
        Principal(PrincipalType.UNKNOWN, name="readers"),
        PrivilegeType.SELECT,
    )

    result = match_grant_policy_privileges(config, tags, date(2025, 1, 1))

    assert [policy.name for policy, _ in result] == ["catalog_grant", "schema_grant"]
    assert all(expected in privileges for _, privileges in result)


def test_privilege_compiler_match_grant_policy_privileges_excludes_expired_policies():
    """Expired policies are excluded from the result."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "active",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                        },
                        {
                            "name": "expired",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                            "expiry_date": date(2025, 1, 1),
                        },
                    ],
                    "schemas": [{"name": "s", "tables": [{"name": "t"}]}],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(SecurableType.TABLE, "cat.s.t", "env", "prod"),
    }

    result = match_grant_policy_privileges(config, desired_tags, date(2025, 1, 2))

    policy_names = {p[0].name for p in result}
    assert policy_names == {"active"}
    assert "expired" not in policy_names


def test_privilege_compiler_match_grant_policy_privileges_tagless_policy_grants_attached_securable():
    """A policy with no tags grants on its attached securable."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                        }
                    ],
                }
            }
        }
    )

    desired_tags = set()

    result = match_grant_policy_privileges(config, desired_tags, date(2025, 1, 1))

    assert len(result) == 1
    policy, privileges = result[0]
    assert policy.name == "g"
    assert len(privileges) > 0


def test_privilege_compiler_match_grant_policy_privileges_includes_volume_attached_policy():
    """A direct volume policy is paired with its exact privilege for attribution."""
    config = _direct_volume_policy_config(["read_volume"])

    result = match_grant_policy_privileges(config, set(), date(2025, 1, 1))

    assert len(result) == 1
    policy, privileges = result[0]
    assert policy.name == "read_volume"
    assert privileges == frozenset({_direct_volume_read_privilege()})


def test_privilege_compiler_match_grant_policy_privileges_ignores_ungoverned_tag_check():
    """A policy referencing a tag key still matches; no governed-tag validation."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"ungoverned_key": "*"},
                        }
                    ],
                    "schemas": [{"name": "s", "tables": [{"name": "t"}]}],
                }
            }
        }
    )

    desired_tags = {
        SecurableTag(SecurableType.TABLE, "cat.s.t", "ungoverned_key", "whatever"),
    }

    result = match_grant_policy_privileges(config, desired_tags, date(2025, 1, 1))

    assert len(result) == 1
    policy, privileges = result[0]
    assert policy.name == "g"
    assert len(privileges) > 0


# ---------------------------------------------------------------------------
# Tagless policies with a descendant 'for' (securable inventory expansion)
# ---------------------------------------------------------------------------

_T = SecurableType


def _priv(
    securable_type: SecurableType,
    name: str,
    privilege: PrivilegeType,
    principal: str = "team",
) -> SecurablePrivilege:
    return SecurablePrivilege(
        securable_type=securable_type,
        securable_full_name=name,
        principal=Principal(principal_type=PrincipalType.UNKNOWN, name=principal),
        privilege_type=privilege,
    )


def _tagless_catalog_config(
    privileges: list[str],
    for_: str | None = None,
    to: list[str] | None = None,
    extra: dict | None = None,
    catalog: str = "cat",
) -> ResourcesConfig:
    policy = {
        "name": "g",
        "type": "grant",
        "privileges": privileges,
        "to": to or ["team"],
        **({"for": for_} if for_ else {}),
        **(extra or {}),
    }
    return ResourcesConfig.model_validate(
        {"catalogs": {catalog: {"policies": [policy]}}}
    )


def _tagless_schema_config(
    privileges: list[str], for_: str | None = None
) -> ResourcesConfig:
    policy = {
        "name": "g",
        "type": "grant",
        "privileges": privileges,
        "to": ["team"],
        **({"for": for_} if for_ else {}),
    }
    return ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {"schemas": [{"name": "s1", "policies": [policy]}]},
            }
        }
    )


_INVENTORY: list[tuple[SecurableType, str]] = [
    (_T.CATALOG, "cat"),
    (_T.CATALOG, "cat2"),
    (_T.SCHEMA, "cat.s1"),
    (_T.SCHEMA, "cat.s2"),
    (_T.SCHEMA, "cat2.s9"),
    (_T.TABLE, "cat.s1.t1"),
    (_T.TABLE, "cat.s2.t2"),
    (_T.TABLE, "cat2.s9.t9"),
    (_T.VOLUME, "cat.s1.v1"),
    (_T.VOLUME, "cat2.s9.v9"),
    (_T.FUNCTION, "cat.s1.f1"),
    (_T.COLUMN, "cat.s1.t1.c1"),
]


def test_privilege_compiler_grants_attached_catalog_only_when_tagless_policy_has_no_for_and_inventory_given():
    config = _tagless_catalog_config(["manage"])

    result = _compile(config, set(), securable_inventory=_INVENTORY)

    assert result == {_priv(_T.CATALOG, "cat", PrivilegeType.MANAGE)}


def test_privilege_compiler_grants_attached_catalog_only_when_tagless_for_equals_attachment_type():
    config = _tagless_catalog_config(["manage"], for_="catalog")

    result = _compile(config, set(), securable_inventory=_INVENTORY)

    assert result == {_priv(_T.CATALOG, "cat", PrivilegeType.MANAGE)}


def test_privilege_compiler_grants_attached_schema_only_when_tagless_for_equals_schema_attachment():
    config = _tagless_schema_config(["manage"], for_="schema")

    result = _compile(config, set(), securable_inventory=_INVENTORY)

    assert result == {_priv(_T.SCHEMA, "cat.s1", PrivilegeType.MANAGE)}


def test_privilege_compiler_grants_every_schema_under_catalog_when_tagless_for_schema():
    config = _tagless_catalog_config(["manage"], for_="schema")

    result = _compile(config, set(), securable_inventory=_INVENTORY)

    assert result == {
        _priv(_T.SCHEMA, "cat.s1", PrivilegeType.MANAGE),
        _priv(_T.SCHEMA, "cat.s2", PrivilegeType.MANAGE),
    }


def test_privilege_compiler_does_not_grant_on_catalog_itself_when_tagless_for_schema():
    config = _tagless_catalog_config(["manage"], for_="schema")

    result = _compile(config, set(), securable_inventory=_INVENTORY)

    assert not any(p.securable_type == _T.CATALOG for p in result)


def test_privilege_compiler_grants_every_table_under_catalog_when_tagless_for_table():
    config = _tagless_catalog_config(["select"], for_="table")

    result = _compile(config, set(), securable_inventory=_INVENTORY)

    assert result == {
        _priv(_T.TABLE, "cat.s1.t1", PrivilegeType.SELECT),
        _priv(_T.TABLE, "cat.s2.t2", PrivilegeType.SELECT),
    }


def test_privilege_compiler_grants_every_volume_under_catalog_when_tagless_for_volume():
    config = _tagless_catalog_config(["read_volume"], for_="volume")

    result = _compile(config, set(), securable_inventory=_INVENTORY)

    assert result == {_priv(_T.VOLUME, "cat.s1.v1", PrivilegeType.READ_VOLUME)}


def test_privilege_compiler_grants_only_tables_in_schema_when_schema_tagless_for_table():
    config = _tagless_schema_config(["select"], for_="table")

    result = _compile(config, set(), securable_inventory=_INVENTORY)

    assert result == {_priv(_T.TABLE, "cat.s1.t1", PrivilegeType.SELECT)}


def test_privilege_compiler_grants_only_volumes_in_schema_when_schema_tagless_for_volume():
    config = _tagless_schema_config(["read_volume"], for_="volume")

    result = _compile(config, set(), securable_inventory=_INVENTORY)

    assert result == {_priv(_T.VOLUME, "cat.s1.v1", PrivilegeType.READ_VOLUME)}


def test_privilege_compiler_grants_untagged_undeclared_schema_when_tagless_for_schema():
    config = _tagless_catalog_config(["manage"], for_="schema")

    result = _compile(config, set(), securable_inventory=[(_T.SCHEMA, "cat.brand_new")])

    assert result == {_priv(_T.SCHEMA, "cat.brand_new", PrivilegeType.MANAGE)}


def test_privilege_compiler_does_not_match_sibling_catalog_with_shared_name_prefix():
    config = _tagless_catalog_config(["manage"], for_="schema")

    result = _compile(
        config,
        set(),
        securable_inventory=[(_T.SCHEMA, "cat2.s9"), (_T.SCHEMA, "cat.s1")],
    )

    assert result == {_priv(_T.SCHEMA, "cat.s1", PrivilegeType.MANAGE)}


def test_privilege_compiler_ignores_columns_and_functions_when_tagless_for_table():
    config = _tagless_catalog_config(["select"], for_="table")

    result = _compile(
        config,
        set(),
        securable_inventory=[
            (_T.COLUMN, "cat.s1.t1.c1"),
            (_T.FUNCTION, "cat.s1.f1"),
        ],
    )

    assert result == set()


def test_privilege_compiler_emits_nothing_when_tagless_descendant_for_and_inventory_empty():
    config = _tagless_catalog_config(["manage"], for_="schema")

    assert _compile(config, set(), securable_inventory=[]) == set()
    assert _compile(config, set()) == set()


def test_privilege_compiler_emits_nothing_when_tagless_descendant_for_and_no_matching_type_in_inventory():
    config = _tagless_catalog_config(["manage"], for_="schema")

    result = _compile(config, set(), securable_inventory=[(_T.TABLE, "cat.s1.t1")])

    assert result == set()


def test_privilege_compiler_emits_cross_product_of_principals_and_privileges_on_every_descendant():
    config = _tagless_catalog_config(
        ["manage", "apply_tag"], for_="schema", to=["team_a", "team_b"]
    )

    result = _compile(
        config,
        set(),
        securable_inventory=[(_T.SCHEMA, "cat.s1"), (_T.SCHEMA, "cat.s2")],
    )

    assert result == {
        _priv(_T.SCHEMA, name, privilege, principal)
        for name in ("cat.s1", "cat.s2")
        for privilege in (PrivilegeType.MANAGE, PrivilegeType.APPLY_TAG)
        for principal in ("team_a", "team_b")
    }


def test_privilege_compiler_expands_read_abstraction_on_every_table_when_tagless_for_table():
    config = _tagless_catalog_config(["read"], for_="table")

    result = _compile(
        config,
        set(),
        securable_inventory=[(_T.TABLE, "cat.s1.t1"), (_T.VOLUME, "cat.s1.v1")],
    )

    assert result == {_priv(_T.TABLE, "cat.s1.t1", PrivilegeType.SELECT)}


def test_privilege_compiler_excludes_expired_tagless_descendant_policy():
    config = _tagless_catalog_config(
        ["manage"], for_="schema", extra={"expiry_date": "2020-01-01"}
    )

    result = _compile(
        config,
        set(),
        run_date=date(2025, 1, 1),
        securable_inventory=[(_T.SCHEMA, "cat.s1")],
    )

    assert result == set()


def test_privilege_compiler_includes_unexpired_tagless_descendant_policy():
    config = _tagless_catalog_config(
        ["manage"], for_="schema", extra={"expiry_date": "2030-01-01"}
    )

    result = _compile(
        config,
        set(),
        run_date=date(2025, 1, 1),
        securable_inventory=[(_T.SCHEMA, "cat.s1")],
    )

    assert result == {_priv(_T.SCHEMA, "cat.s1", PrivilegeType.MANAGE)}


def test_privilege_compiler_lands_use_schema_on_each_schema_when_tagless_for_schema():
    config = _tagless_catalog_config(["use_schema", "manage"], for_="schema")

    result = _compile(
        config,
        set(),
        securable_inventory=[(_T.SCHEMA, "cat.s1"), (_T.SCHEMA, "cat.s2")],
    )

    assert result == {
        _priv(_T.SCHEMA, "cat.s1", PrivilegeType.USE_SCHEMA),
        _priv(_T.SCHEMA, "cat.s2", PrivilegeType.USE_SCHEMA),
        _priv(_T.SCHEMA, "cat.s1", PrivilegeType.MANAGE),
        _priv(_T.SCHEMA, "cat.s2", PrivilegeType.MANAGE),
    }


def test_privilege_compiler_does_not_widen_tagged_policy_with_inventory():
    config = _tagless_catalog_config(
        ["manage"], for_="schema", extra={"has_tags": {"env": "prod"}}
    )
    tags = {SecurableTag(_T.SCHEMA, "cat.s1", "env", "prod")}

    with_inventory = _compile(config, tags, securable_inventory=_INVENTORY)
    without_inventory = _compile(config, tags)

    assert with_inventory == without_inventory
    assert with_inventory == {_priv(_T.SCHEMA, "cat.s1", PrivilegeType.MANAGE)}


def test_privilege_compiler_is_deterministic_for_tagless_descendant_policy():
    config = _tagless_catalog_config(["manage"], for_="schema")

    first = _compile(config, set(), securable_inventory=_INVENTORY)
    second = _compile(config, set(), securable_inventory=list(reversed(_INVENTORY)))

    assert first == second
    assert len(first) == 2


def test_privilege_compiler_pairs_policy_with_every_descendant_privilege_in_match_grant_policy_privileges():
    config = _tagless_catalog_config(["manage"], for_="schema")

    result = match_grant_policy_privileges(
        config,
        set(),
        date(2025, 1, 1),
        securable_inventory=_INVENTORY,
    )

    assert len(result) == 1
    policy, privileges = result[0]
    assert policy.name == "g"
    assert privileges == {
        _priv(_T.SCHEMA, "cat.s1", PrivilegeType.MANAGE),
        _priv(_T.SCHEMA, "cat.s2", PrivilegeType.MANAGE),
    }


def test_privilege_compiler_pairs_only_attached_privileges_in_match_grant_policy_privileges_when_for_unset():
    config = _tagless_catalog_config(["manage"])

    result = match_grant_policy_privileges(
        config, set(), date(2025, 1, 1), securable_inventory=_INVENTORY
    )

    assert len(result) == 1
    assert result[0][1] == {_priv(_T.CATALOG, "cat", PrivilegeType.MANAGE)}


# ---------------------------------------------------------------------------
# Resolving the concrete privileges a grant policy can grant
# ---------------------------------------------------------------------------


def _resolve_policy_config(attachment: str, policy: dict) -> ResourcesConfig:
    """Attach ``policy`` at the given level of a minimal catalog/schema tree."""
    schema = {"name": "s1"}
    if attachment == "catalog":
        cat = {"policies": [policy]}
    elif attachment == "schema":
        cat = {"schemas": [{**schema, "policies": [policy]}]}
    elif attachment == "table":
        cat = {
            "schemas": [{**schema, "tables": [{"name": "t1", "policies": [policy]}]}]
        }
    elif attachment == "volume":
        cat = {
            "schemas": [{**schema, "volumes": [{"name": "v1", "policies": [policy]}]}]
        }
    else:
        raise ValueError(attachment)
    return ResourcesConfig.model_validate({"catalogs": {"cat": cat}})


def _resolve(attachment: str, policy: dict) -> tuple[PrivilegeType, ...]:
    config = _resolve_policy_config(attachment, policy)
    policies = list(iter_policy_configs(config))
    assert len(policies) == 1
    grant_policy = policies[0]
    assert isinstance(grant_policy, GrantPolicyConfig)
    return resolve_grant_policy_privileges(grant_policy)


def test_privilege_compiler_resolve_grant_policy_privileges_expands_abstraction_to_concrete_privileges():
    result = _resolve(
        "catalog",
        {"name": "g", "type": "grant", "privileges": ["read"], "to": ["team"]},
    )

    assert result == (
        PrivilegeType.EXECUTE,
        PrivilegeType.READ_FEATURE,
        PrivilegeType.READ_VOLUME,
        PrivilegeType.SELECT,
    )


def test_privilege_compiler_resolve_grant_policy_privileges_drops_privileges_inapplicable_to_for_type():
    result = _resolve(
        "schema",
        {
            "name": "g",
            "type": "grant",
            "privileges": ["read"],
            "to": ["team"],
            "for": "table",
            "has_tags": {"sales": None},
        },
    )

    assert result == (PrivilegeType.SELECT,)


def test_privilege_compiler_resolve_grant_policy_privileges_keeps_use_catalog_only_when_attached_to_catalog():
    use_policy = {"name": "g", "type": "grant", "privileges": ["use"], "to": ["team"]}

    catalog_result = _resolve("catalog", use_policy)
    schema_result = _resolve("schema", use_policy)

    assert catalog_result == (PrivilegeType.USE_CATALOG, PrivilegeType.USE_SCHEMA)
    assert schema_result == (PrivilegeType.USE_SCHEMA,)


def test_privilege_compiler_resolve_grant_policy_privileges_drops_out_of_scope_use_privileges_for_table_attachment():
    result = _resolve(
        "table",
        {
            "name": "g",
            "type": "grant",
            "privileges": ["use", "select"],
            "to": ["team"],
        },
    )

    assert result == (PrivilegeType.SELECT,)


def test_privilege_compiler_resolve_grant_policy_privileges_uses_attachment_and_descendants_when_for_unset():
    table_result = _resolve(
        "table", {"name": "g", "type": "grant", "privileges": ["read"], "to": ["team"]}
    )
    volume_result = _resolve(
        "volume", {"name": "g", "type": "grant", "privileges": ["read"], "to": ["team"]}
    )

    assert table_result == (PrivilegeType.SELECT,)
    assert volume_result == (PrivilegeType.READ_VOLUME,)


def test_privilege_compiler_resolve_grant_policy_privileges_preserves_declared_order_and_deduplicates():
    result = _resolve(
        "catalog",
        {
            "name": "g",
            "type": "grant",
            "privileges": ["select", "read", "use_catalog"],
            "to": ["team"],
        },
    )

    assert result == (
        PrivilegeType.SELECT,
        PrivilegeType.EXECUTE,
        PrivilegeType.READ_FEATURE,
        PrivilegeType.READ_VOLUME,
        PrivilegeType.USE_CATALOG,
    )


def test_privilege_compiler_resolve_grant_policy_privileges_keeps_concrete_universal_privileges():
    result = _resolve(
        "table",
        {
            "name": "g",
            "type": "grant",
            "privileges": ["all_privileges", "manage"],
            "to": ["team"],
        },
    )

    assert result == (PrivilegeType.ALL_PRIVILEGES, PrivilegeType.MANAGE)
