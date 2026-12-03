from __future__ import annotations

import re
from datetime import date

import pytest
from pydantic import ValidationError

from uc_abac.configs import (
    FunctionConfig,
    ParameterConfig,
    ResourcesConfig,
    RlsMappingRuleConfig,
)
from uc_abac.errors import DuplicateResourceError
from uc_abac.types import PrivilegeType, SecurableType
from uc_abac.validator import load_config


def _minimal_catalog(**overrides):
    """Return a minimal valid catalog dict, with optional overrides."""
    base = {"name": "test_catalog"}
    base.update(overrides)
    return base


def _full_config():
    """Return a fully-populated, well-formed config dict."""
    return {
        "catalogs": {
            "analytics": {
                "name": "analytics",
                "tags": {"domain": "analytics", "env": "prod"},
                "policies": [
                    {
                        "name": "analyst_read",
                        "type": "grant",
                        "privileges": ["select", "use_schema"],
                        "to": ["analysts"],
                        "has_tags": {"domain": "analytics"},
                    }
                ],
                "schemas": [
                    {
                        "name": "sales",
                        "tags": {"team": "sales"},
                        "tables": [
                            {
                                "name": "orders",
                                "tags": {"pii": "true"},
                                "columns": [
                                    {"name": "email", "tags": {"pii_type": "email"}},
                                    {"name": "amount"},
                                ],
                            }
                        ],
                        "volumes": [
                            {"name": "raw_events", "tags": {"classification": "raw"}}
                        ],
                    }
                ],
            }
        }
    }


# ---------------------------------------------------------------------------
# ResourcesConfig
# ---------------------------------------------------------------------------


def test_config_file_validates_valid_config():
    """A well-formed resolved dict passes ResourcesConfig.model_validate() without errors."""
    config = ResourcesConfig.model_validate(_full_config())

    catalog = config.catalogs["analytics"]
    assert catalog.name == "analytics"
    assert catalog.tags == {"domain": "analytics", "env": "prod"}
    assert len(catalog.policies) == 1
    assert catalog.policies[0].privileges == ["select", "use_schema"]
    assert len(catalog.schemas) == 1
    schema = catalog.schemas[0]
    assert schema.name == "sales"
    assert len(schema.tables) == 1
    assert len(schema.volumes) == 1
    assert len(schema.tables[0].columns) == 2


def test_config_file_rejects_missing_catalogs():
    """A dict with no 'catalogs' key raises a validation error."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate({})

    errors = exc_info.value.errors()
    assert any(e["loc"] == ("catalogs",) for e in errors)


# ---------------------------------------------------------------------------
# GrantPolicyConfig
# ---------------------------------------------------------------------------


def test_grant_policy_config_rejects_missing_privileges():
    """A grant policy without 'privileges' raises a validation error."""
    data = {
        "catalogs": {
            "cat": {
                "name": "cat",
                "policies": [
                    {
                        "type": "grant",
                        "to": ["analysts"],
                        "has_tags": {"domain": "analytics"},
                    }
                ],
            }
        }
    }
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(data)

    errors = exc_info.value.errors()
    assert any("privileges" in str(e["loc"]) for e in errors)


def test_grant_policy_config_rejects_unknown_abstraction():
    """A grant policy with an unknown abstraction string ('delete') in
    'privileges' raises a validation error — only known concrete privileges
    and known abstractions are accepted."""
    data = {
        "catalogs": {
            "cat": {
                "name": "cat",
                "policies": [
                    {
                        "type": "grant",
                        "privileges": ["delete"],
                        "to": ["analysts"],
                        "has_tags": {"domain": "analytics"},
                    }
                ],
            }
        }
    }
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(data)

    errors = exc_info.value.errors()
    assert any("privileges" in str(e["loc"]) for e in errors)


def test_grant_policy_config_rejects_missing_to():
    """A grant policy without 'to' raises a validation error."""
    data = {
        "catalogs": {
            "cat": {
                "name": "cat",
                "policies": [
                    {
                        "type": "grant",
                        "privileges": ["select"],
                        "tags": {"domain": "analytics"},
                    }
                ],
            }
        }
    }
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(data)

    errors = exc_info.value.errors()
    assert any("to" in str(e["loc"]) for e in errors)


def test_grant_policy_config_rejects_missing_name():
    """A grant policy without 'name' raises a validation error — name is
    required on every policy type."""
    data = {
        "catalogs": {
            "cat": {
                "name": "cat",
                "policies": [
                    {
                        "type": "grant",
                        "privileges": ["select"],
                        "to": ["analysts"],
                        "has_tags": {"domain": "analytics"},
                    }
                ],
            }
        }
    }
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(data)

    errors = exc_info.value.errors()
    assert any("name" in str(e["loc"]) for e in errors)


# ---------------------------------------------------------------------------
# FGAC policy 'to' default
# ---------------------------------------------------------------------------


def _fgac_policy_in_table(policy: dict) -> dict:
    """Wrap a single FGAC policy dict in a minimal resources config (table-attached)."""
    return {
        "catalogs": {
            "cat": {
                "name": "cat",
                "schemas": [
                    {
                        "name": "s",
                        "tables": [{"name": "t", "policies": [policy]}],
                    }
                ],
            }
        }
    }


def test_mask_policy_config_defaults_to_account_users_when_to_omitted():
    """A mask policy that omits 'to' defaults it to ['account users']."""
    config = ResourcesConfig.model_validate(
        _fgac_policy_in_table(
            {
                "name": "p",
                "type": "mask",
                "function": "cat.s.fn",
                "columns": [{"alias": "c", "has_tags": {"pii": "email"}}],
            }
        )
    )
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.to == ["account users"]


def test_filter_policy_config_defaults_to_account_users_when_to_omitted():
    """A filter policy that omits 'to' defaults it to ['account users']."""
    config = ResourcesConfig.model_validate(
        _fgac_policy_in_table(
            {
                "name": "p",
                "type": "filter",
                "function": "cat.s.fn",
            }
        )
    )
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.to == ["account users"]


def test_fgac_policy_config_defaults_to_account_users_when_to_is_null():
    """A mask policy with an explicit null 'to' falls back to ['account users']."""
    config = ResourcesConfig.model_validate(
        _fgac_policy_in_table(
            {
                "name": "p",
                "type": "mask",
                "function": "cat.s.fn",
                "to": None,
                "columns": [{"alias": "c", "has_tags": {"pii": "email"}}],
            }
        )
    )
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.to == ["account users"]


def test_fgac_policy_config_preserves_explicit_to():
    """An explicitly provided 'to' is preserved, not overwritten by the default."""
    config = ResourcesConfig.model_validate(
        _fgac_policy_in_table(
            {
                "name": "p",
                "type": "mask",
                "function": "cat.s.fn",
                "to": ["analysts"],
                "columns": [{"alias": "c", "has_tags": {"pii": "email"}}],
            }
        )
    )
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.to == ["analysts"]


# ---------------------------------------------------------------------------
# CatalogConfig
# ---------------------------------------------------------------------------


def test_catalog_config_allows_optional_fields():
    """A catalog with only 'name' and no tags, schemas, or policies validates successfully."""
    data = {"catalogs": {"bare": {"name": "bare"}}}
    config = ResourcesConfig.model_validate(data)

    catalog = config.catalogs["bare"]
    assert catalog.name == "bare"
    assert catalog.tags is None
    assert catalog.schemas is None
    assert catalog.policies is None


def test_config_file_injects_name_from_catalog_dict_key():
    """When a catalog has no 'name' field, the dict key is used as the name."""
    data = {
        "catalogs": {
            "operations_prod": {
                "tags": {"env": "prod"},
            },
            "operations_test": {
                "tags": {"env": "test"},
            },
        },
    }
    config = ResourcesConfig.model_validate(data)

    assert config.catalogs["operations_prod"].name == "operations_prod"
    assert config.catalogs["operations_test"].name == "operations_test"


def test_config_file_preserves_explicit_catalog_name():
    """When a catalog has an explicit 'name' field, it is preserved."""
    data = {
        "catalogs": {
            "ops_prod": {
                "name": "operations_production",
                "tags": {"env": "prod"},
            },
        },
    }
    config = ResourcesConfig.model_validate(data)

    assert config.catalogs["ops_prod"].name == "operations_production"


# ---------------------------------------------------------------------------
# CatalogConfig.data_classification_enabled
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [True, False])
def test_catalog_config_accepts_data_classification_enabled(value):
    """data_classification_enabled accepts an explicit boolean on a catalog."""
    data = {"catalogs": {"cat": _minimal_catalog(data_classification_enabled=value)}}
    config = ResourcesConfig.model_validate(data)

    assert config.catalogs["cat"].data_classification_enabled is value


def test_catalog_config_data_classification_enabled_defaults_to_none():
    """An absent data_classification_enabled is None (unmanaged)."""
    config = ResourcesConfig.model_validate({"catalogs": {"cat": _minimal_catalog()}})

    assert config.catalogs["cat"].data_classification_enabled is None


@pytest.mark.parametrize("value", ["yes", "true", 1])
def test_catalog_config_rejects_non_bool_data_classification_enabled(value):
    """Non-boolean values (strings, ints) are rejected rather than coerced."""
    data = {"catalogs": {"cat": _minimal_catalog(data_classification_enabled=value)}}

    with pytest.raises(ValidationError, match="data_classification_enabled"):
        ResourcesConfig.model_validate(data)


def _catalog_with_schema(**schema_fields):
    """Return a ResourcesConfig dict with one catalog holding one schema ``s``."""
    return {
        "catalogs": {"cat": _minimal_catalog(schemas=[{"name": "s", **schema_fields}])}
    }


@pytest.mark.parametrize("value", [True, False])
def test_schema_config_accepts_data_classification_enabled(value):
    """data_classification_enabled accepts an explicit boolean on a schema."""
    config = ResourcesConfig.model_validate(
        _catalog_with_schema(data_classification_enabled=value)
    )

    assert config.catalogs["cat"].schemas[0].data_classification_enabled is value


def test_schema_config_data_classification_enabled_defaults_to_none():
    """An absent schema-level data_classification_enabled is None."""
    config = ResourcesConfig.model_validate(_catalog_with_schema())

    assert config.catalogs["cat"].schemas[0].data_classification_enabled is None


@pytest.mark.parametrize("value", ["no", "false", 0])
def test_schema_config_rejects_non_bool_data_classification_enabled(value):
    """Non-boolean schema values are rejected rather than coerced."""
    with pytest.raises(ValidationError, match="data_classification_enabled"):
        ResourcesConfig.model_validate(
            _catalog_with_schema(data_classification_enabled=value)
        )


def test_table_config_rejects_data_classification_enabled():
    """data_classification_enabled is catalog-only: a table carrying it fails."""
    data = {
        "catalogs": {
            "cat": _minimal_catalog(
                schemas=[
                    {
                        "name": "s",
                        "tables": [{"name": "t", "data_classification_enabled": True}],
                    }
                ]
            )
        }
    }

    with pytest.raises(ValidationError, match="data_classification_enabled"):
        ResourcesConfig.model_validate(data)


@pytest.mark.parametrize("value", [True, False])
def test_catalog_config_accepts_auto_tagging_enabled(value):
    """auto_tagging_enabled accepts an explicit boolean on a catalog."""
    data = {"catalogs": {"cat": _minimal_catalog(auto_tagging_enabled=value)}}
    config = ResourcesConfig.model_validate(data)

    assert config.catalogs["cat"].auto_tagging_enabled is value


def test_catalog_config_auto_tagging_enabled_defaults_to_none():
    """An absent auto_tagging_enabled is None (unmanaged)."""
    config = ResourcesConfig.model_validate({"catalogs": {"cat": _minimal_catalog()}})

    assert config.catalogs["cat"].auto_tagging_enabled is None


@pytest.mark.parametrize("value", ["yes", 1])
def test_catalog_config_rejects_non_bool_auto_tagging_enabled(value):
    """Non-boolean auto_tagging_enabled values are rejected rather than coerced."""
    data = {"catalogs": {"cat": _minimal_catalog(auto_tagging_enabled=value)}}

    with pytest.raises(ValidationError, match="auto_tagging_enabled"):
        ResourcesConfig.model_validate(data)


def test_catalog_config_rejects_auto_tagging_when_data_classification_disabled():
    """Data Classification is a prerequisite: auto-tagging on with it explicitly
    off is a config error."""
    data = {
        "catalogs": {
            "cat": _minimal_catalog(
                auto_tagging_enabled=True, data_classification_enabled=False
            )
        }
    }

    with pytest.raises(ValidationError, match="data_classification_enabled"):
        ResourcesConfig.model_validate(data)


@pytest.mark.parametrize("data_classification", [True, None])
def test_catalog_config_allows_auto_tagging_when_data_classification_not_disabled(
    data_classification,
):
    """Auto-tagging is valid with Data Classification enabled or unset (implied)."""
    data = {
        "catalogs": {
            "cat": _minimal_catalog(
                auto_tagging_enabled=True,
                data_classification_enabled=data_classification,
            )
        }
    }

    config = ResourcesConfig.model_validate(data)

    assert config.catalogs["cat"].auto_tagging_enabled is True


def test_schema_config_rejects_auto_tagging_enabled():
    """auto_tagging_enabled is catalog-only: a schema carrying it fails."""
    with pytest.raises(ValidationError, match="auto_tagging_enabled"):
        ResourcesConfig.model_validate(_catalog_with_schema(auto_tagging_enabled=True))


def test_catalog_config_data_classification_enabled_overridable_via_ref(
    tmp_yaml_dir,
):
    """A $ref override on a catalog resource replaces the definition's value."""
    root = tmp_yaml_dir(
        {
            "definitions/catalogs.yaml": {
                "definitions": {
                    "catalogs": {"base": {"data_classification_enabled": True}}
                }
            },
            "resources/catalogs.yaml": {
                "resources": {
                    "catalogs": {
                        "enabled": {"$ref": "$defs/catalogs/base"},
                        "disabled": {
                            "$ref": "$defs/catalogs/base",
                            "data_classification_enabled": False,
                        },
                    }
                }
            },
        }
    )

    config = load_config(root)

    assert config.catalogs["enabled"].data_classification_enabled is True
    assert config.catalogs["disabled"].data_classification_enabled is False


# ---------------------------------------------------------------------------
# Schema and table policies
# ---------------------------------------------------------------------------


def test_schema_config_accepts_policies():
    """A schema with a policies list containing one grant policy parses successfully."""
    data = {
        "catalogs": {
            "cat": {
                "schemas": [
                    {
                        "name": "sales",
                        "policies": [
                            {
                                "name": "g1",
                                "type": "grant",
                                "privileges": ["select"],
                                "to": ["analysts"],
                                "has_tags": {"team": "data"},
                            }
                        ],
                    }
                ],
            }
        }
    }
    config = ResourcesConfig.model_validate(data)

    schema = config.catalogs["cat"].schemas[0]
    assert len(schema.policies) == 1


def test_table_config_accepts_policies():
    """A table with a policies list containing one grant policy parses successfully."""
    data = {
        "catalogs": {
            "cat": {
                "schemas": [
                    {
                        "name": "default",
                        "tables": [
                            {
                                "name": "orders",
                                "policies": [
                                    {
                                        "name": "g1",
                                        "type": "grant",
                                        "privileges": ["modify"],
                                        "to": ["writers"],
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
    config = ResourcesConfig.model_validate(data)

    table = config.catalogs["cat"].schemas[0].tables[0]
    assert len(table.policies) == 1


# ---------------------------------------------------------------------------
# Null tag value coercion
# ---------------------------------------------------------------------------


def test_securable_config_converts_null_tag_values_to_empty_string():
    """Tags with None values (from YAML ~) are coerced to empty strings."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_catalog": {
                    "tags": {"env": "prod", "operations": None},
                }
            }
        }
    )
    tags = config.catalogs["my_catalog"].tags
    assert tags["env"] == "prod"
    assert tags["operations"] == ""


def test_grant_policy_config_converts_null_tag_values_to_empty_string():
    """Grant policy tags with None values are coerced to empty strings."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_catalog": {
                    "policies": [
                        {
                            "name": "g1",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"env": "prod", "operations": None},
                        }
                    ],
                }
            }
        }
    )
    policy = config.catalogs["my_catalog"].policies[0]
    assert policy.has_tags["env"] == "prod"
    assert policy.has_tags["operations"] == ""


# ---------------------------------------------------------------------------
# has_any_of_tags (OR semantics)
# ---------------------------------------------------------------------------


def test_grant_policy_config_accepts_has_any_of_tags():
    """A grant policy may specify has_any_of_tags alongside (or instead of) has_tags."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_catalog": {
                    "policies": [
                        {
                            "name": "g1",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_any_of_tags": {"zone": "landing", "env": "prod"},
                        }
                    ],
                }
            }
        }
    )
    policy = config.catalogs["my_catalog"].policies[0]
    assert policy.has_any_of_tags == {"zone": "landing", "env": "prod"}


def test_grant_policy_config_converts_null_has_any_of_tags_values_to_empty_string():
    """has_any_of_tags entries with None values are coerced to empty strings."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_catalog": {
                    "policies": [
                        {
                            "name": "g1",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_any_of_tags": {"env": "prod", "operations": None},
                        }
                    ],
                }
            }
        }
    )
    policy = config.catalogs["my_catalog"].policies[0]
    assert policy.has_any_of_tags["env"] == "prod"
    assert policy.has_any_of_tags["operations"] == ""


def test_grant_policy_config_defaults_has_any_of_tags_to_none():
    """A grant policy without has_any_of_tags defaults the field to None."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g1",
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
    assert config.catalogs["cat"].policies[0].has_any_of_tags is None


def test_mask_policy_column_accepts_has_any_of_tags_without_has_tags():
    """A mask policy column may match with has_any_of_tags alone (has_tags omitted)."""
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
                                    "policies": [
                                        {
                                            "name": "p",
                                            "type": "mask",
                                            "function": "cat.s.fn",
                                            "to": ["team"],
                                            "columns": [
                                                {
                                                    "alias": "c",
                                                    "has_any_of_tags": {
                                                        "pii": "email",
                                                        "pii_alt": "ssn",
                                                    },
                                                }
                                            ],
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
    column = config.catalogs["cat"].schemas[0].tables[0].policies[0].columns[0]
    assert column.has_tags is None
    assert column.has_any_of_tags == {"pii": "email", "pii_alt": "ssn"}


def test_mask_policy_column_accepts_no_tag_field():
    """A policy column with no tag predicate is accepted — it matches every column
    (the secure-by-default MATCH COLUMNS TRUE pattern)."""
    config = ResourcesConfig.model_validate(
        _fgac_policy_in_table(_mask_policy_with(columns=[{"alias": "c"}]))
    )
    column = config.catalogs["cat"].schemas[0].tables[0].policies[0].columns[0]
    assert column.has_tags is None
    assert column.has_any_of_tags is None
    assert column.has_none_of_tags is None


def test_mask_policy_column_accepts_has_none_of_tags_standalone():
    """has_none_of_tags may be the only tag predicate on a column."""
    config = ResourcesConfig.model_validate(
        _fgac_policy_in_table(
            _mask_policy_with(
                columns=[{"alias": "c", "has_none_of_tags": {"geo": "us"}}]
            )
        )
    )
    column = config.catalogs["cat"].schemas[0].tables[0].policies[0].columns[0]
    assert column.has_none_of_tags == {"geo": "us"}


def test_filter_policy_column_rejects_no_tag_field():
    """Match-all (tagless column → MATCH COLUMNS TRUE) is mask-only. A filter column
    with no tag predicate is rejected — it would bind its alias ambiguously to every
    column."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            _fgac_policy_in_table(
                {
                    "name": "p",
                    "type": "filter",
                    "function": "cat.s.fn",
                    "columns": [{"alias": "c"}],
                }
            )
        )
    assert "filter policy column must specify" in str(exc_info.value)


def test_filter_policy_column_accepts_has_none_of_tags_standalone():
    """A filter column satisfies the requirement with has_none_of_tags alone."""
    config = ResourcesConfig.model_validate(
        _fgac_policy_in_table(
            {
                "name": "p",
                "type": "filter",
                "function": "cat.s.fn",
                "columns": [{"alias": "c", "has_none_of_tags": {"geo": "us"}}],
            }
        )
    )
    column = config.catalogs["cat"].schemas[0].tables[0].policies[0].columns[0]
    assert column.has_none_of_tags == {"geo": "us"}


# ---------------------------------------------------------------------------
# has_none_of_tags (NOR semantics) — FGAC policy level
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("policy_type", ["mask", "filter"])
def test_fgac_policy_accepts_has_none_of_tags(policy_type):
    """Both mask and filter policies accept a policy-level has_none_of_tags block,
    including the '*' wildcard value."""
    config = ResourcesConfig.model_validate(
        _fgac_policy_in_table(
            {
                "name": "p",
                "type": policy_type,
                "function": "cat.s.fn",
                "columns": [{"alias": "c", "has_tags": {"pii": "email"}}],
                "has_none_of_tags": {"restricted": "true", "geo": "*"},
            }
        )
    )
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.has_none_of_tags == {"restricted": "true", "geo": "*"}


def test_fgac_policy_coerces_null_has_none_of_tags_values_to_empty_string():
    """has_none_of_tags entries with None values are coerced to empty strings,
    matching has_tags / has_any_of_tags."""
    config = ResourcesConfig.model_validate(
        _fgac_policy_in_table(
            {
                "name": "p",
                "type": "filter",
                "function": "cat.s.fn",
                "has_none_of_tags": {"env": "prod", "operations": None},
            }
        )
    )
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.has_none_of_tags == {"env": "prod", "operations": ""}


def test_grant_policy_rejects_has_none_of_tags():
    """has_none_of_tags is FGAC-only; a grant policy setting it is rejected as an
    unknown field (extra='forbid')."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "cat": {
                        "policies": [
                            {
                                "name": "g1",
                                "type": "grant",
                                "privileges": ["select"],
                                "to": ["team"],
                                "has_none_of_tags": {"env": "prod"},
                            }
                        ],
                    }
                }
            }
        )


# ---------------------------------------------------------------------------
# Identity attribute functions (mask-only WHEN-clause predicates)
# ---------------------------------------------------------------------------


def _mask_policy_with(**overrides) -> dict:
    """A minimal valid mask policy dict with the given fields merged in."""
    policy = {
        "name": "p",
        "type": "mask",
        "function": "cat.s.fn",
        "columns": [{"alias": "c", "has_tags": {"pii": "email"}}],
    }
    policy.update(overrides)
    return policy


@pytest.mark.parametrize(
    "field",
    [
        "has_identity_attributes",
        "has_any_of_identity_attributes",
        "has_none_of_identity_attributes",
        "has_identity_attribute_tag_matches",
        "has_any_of_identity_attribute_tag_matches",
        "has_none_of_identity_attribute_tag_matches",
    ],
)
def test_mask_policy_accepts_identity_attributes_with_exact_values(field):
    """Each identity-attribute field accepts an exact key+value dict."""
    config = ResourcesConfig.model_validate(
        _fgac_policy_in_table(_mask_policy_with(**{field: {"k": "v"}}))
    )
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert getattr(policy, field) == {"k": "v"}


@pytest.mark.parametrize(
    "field",
    [
        "has_identity_attributes",
        "has_any_of_identity_attributes",
        "has_none_of_identity_attributes",
        "has_identity_attribute_tag_matches",
        "has_any_of_identity_attribute_tag_matches",
        "has_none_of_identity_attribute_tag_matches",
    ],
)
@pytest.mark.parametrize("bad_value", ["*", "", None])
def test_mask_policy_rejects_wildcard_empty_or_null_identity_attribute(
    field, bad_value
):
    """Identity attributes support no wildcard: '*', empty, and null values are rejected."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            _fgac_policy_in_table(_mask_policy_with(**{field: {"k": bad_value}}))
        )


@pytest.mark.parametrize(
    "field",
    [
        "has_identity_attributes",
        "has_any_of_identity_attributes",
        "has_none_of_identity_attributes",
        "has_identity_attribute_tag_matches",
        "has_any_of_identity_attribute_tag_matches",
        "has_none_of_identity_attribute_tag_matches",
    ],
)
def test_filter_policy_rejects_identity_attributes(field):
    """Identity attributes apply only to mask policies; a filter policy setting one is
    rejected with a descriptive message (not the terse None-type error)."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            _fgac_policy_in_table(
                {
                    "name": "p",
                    "type": "filter",
                    "function": "cat.s.fn",
                    field: {"k": "v"},
                }
            )
        )
    assert "only on mask policies" in str(exc_info.value)
    assert field in str(exc_info.value)


# ---------------------------------------------------------------------------
# Context attribute functions (mask + filter WHEN-clause predicates)
# ---------------------------------------------------------------------------

_CONTEXT_ATTRIBUTE_FIELDS = [
    "has_context_attributes",
    "has_any_of_context_attributes",
    "has_none_of_context_attributes",
]


@pytest.mark.parametrize("field", _CONTEXT_ATTRIBUTE_FIELDS)
@pytest.mark.parametrize("good_value", ["databricks-cli", "*"])
def test_mask_policy_accepts_context_attributes_with_value_or_wildcard(
    field, good_value
):
    """Each context-attribute field accepts a concrete value and the '*' wildcard."""
    config = ResourcesConfig.model_validate(
        _fgac_policy_in_table(
            _mask_policy_with(**{field: {"request.client_id": good_value}})
        )
    )
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert getattr(policy, field) == {"request.client_id": good_value}


@pytest.mark.parametrize("field", _CONTEXT_ATTRIBUTE_FIELDS)
@pytest.mark.parametrize("bad_value", ["", None])
def test_mask_policy_rejects_empty_or_null_context_attribute(field, bad_value):
    """Context attributes reject empty and null values (but, unlike identity
    attributes, '*' is accepted)."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            _fgac_policy_in_table(_mask_policy_with(**{field: {"k": bad_value}}))
        )


@pytest.mark.parametrize("field", _CONTEXT_ATTRIBUTE_FIELDS)
def test_filter_policy_accepts_context_attributes(field):
    """Context attributes apply to filter policies too (unlike identity attributes)."""
    config = ResourcesConfig.model_validate(
        _fgac_policy_in_table(
            {
                "name": "p",
                "type": "filter",
                "function": "cat.s.fn",
                field: {"request.is_on_behalf_of": "true"},
            }
        )
    )
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert getattr(policy, field) == {"request.is_on_behalf_of": "true"}


# ---------------------------------------------------------------------------
# Expiry date
# ---------------------------------------------------------------------------


def test_grant_policy_config_accepts_expiry_date():
    """A grant policy with an expiry_date parses successfully."""
    from datetime import date

    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g1",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"env": "prod"},
                            "expiry_date": date(2026, 5, 1),
                        }
                    ],
                }
            }
        }
    )
    policy = config.catalogs["cat"].policies[0]
    assert policy.expiry_date == date(2026, 5, 1)


def test_grant_policy_config_defaults_expiry_date_to_none():
    """A grant policy without expiry_date defaults to None."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g1",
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
    policy = config.catalogs["cat"].policies[0]
    assert policy.expiry_date is None


# ---------------------------------------------------------------------------
# Parent context and full_name
# ---------------------------------------------------------------------------


def test_catalog_config_injects_catalog_name_into_schemas():
    """Schemas inherit catalog_name from their parent catalog."""
    config = ResourcesConfig.model_validate(
        {"catalogs": {"my_catalog": {"schemas": [{"name": "sales"}]}}}
    )
    assert config.catalogs["my_catalog"].schemas[0].catalog_name == "my_catalog"


def test_schema_config_injects_names_into_tables():
    """Tables inherit catalog_name and schema_name from their parent schema."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_catalog": {
                    "schemas": [
                        {
                            "name": "sales",
                            "tables": [{"name": "orders"}],
                        }
                    ]
                }
            }
        }
    )
    table = config.catalogs["my_catalog"].schemas[0].tables[0]
    assert table.catalog_name == "my_catalog"
    assert table.schema_name == "sales"


def test_table_config_injects_names_into_columns():
    """Columns inherit catalog_name, schema_name, and table_name from their parent table."""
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
                                    "columns": [{"name": "email"}],
                                }
                            ],
                        }
                    ]
                }
            }
        }
    )
    column = config.catalogs["my_catalog"].schemas[0].tables[0].columns[0]
    assert column.catalog_name == "my_catalog"
    assert column.schema_name == "sales"
    assert column.table_name == "orders"


def test_catalog_config_injects_catalog_name_into_policies():
    """Catalog-level grant policies inherit catalog_name from their parent catalog."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_catalog": {
                    "policies": [
                        {
                            "name": "g1",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                        }
                    ]
                }
            }
        }
    )
    policy = config.catalogs["my_catalog"].policies[0]
    assert policy.catalog_name == "my_catalog"


def test_schema_config_injects_names_into_policies():
    """Schema-level grant policies inherit catalog_name and schema_name from their parents."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_catalog": {
                    "schemas": [
                        {
                            "name": "sales",
                            "policies": [
                                {
                                    "name": "g1",
                                    "type": "grant",
                                    "privileges": ["select"],
                                    "to": ["team"],
                                }
                            ],
                        }
                    ]
                }
            }
        }
    )
    policy = config.catalogs["my_catalog"].schemas[0].policies[0]
    assert policy.catalog_name == "my_catalog"
    assert policy.schema_name == "sales"


def test_catalog_config_has_full_name():
    """CatalogConfig.full_name returns the catalog name."""
    config = ResourcesConfig.model_validate({"catalogs": {"my_catalog": {}}})
    assert config.catalogs["my_catalog"].full_name == "my_catalog"


def test_schema_config_has_full_name():
    """SchemaConfig.full_name returns catalog.schema."""
    config = ResourcesConfig.model_validate(
        {"catalogs": {"my_catalog": {"schemas": [{"name": "sales"}]}}}
    )
    assert config.catalogs["my_catalog"].schemas[0].full_name == "my_catalog.sales"


def test_table_config_has_full_name():
    """TableConfig.full_name returns catalog.schema.table."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_catalog": {
                    "schemas": [
                        {
                            "name": "sales",
                            "tables": [{"name": "orders"}],
                        }
                    ]
                }
            }
        }
    )
    assert (
        config.catalogs["my_catalog"].schemas[0].tables[0].full_name
        == "my_catalog.sales.orders"
    )


def test_volume_config_has_full_name():
    """VolumeConfig.full_name returns catalog.schema.volume."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_catalog": {
                    "schemas": [
                        {
                            "name": "landing",
                            "volumes": [{"name": "files"}],
                        }
                    ]
                }
            }
        }
    )
    assert (
        config.catalogs["my_catalog"].schemas[0].volumes[0].full_name
        == "my_catalog.landing.files"
    )


def test_volume_config_accepts_nested_grant_policy_and_attributes_parent():
    """A volume grant policy receives its complete parent identity from the volume."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "schemas": [
                        {
                            "name": "schema",
                            "volumes": [
                                {
                                    "name": "volume",
                                    "policies": [
                                        {
                                            "name": "volume_read",
                                            "type": "grant",
                                            "privileges": ["read_volume"],
                                            "to": ["data_readers"],
                                        }
                                    ],
                                }
                            ],
                        }
                    ]
                }
            }
        }
    )

    policy = config.catalogs["cat"].schemas[0].volumes[0].policies[0]
    assert policy.catalog_name == "cat"
    assert policy.schema_name == "schema"
    assert policy.volume_name == "volume"
    assert policy.parent_full_name == "cat.schema.volume"
    assert policy.parent_securable_type == SecurableType.VOLUME


@pytest.mark.parametrize(
    "policy",
    [
        {
            "name": "volume_mask",
            "type": "mask",
            "function": "cat.schema.mask_value",
            "columns": [{"alias": "value", "has_tags": {"pii": "true"}}],
        },
        {
            "name": "volume_filter",
            "type": "filter",
            "function": "cat.schema.filter_rows",
            "columns": [{"alias": "value", "has_tags": {"pii": "true"}}],
        },
    ],
    ids=["mask", "filter"],
)
def test_volume_config_rejects_non_grant_policy(policy):
    """Volume policy attachments reject mask and filter policies."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "cat": {
                        "schemas": [
                            {
                                "name": "schema",
                                "volumes": [{"name": "volume", "policies": [policy]}],
                            }
                        ]
                    }
                }
            }
        )


def test_column_config_has_full_name():
    """ColumnConfig.full_name returns catalog.schema.table.column."""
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
                                    "columns": [{"name": "email"}],
                                }
                            ],
                        }
                    ]
                }
            }
        }
    )
    assert (
        config.catalogs["my_catalog"].schemas[0].tables[0].columns[0].full_name
        == "my_catalog.sales.orders.email"
    )


# ---------------------------------------------------------------------------
# Duplicate resource detection
# ---------------------------------------------------------------------------


def test_resources_config_rejects_duplicate_catalog_names():
    """Two catalog entries keyed under different dict keys but sharing the same
    explicit ``name`` raise DuplicateResourceError."""
    with pytest.raises(DuplicateResourceError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "entry_one": {"name": "same_catalog"},
                    "entry_two": {"name": "same_catalog"},
                }
            }
        )


def test_resources_config_rejects_duplicate_governed_tag_names():
    """Two governed tag entries sharing the same explicit ``name`` raise
    DuplicateResourceError."""
    with pytest.raises(DuplicateResourceError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {"cat": {}},
                "governed_tags": {
                    "entry_one": {"name": "shared_tag"},
                    "entry_two": {"name": "shared_tag"},
                },
            }
        )


def test_resources_config_derives_group_name_from_dict_key():
    """A groups entry without an explicit ``name`` takes the dict key as its name."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {"cat": {}},
            "groups": {"data_engineers": {"members": ["alice@example.com"]}},
        }
    )

    assert config.groups is not None
    assert config.groups["data_engineers"].name == "data_engineers"
    assert config.groups["data_engineers"].members == ["alice@example.com"]


def test_resources_config_defaults_group_members_to_none():
    """A groups entry without a ``members`` field defaults to None (unmanaged)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {"cat": {}},
            "groups": {"data_engineers": {}},
        }
    )

    assert config.groups is not None
    assert config.groups["data_engineers"].members is None


def test_resources_config_rejects_duplicate_group_names():
    """Two group entries sharing the same explicit ``name`` raise DuplicateResourceError."""
    with pytest.raises(DuplicateResourceError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {"cat": {}},
                "groups": {
                    "entry_one": {"name": "shared_group"},
                    "entry_two": {"name": "shared_group"},
                },
            }
        )


def test_group_config_accepts_optional_id():
    """A group declaring an ``id`` parses it onto GroupConfig.id; a group without
    ``id`` has ``id is None``."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {"cat": {}},
            "groups": {
                "with_id": {"id": "abc-123"},
                "without_id": {},
            },
        }
    )

    assert config.groups is not None
    assert config.groups["with_id"].id == "abc-123"
    assert config.groups["without_id"].id is None


def test_group_config_accepts_expiry_date():
    """A group declaring an ``expiry_date`` parses it onto GroupConfig.expiry_date."""
    from datetime import date

    config = ResourcesConfig.model_validate(
        {
            "catalogs": {"cat": {}},
            "groups": {
                "temp_access": {
                    "members": ["alice@example.com"],
                    "expiry_date": "2026-12-31",
                },
            },
        }
    )

    assert config.groups is not None
    assert config.groups["temp_access"].expiry_date == date(2026, 12, 31)


def test_group_config_defaults_expiry_date_to_none():
    """A group without ``expiry_date`` defaults to None (never expires)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {"cat": {}},
            "groups": {"data_engineers": {"members": ["alice@example.com"]}},
        }
    )

    assert config.groups is not None
    assert config.groups["data_engineers"].expiry_date is None


def test_group_config_rejects_duplicate_ids_when_two_groups_share_id():
    """Two group entries (different keys/names) sharing the same ``id`` raise
    DuplicateResourceError."""
    with pytest.raises(DuplicateResourceError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {"cat": {}},
                "groups": {
                    "entry_one": {"name": "group_one", "id": "shared-id"},
                    "entry_two": {"name": "group_two", "id": "shared-id"},
                },
            }
        )


def test_group_config_allows_multiple_groups_without_ids():
    """Multiple group entries all omitting ``id`` validate fine — ``None`` ids
    are not treated as duplicates."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {"cat": {}},
            "groups": {
                "entry_one": {"name": "group_one"},
                "entry_two": {"name": "group_two"},
            },
        }
    )

    assert config.groups is not None
    assert config.groups["entry_one"].id is None
    assert config.groups["entry_two"].id is None


def test_group_config_coerces_integer_id_to_string():
    """An ``id`` given as an integer (an unquoted numeric id in YAML) is stored as
    its string form."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {"cat": {}},
            "groups": {"with_int_id": {"id": 1234567890123456}},
        }
    )

    assert config.groups is not None
    assert config.groups["with_int_id"].id == "1234567890123456"


def test_group_config_rejects_duplicate_ids_across_int_and_string_forms():
    """A group whose ``id`` is an integer collides with another whose ``id`` is the
    equivalent string — both normalise to the same string id."""
    with pytest.raises(DuplicateResourceError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {"cat": {}},
                "groups": {
                    "entry_one": {"name": "group_one", "id": 123},
                    "entry_two": {"name": "group_two", "id": "123"},
                },
            }
        )


# ---------------------------------------------------------------------------
# GroupConfig: system-managed group rejection
# ---------------------------------------------------------------------------


def test_group_config_rejects_account_users_lowercase():
    """A group named 'account users' (lowercase) is rejected as a system-managed group."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {
                "catalogs": {"cat": {}},
                "groups": {"sys": {"name": "account users"}},
            }
        )
    assert "system-managed" in str(exc_info.value).lower()


def test_group_config_rejects_account_admins_lowercase():
    """A group named 'account admins' (lowercase) is rejected as a system-managed group."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {
                "catalogs": {"cat": {}},
                "groups": {"sys": {"name": "account admins"}},
            }
        )
    assert "system-managed" in str(exc_info.value).lower()


def test_group_config_rejects_account_users_mixed_case():
    """A group named 'Account Users' (mixed case) is rejected (case-insensitive check)."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {
                "catalogs": {"cat": {}},
                "groups": {"sys": {"name": "Account Users"}},
            }
        )
    assert "system-managed" in str(exc_info.value).lower()


def test_group_config_rejects_account_admins_uppercase():
    """A group named 'ACCOUNT ADMINS' (uppercase) is rejected (case-insensitive check)."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {
                "catalogs": {"cat": {}},
                "groups": {"sys": {"name": "ACCOUNT ADMINS"}},
            }
        )
    assert "system-managed" in str(exc_info.value).lower()


# ---------------------------------------------------------------------------
# GroupConfig: assumers field handling
# ---------------------------------------------------------------------------


def test_group_config_accepts_assumers_list():
    """A group declaring an ``assumers`` list parses it onto GroupConfig.assumers."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {"cat": {}},
            "groups": {
                "data_engineers": {
                    "assumers": ["alice@example.com", "bob@example.com"],
                },
            },
        }
    )

    assert config.groups is not None
    assert config.groups["data_engineers"].assumers == [
        "alice@example.com",
        "bob@example.com",
    ]


def test_group_config_defaults_assumers_to_none():
    """A group without ``assumers`` defaults to None (unmanaged)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {"cat": {}},
            "groups": {"data_engineers": {"members": ["alice@example.com"]}},
        }
    )

    assert config.groups is not None
    assert config.groups["data_engineers"].assumers is None


def test_group_config_accepts_members_and_assumers():
    """A non-system group with both ``members`` and ``assumers`` validates successfully."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {"cat": {}},
            "groups": {
                "data_engineers": {
                    "members": ["alice@example.com"],
                    "assumers": ["bob@example.com"],
                },
            },
        }
    )

    assert config.groups is not None
    assert config.groups["data_engineers"].members == ["alice@example.com"]
    assert config.groups["data_engineers"].assumers == ["bob@example.com"]


def test_catalog_config_rejects_duplicate_schema_names():
    """Two schemas with the same name under one catalog raise DuplicateResourceError."""
    with pytest.raises(DuplicateResourceError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_cat": {
                        "schemas": [
                            {"name": "sales"},
                            {"name": "sales"},
                        ],
                    }
                }
            }
        )


def test_schema_config_rejects_duplicate_table_names():
    """Two tables with the same name under one schema raise DuplicateResourceError."""
    with pytest.raises(DuplicateResourceError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_cat": {
                        "schemas": [
                            {
                                "name": "sales",
                                "tables": [
                                    {"name": "orders"},
                                    {"name": "orders"},
                                ],
                            }
                        ],
                    }
                }
            }
        )


def test_schema_config_rejects_duplicate_volume_names():
    """Two volumes with the same name under one schema raise DuplicateResourceError."""
    with pytest.raises(DuplicateResourceError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_cat": {
                        "schemas": [
                            {
                                "name": "landing",
                                "volumes": [
                                    {"name": "files"},
                                    {"name": "files"},
                                ],
                            }
                        ],
                    }
                }
            }
        )


def test_volume_config_rejects_duplicate_policy_names():
    """Two grant policies sharing a name on one volume are rejected."""
    with pytest.raises(DuplicateResourceError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_cat": {
                        "schemas": [
                            {
                                "name": "landing",
                                "volumes": [
                                    {
                                        "name": "files",
                                        "policies": [
                                            {
                                                "name": "dup",
                                                "type": "grant",
                                                "privileges": ["read_volume"],
                                                "to": ["readers"],
                                            },
                                            {
                                                "name": "dup",
                                                "type": "grant",
                                                "privileges": ["write_volume"],
                                                "to": ["writers"],
                                            },
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                }
            }
        )


def test_table_config_rejects_duplicate_column_names():
    """Two columns with the same name under one table raise DuplicateResourceError."""
    with pytest.raises(DuplicateResourceError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_cat": {
                        "schemas": [
                            {
                                "name": "sales",
                                "tables": [
                                    {
                                        "name": "orders",
                                        "columns": [
                                            {"name": "email"},
                                            {"name": "email"},
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                }
            }
        )


def test_catalog_config_allows_same_name_in_different_parents():
    """Two tables named 'orders' in different schemas should NOT raise an error."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "schemas": [
                        {
                            "name": "sales",
                            "tables": [{"name": "orders"}],
                        },
                        {
                            "name": "marketing",
                            "tables": [{"name": "orders"}],
                        },
                    ],
                }
            }
        }
    )
    assert len(config.catalogs["my_cat"].schemas) == 2


def test_table_config_rejects_duplicate_policy_names():
    """Two policies sharing a name on one table raise DuplicateResourceError —
    the namespace spans all policy types (a grant and a mask cannot share a name)."""
    with pytest.raises(DuplicateResourceError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_cat": {
                        "schemas": [
                            {
                                "name": "sales",
                                "tables": [
                                    {
                                        "name": "orders",
                                        "policies": [
                                            {
                                                "name": "dup",
                                                "type": "grant",
                                                "privileges": ["select"],
                                                "to": ["analysts"],
                                                "has_tags": {"domain": "analytics"},
                                            },
                                            {
                                                "name": "dup",
                                                "type": "mask",
                                                "function": "my_cat.sales.fn",
                                                "columns": [
                                                    {
                                                        "alias": "c",
                                                        "has_tags": {"pii": "email"},
                                                    }
                                                ],
                                            },
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                }
            }
        )


# ---------------------------------------------------------------------------
# ColumnConfig.owner validation
# ---------------------------------------------------------------------------


def test_column_config_rejects_explicit_owner():
    """A column with an explicit 'owner' field raises a ValidationError."""
    data = {
        "catalogs": {
            "my_catalog": {
                "schemas": [
                    {
                        "name": "sales",
                        "tables": [
                            {
                                "name": "orders",
                                "columns": [
                                    {"name": "email", "owner": "someone"},
                                ],
                            }
                        ],
                    }
                ]
            }
        }
    }
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(data)

    assert (
        "inherited" in str(exc_info.value).lower()
        or "table" in str(exc_info.value).lower()
    )


def test_column_config_allows_omitted_owner():
    """A column without an 'owner' field validates successfully with owner as None."""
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
                                    "columns": [{"name": "email"}],
                                }
                            ],
                        }
                    ]
                }
            }
        }
    )
    column = config.catalogs["my_catalog"].schemas[0].tables[0].columns[0]
    assert column.owner is None


def test_column_config_accepts_optional_data_type():
    """ColumnConfig carries a 'data_type' string when declared (used for table creation)."""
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
                                    "columns": [
                                        {"name": "email", "data_type": "STRING"}
                                    ],
                                }
                            ],
                        }
                    ]
                }
            }
        }
    )
    column = config.catalogs["my_catalog"].schemas[0].tables[0].columns[0]
    assert column.data_type == "STRING"


def test_column_config_accepts_type_as_alias_for_data_type():
    """'type' is accepted on input as a backward-compatible alias of 'data_type'."""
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
                                    "columns": [{"name": "email", "type": "STRING"}],
                                }
                            ],
                        }
                    ]
                }
            }
        }
    )
    column = config.catalogs["my_catalog"].schemas[0].tables[0].columns[0]
    assert column.data_type == "STRING"


def test_column_config_data_type_defaults_to_none():
    """ColumnConfig.data_type is None when not declared."""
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
                                    "columns": [{"name": "email"}],
                                }
                            ],
                        }
                    ]
                }
            }
        }
    )
    column = config.catalogs["my_catalog"].schemas[0].tables[0].columns[0]
    assert column.data_type is None


# ---------------------------------------------------------------------------
# ColumnConfig comment validation
# ---------------------------------------------------------------------------


def test_column_config_accepts_comment():
    """A column with a 'comment' field (without double-quotes) validates successfully."""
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
                                    "columns": [
                                        {"name": "email", "comment": "some description"}
                                    ],
                                }
                            ],
                        }
                    ]
                }
            }
        }
    )
    column = config.catalogs["my_catalog"].schemas[0].tables[0].columns[0]
    assert column.comment == "some description"


def test_column_config_rejects_double_quote_in_comment():
    """A column comment containing a '\"' character raises ValidationError."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_catalog": {
                        "schemas": [
                            {
                                "name": "sales",
                                "tables": [
                                    {
                                        "name": "orders",
                                        "columns": [
                                            {
                                                "name": "email",
                                                "comment": 'A "quoted" word',
                                            }
                                        ],
                                    }
                                ],
                            }
                        ]
                    }
                }
            }
        )


# ---------------------------------------------------------------------------
# Catalog/Schema/Table/Volume comment + location fields
# ---------------------------------------------------------------------------


def test_catalog_config_accepts_comment_and_location():
    """Catalog configs round-trip 'comment' and 'location' (managed location, CREATE-only)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "comment": "Prod analytics catalog",
                    "location": "s3://prod-bucket/my_cat",
                },
            },
        }
    )
    cat = config.catalogs["my_cat"]
    assert cat.comment == "Prod analytics catalog"
    assert cat.location == "s3://prod-bucket/my_cat"


def test_schema_config_accepts_comment_and_location():
    """Schema configs round-trip 'comment' and 'location' (managed location, CREATE-only)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "schemas": [
                        {
                            "name": "sales",
                            "comment": "Sales data",
                            "location": "s3://prod-bucket/my_cat/sales",
                        },
                    ],
                },
            },
        }
    )
    schema = config.catalogs["my_cat"].schemas[0]
    assert schema.comment == "Sales data"
    assert schema.location == "s3://prod-bucket/my_cat/sales"


def test_table_config_accepts_comment_and_location():
    """Table configs round-trip 'comment' and 'location' (external location)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "schemas": [
                        {
                            "name": "sales",
                            "tables": [
                                {
                                    "name": "orders",
                                    "comment": "Orders fact table",
                                    "location": "s3://external/orders",
                                },
                            ],
                        },
                    ],
                },
            },
        }
    )
    table = config.catalogs["my_cat"].schemas[0].tables[0]
    assert table.comment == "Orders fact table"
    assert table.location == "s3://external/orders"


def test_volume_config_accepts_comment_and_location():
    """Volume configs round-trip 'comment' and 'location' (external location)."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "schemas": [
                        {
                            "name": "landing",
                            "volumes": [
                                {
                                    "name": "raw",
                                    "comment": "Raw landing volume",
                                    "location": "s3://external/raw_volumes/raw",
                                },
                            ],
                        },
                    ],
                },
            },
        }
    )
    volume = config.catalogs["my_cat"].schemas[0].volumes[0]
    assert volume.comment == "Raw landing volume"
    assert volume.location == "s3://external/raw_volumes/raw"


def test_taggable_configs_default_comment_and_location_to_none():
    """When 'comment'/'location' are omitted, they default to None."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "schemas": [
                        {
                            "name": "sales",
                            "tables": [{"name": "orders"}],
                            "volumes": [{"name": "raw"}],
                        },
                    ],
                },
            },
        }
    )
    cat = config.catalogs["my_cat"]
    schema = cat.schemas[0]
    assert cat.comment is None and cat.location is None
    assert schema.comment is None and schema.location is None
    assert schema.tables[0].comment is None and schema.tables[0].location is None
    assert schema.volumes[0].comment is None and schema.volumes[0].location is None


# ---------------------------------------------------------------------------
# comment double-quote rejection
# ---------------------------------------------------------------------------
#
# Comments are emitted into SQL as ``COMMENT "<value>"`` (see
# ``_build_comment_clause`` in ``src/uc_abac/securables/executor.py``).
# A ``"`` inside the value would break the quoting; reject at config-load
# instead of trying to escape it. Single quotes must still be permitted —
# they round-trip cleanly through the existing escaping logic exercised by
# ``test_securable_executor_escapes_single_quotes_in_comment_update``.


def test_catalog_config_accepts_comment_without_double_quote():
    """A catalog comment containing no '\"' character validates successfully."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "comment": "Hello world",
                },
            },
        }
    )
    assert config.catalogs["my_cat"].comment == "Hello world"


def test_catalog_config_accepts_comment_with_single_quote():
    """Regression guard: single quotes (') in comments must still validate —
    only double quotes are rejected."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "comment": "It's fine",
                },
            },
        }
    )
    assert config.catalogs["my_cat"].comment == "It's fine"


def test_catalog_config_rejects_comment_containing_double_quote():
    """A catalog comment containing a '\"' character raises ValidationError."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_cat": {
                        "comment": 'A "quoted" word',
                    },
                },
            }
        )


def test_schema_config_rejects_comment_containing_double_quote():
    """A schema comment containing a '\"' character raises ValidationError."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_cat": {
                        "schemas": [
                            {
                                "name": "sales",
                                "comment": 'A "quoted" word',
                            },
                        ],
                    },
                },
            }
        )


def test_table_config_rejects_comment_containing_double_quote():
    """A table comment containing a '\"' character raises ValidationError."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_cat": {
                        "schemas": [
                            {
                                "name": "sales",
                                "tables": [
                                    {
                                        "name": "orders",
                                        "comment": 'A "quoted" word',
                                    },
                                ],
                            },
                        ],
                    },
                },
            }
        )


def test_volume_config_rejects_comment_containing_double_quote():
    """A volume comment containing a '\"' character raises ValidationError."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_cat": {
                        "schemas": [
                            {
                                "name": "landing",
                                "volumes": [
                                    {
                                        "name": "raw",
                                        "comment": 'A "quoted" word',
                                    },
                                ],
                            },
                        ],
                    },
                },
            }
        )


def test_function_config_rejects_comment_containing_double_quote():
    """A function comment containing a '\"' character raises ValidationError."""
    with pytest.raises(ValidationError):
        FunctionConfig.model_validate(
            {
                "name": "mask_pii_email",
                "owner": None,
                "catalog_name": "my_catalog",
                "schema_name": "shared",
                "parameters": [{"name": "col", "type": "STRING"}],
                "return": "CASE WHEN is_member('admins') THEN col ELSE '***' END",
                "comment": 'A "quoted" word',
            }
        )


def test_catalog_config_comment_validation_message_mentions_double_quote():
    """The ValidationError message for a comment containing a '\"' should be
    operator-friendly — it must mention the double-quote character, the
    phrase 'double-quote', or 'comment' so the cause is obvious."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_cat": {
                        "comment": 'Says "hi" inside',
                    },
                },
            }
        )
    rendered = str(exc_info.value).lower()
    assert '"' in rendered or "double-quote" in rendered or "comment" in rendered


# ---------------------------------------------------------------------------
# ParameterConfig.data_type coercion + alias
# ---------------------------------------------------------------------------


def test_parameter_config_coerces_lowercase_data_type():
    """A lowercase value supplied via the legacy 'type' YAML key is coerced to upper case
    and stored on the canonical `data_type` attribute."""
    param = ParameterConfig.model_validate({"name": "col", "type": "string"})
    assert param.data_type == "STRING"


def test_parameter_config_accepts_data_type_alias():
    """The canonical 'data_type' YAML key is accepted (alongside the legacy 'type' alias)."""
    param = ParameterConfig.model_validate({"name": "col", "data_type": "INT"})
    assert param.data_type == "INT"


def test_parameter_config_accepts_parameterised_data_type():
    """ParameterConfig accepts a data_type with trailing parameters/arguments
    (e.g. DECIMAL(10,2)) as long as the prefix is a known column type."""
    param = ParameterConfig.model_validate(
        {"name": "col", "data_type": "decimal(10,2)"}
    )
    assert param.data_type.startswith("DECIMAL")


def test_parameter_config_rejects_unknown_data_type():
    """ParameterConfig raises a ValidationError when data_type does not start
    with a value from databricks.sdk.service.catalog.ColumnTypeName."""
    with pytest.raises(ValidationError) as exc_info:
        ParameterConfig.model_validate({"name": "col", "data_type": "FOO"})
    assert "data_type" in str(exc_info.value).lower()


def test_parameter_config_rejects_data_type_that_only_shares_a_prefix():
    """A data_type like 'STRINGISH' must not be accepted just because it
    happens to start with 'STRING' — the prefix must end on a token boundary."""
    with pytest.raises(ValidationError):
        ParameterConfig.model_validate({"name": "col", "data_type": "STRINGISH"})


def test_parameter_config_strips_default_collation():
    """A data_type with default COLLATE UTF8_BINARY is normalized to remove
    the collation clause."""
    param = ParameterConfig.model_validate(
        {"name": "col", "data_type": "string collate utf8_binary"}
    )
    assert param.data_type == "STRING"


def test_parameter_config_normalises_whitespace():
    """A data_type with excess whitespace around structural punctuation is
    normalized to remove it."""
    param = ParameterConfig.model_validate(
        {"name": "col", "data_type": "decimal(18, 4)"}
    )
    assert param.data_type == "DECIMAL(18,4)"


# ---------------------------------------------------------------------------
# ColumnConfig.data_type validation
# ---------------------------------------------------------------------------


def _column_config_data(data_type):
    return {
        "catalogs": {
            "my_catalog": {
                "schemas": [
                    {
                        "name": "sales",
                        "tables": [
                            {
                                "name": "orders",
                                "columns": [{"name": "email", "data_type": data_type}],
                            }
                        ],
                    }
                ]
            }
        }
    }


def test_column_config_accepts_data_type_case_insensitively():
    """ColumnConfig accepts a known data_type regardless of letter case."""
    config = ResourcesConfig.model_validate(_column_config_data("string"))
    column = config.catalogs["my_catalog"].schemas[0].tables[0].columns[0]
    assert column.data_type is not None


def test_column_config_accepts_parameterised_data_type():
    """ColumnConfig accepts a data_type with trailing parameters/arguments
    (e.g. ARRAY<STRING>) as long as the prefix is a known column type."""
    config = ResourcesConfig.model_validate(_column_config_data("ARRAY<STRING>"))
    column = config.catalogs["my_catalog"].schemas[0].tables[0].columns[0]
    assert column.data_type == "ARRAY<STRING>"


def test_column_config_rejects_unknown_data_type():
    """ColumnConfig raises a ValidationError when data_type does not start
    with a value from databricks.sdk.service.catalog.ColumnTypeName."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(_column_config_data("FOO"))
    assert "data_type" in str(exc_info.value).lower()


# ---------------------------------------------------------------------------
# MaskPolicyConfig / FilterPolicyConfig
# ---------------------------------------------------------------------------


def _mask_or_filter_policy_catalog(policy_type: str, **policy_overrides) -> dict:
    """Return a catalogs dict holding one mask or filter policy on a table."""
    policy = {
        "name": "p1",
        "type": policy_type,
        "function": "cat.default.fn",
        "to": ["analysts"],
        "except": ["admins"],
        "columns": [{"alias": "c", "has_tags": {"pii": "email"}}],
    }
    policy.update(policy_overrides)
    return {
        "catalogs": {
            "cat": {
                "schemas": [
                    {
                        "name": "s",
                        "tables": [{"name": "t", "policies": [policy]}],
                    }
                ],
            }
        }
    }


def test_filter_policy_config_allows_missing_columns():
    """A FilterPolicyConfig without a 'columns' field parses successfully with columns=None."""
    data = _mask_or_filter_policy_catalog("filter")
    # Remove columns entirely
    data["catalogs"]["cat"]["schemas"][0]["tables"][0]["policies"][0].pop("columns")
    config = ResourcesConfig.model_validate(data)

    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.columns is None


def test_filter_policy_config_allows_empty_columns():
    """A FilterPolicyConfig with an empty 'columns' list parses successfully."""
    data = _mask_or_filter_policy_catalog("filter", columns=[])
    config = ResourcesConfig.model_validate(data)

    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.columns == []


def test_mask_policy_config_rejects_missing_columns():
    """A MaskPolicyConfig without a 'columns' field raises a validation error."""
    data = _mask_or_filter_policy_catalog("mask")
    data["catalogs"]["cat"]["schemas"][0]["tables"][0]["policies"][0].pop("columns")
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(data)


def test_mask_policy_config_rejects_empty_columns():
    """A MaskPolicyConfig with an empty 'columns' list raises a validation error."""
    data = _mask_or_filter_policy_catalog("mask", columns=[])
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(data)

    assert "at least one column" in str(exc_info.value)


def test_mask_policy_config_accepts_single_column():
    """A MaskPolicyConfig with exactly one column entry parses successfully."""
    data = _mask_or_filter_policy_catalog("mask")
    config = ResourcesConfig.model_validate(data)

    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert len(policy.columns) == 1
    assert policy.columns[0].alias == "c"


def test_mask_policy_config_accepts_multiple_columns():
    """A MaskPolicyConfig with multiple column entries parses successfully."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "c1", "has_tags": {"pii": "email"}},
            {"alias": "c2", "has_tags": {"pii": "phone"}},
        ],
    )
    config = ResourcesConfig.model_validate(data)

    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert [c.alias for c in policy.columns] == ["c1", "c2"]


def test_fgac_policy_rejects_duplicate_column_aliases():
    """Two column entries sharing the same 'alias' in the same policy raise DuplicateResourceError."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "shared", "has_tags": {"pii": "email"}},
            {"alias": "shared", "has_tags": {"pii": "phone"}},
        ],
    )
    with pytest.raises(DuplicateResourceError, match="shared"):
        ResourcesConfig.model_validate(data)


def test_fgac_policy_allows_distinct_column_aliases():
    """Distinct aliases (already covered) — sanity check that the duplicate guard is specific."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "a", "has_tags": {"pii": "email"}},
            {"alias": "b", "has_tags": {"pii": "phone"}},
            {"alias": "c", "has_tags": {"pii": "ssn"}},
        ],
    )
    config = ResourcesConfig.model_validate(data)
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert [c.alias for c in policy.columns] == ["a", "b", "c"]


def test_filter_policy_rejects_duplicate_column_aliases():
    """Duplicate check applies to FILTER policies too."""
    data = _mask_or_filter_policy_catalog(
        "filter",
        columns=[
            {"alias": "region", "has_tags": {"geo": "*"}},
            {"alias": "region", "has_tags": {"area": "*"}},
        ],
    )
    with pytest.raises(DuplicateResourceError):
        ResourcesConfig.model_validate(data)


# ---------------------------------------------------------------------------
# Constant columns
# ---------------------------------------------------------------------------


def test_mask_policy_config_accepts_trailing_constant_column():
    """A mask policy may have a constant column after the first alias column."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "email", "has_tags": {"pii": "email"}},
            {"constant": "REDACTED"},
        ],
    )
    config = ResourcesConfig.model_validate(data)

    columns = config.catalogs["cat"].schemas[0].tables[0].policies[0].columns
    assert columns[0].alias == "email"
    assert columns[1].constant == "REDACTED"


def test_filter_policy_config_accepts_constant_column():
    """A filter policy may include a constant column."""
    data = _mask_or_filter_policy_catalog(
        "filter",
        columns=[
            {"alias": "region", "has_tags": {"geo": "*"}},
            {"constant": "EU"},
        ],
    )
    config = ResourcesConfig.model_validate(data)

    columns = config.catalogs["cat"].schemas[0].tables[0].policies[0].columns
    assert columns[1].constant == "EU"


def test_mask_policy_config_rejects_leading_constant_column():
    """A mask policy whose first column is a constant is rejected — the masked
    column must be an alias."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"constant": "REDACTED"},
            {"alias": "email", "has_tags": {"pii": "email"}},
        ],
    )
    with pytest.raises(ValidationError, match="alias"):
        ResourcesConfig.model_validate(data)


def test_fgac_policy_allows_multiple_constant_columns():
    """Multiple constant columns do not trigger a false duplicate-alias error."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "email", "has_tags": {"pii": "email"}},
            {"constant": "REDACTED"},
            {"constant": "REDACTED"},
        ],
    )
    config = ResourcesConfig.model_validate(data)

    columns = config.catalogs["cat"].schemas[0].tables[0].policies[0].columns
    assert [getattr(c, "constant", None) for c in columns[1:]] == [
        "REDACTED",
        "REDACTED",
    ]


def test_policy_column_constant_preserves_native_types():
    """Non-string constant values keep their native Python type (not coerced to str)."""
    from datetime import date

    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "email", "has_tags": {"pii": "email"}},
            {"constant": 42},
            {"constant": True},
            {"constant": date(2026, 6, 5)},
            {"constant": "42"},
        ],
    )
    config = ResourcesConfig.model_validate(data)

    columns = config.catalogs["cat"].schemas[0].tables[0].policies[0].columns
    assert columns[1].constant == 42 and not isinstance(columns[1].constant, bool)
    assert columns[2].constant is True
    assert columns[3].constant == date(2026, 6, 5)
    assert columns[4].constant == "42" and isinstance(columns[4].constant, str)


def test_policy_column_constant_rejects_null():
    """A bare null constant is a config error (no concrete value provided)."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "email", "has_tags": {"pii": "email"}},
            {"constant": None},
        ],
    )
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(data)


def test_mask_policy_config_accepts_singular_constant_column():
    """A singular 'column' shorthand also normalises a constant column."""
    data = _mask_or_filter_policy_catalog("filter")
    policy = data["catalogs"]["cat"]["schemas"][0]["tables"][0]["policies"][0]
    policy.pop("columns")
    policy["column"] = {"constant": "EU"}

    config = ResourcesConfig.model_validate(data)

    resolved = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert len(resolved.columns) == 1
    assert resolved.columns[0].constant == "EU"


# ---------------------------------------------------------------------------
# Expression columns (tag-introspection USING COLUMNS arguments)
# ---------------------------------------------------------------------------


def test_mask_policy_config_accepts_column_tag_value_expression():
    """The legacy nested expression form is still accepted for get_column_tag_value.
    A get_column_tag_value expression column is accepted when its alias
    names an alias column in the same policy."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "pii", "has_tags": {"uc_gov_pii": "*"}},
            {
                "expression": {
                    "get_column_tag_value": {"alias": "pii", "tag": "uc_gov_pii"}
                }
            },
        ],
    )
    config = ResourcesConfig.model_validate(data)
    columns = config.catalogs["cat"].schemas[0].tables[0].policies[0].columns
    assert columns[1].expression == "get_column_tag_value"
    assert columns[1].arguments.alias == "pii"
    assert columns[1].arguments.tag == "uc_gov_pii"


def test_mask_policy_config_accepts_tag_value_expression():
    """The legacy nested expression form is still accepted for get_tag_value.
    A get_tag_value expression column (securable-level tag, no alias) is accepted."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "pii", "has_tags": {"uc_gov_pii": "*"}},
            {"expression": {"get_tag_value": {"tag": "classification"}}},
        ],
    )
    config = ResourcesConfig.model_validate(data)
    columns = config.catalogs["cat"].schemas[0].tables[0].policies[0].columns
    assert columns[1].expression == "get_tag_value"
    assert columns[1].arguments.tag == "classification"


def test_filter_policy_config_accepts_expression_column():
    """The legacy nested expression form is still accepted.
    Expression columns are allowed on filter policies too."""
    data = _mask_or_filter_policy_catalog(
        "filter",
        columns=[
            {"alias": "region", "has_tags": {"geo": "*"}},
            {"expression": {"get_tag_value": {"tag": "classification"}}},
        ],
    )
    config = ResourcesConfig.model_validate(data)
    columns = config.catalogs["cat"].schemas[0].tables[0].policies[0].columns
    assert columns[1].expression == "get_tag_value"
    assert columns[1].arguments.tag == "classification"


def test_mask_policy_config_rejects_expression_with_both_variants():
    """An expression setting both get_column_tag_value and get_tag_value is rejected."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "pii", "has_tags": {"uc_gov_pii": "*"}},
            {
                "expression": {
                    "get_column_tag_value": {"alias": "pii", "tag": "uc_gov_pii"},
                    "get_tag_value": {"tag": "classification"},
                }
            },
        ],
    )
    with pytest.raises(ValidationError, match="exactly one"):
        ResourcesConfig.model_validate(data)


def test_mask_policy_config_rejects_expression_with_no_variant():
    """An empty expression block sets neither variant and is rejected."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "pii", "has_tags": {"uc_gov_pii": "*"}},
            {"expression": {}},
        ],
    )
    with pytest.raises(ValidationError, match="exactly one"):
        ResourcesConfig.model_validate(data)


@pytest.mark.parametrize("bad_tag", ["", "   "])
def test_mask_policy_config_rejects_empty_expression_tag_key(bad_tag):
    """An empty or whitespace-only tag key is rejected."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "pii", "has_tags": {"uc_gov_pii": "*"}},
            {"expression": {"get_tag_value": {"tag": bad_tag}}},
        ],
    )
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(data)


def test_mask_policy_config_rejects_column_tag_value_without_alias():
    """get_column_tag_value requires an alias field."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "pii", "has_tags": {"uc_gov_pii": "*"}},
            {"expression": {"get_column_tag_value": {"tag": "uc_gov_pii"}}},
        ],
    )
    with pytest.raises(ValidationError, match="alias"):
        ResourcesConfig.model_validate(data)


def test_mask_policy_config_rejects_alias_key_on_tag_value_variant():
    """The alias key is not allowed on the get_tag_value variant (extra='forbid')."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "pii", "has_tags": {"uc_gov_pii": "*"}},
            {
                "expression": {
                    "get_tag_value": {"tag": "classification", "alias": "pii"}
                }
            },
        ],
    )
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(data)


def test_mask_policy_config_rejects_expression_column_alias_not_declared():
    """An alias that names no alias column in the policy is rejected."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "pii", "has_tags": {"uc_gov_pii": "*"}},
            {
                "expression": {
                    "get_column_tag_value": {"alias": "nope", "tag": "uc_gov_pii"}
                }
            },
        ],
    )
    with pytest.raises(ValidationError, match="unknown column_alias"):
        ResourcesConfig.model_validate(data)


def test_mask_policy_config_rejects_leading_expression_column():
    """A mask policy whose first column is an expression is rejected — the masked
    column must be an alias."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"expression": {"get_tag_value": {"tag": "classification"}}},
            {"alias": "pii", "has_tags": {"uc_gov_pii": "*"}},
        ],
    )
    with pytest.raises(ValidationError, match="alias"):
        ResourcesConfig.model_validate(data)


def test_mask_policy_config_accepts_flat_column_tag_value_expression():
    """The flat expression/arguments form is accepted for get_column_tag_value."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "pii", "has_tags": {"uc_gov_pii": "*"}},
            {
                "expression": "get_column_tag_value",
                "arguments": {"alias": "pii", "tag": "uc_gov_pii"},
            },
        ],
    )
    config = ResourcesConfig.model_validate(data)
    columns = config.catalogs["cat"].schemas[0].tables[0].policies[0].columns
    assert columns[1].expression == "get_column_tag_value"
    assert columns[1].arguments.alias == "pii"
    assert columns[1].arguments.tag == "uc_gov_pii"


def test_mask_policy_config_accepts_flat_tag_value_expression():
    """The flat expression/arguments form is accepted for get_tag_value."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "pii", "has_tags": {"uc_gov_pii": "*"}},
            {"expression": "get_tag_value", "arguments": {"tag": "classification"}},
        ],
    )
    config = ResourcesConfig.model_validate(data)
    columns = config.catalogs["cat"].schemas[0].tables[0].policies[0].columns
    assert columns[1].expression == "get_tag_value"
    assert columns[1].arguments.tag == "classification"


def test_mask_policy_config_rejects_unknown_expression_function():
    """An unknown expression function name is rejected."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "pii", "has_tags": {"uc_gov_pii": "*"}},
            {"expression": "bogus_fn", "arguments": {"tag": "uc_gov_pii"}},
        ],
    )
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(data)


def test_mask_policy_config_rejects_flat_tag_value_with_alias_argument():
    """get_tag_value does not accept an alias argument (flat form)."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "pii", "has_tags": {"uc_gov_pii": "*"}},
            {
                "expression": "get_tag_value",
                "arguments": {"tag": "classification", "alias": "pii"},
            },
        ],
    )
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(data)


def test_mask_policy_config_rejects_nested_expression_combined_with_arguments():
    """Mixing the legacy nested expression form with a sibling arguments key is rejected."""
    data = _mask_or_filter_policy_catalog(
        "mask",
        columns=[
            {"alias": "pii", "has_tags": {"uc_gov_pii": "*"}},
            {
                "expression": {"get_tag_value": {"tag": "classification"}},
                "arguments": {"tag": "classification"},
            },
        ],
    )
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(data)


# ---------------------------------------------------------------------------
# Partial function-name qualification
# ---------------------------------------------------------------------------


def _catalog_level_fgac_policy(function: str) -> dict:
    """A filter policy attached directly at the catalog level (no schema)."""
    return {
        "catalogs": {
            "cat": {
                "name": "cat",
                "policies": [{"name": "p", "type": "filter", "function": function}],
            }
        }
    }


@pytest.mark.parametrize("policy_type", ["mask", "filter"])
@pytest.mark.parametrize(
    "given, expected",
    [
        ("fn", "cat.s.fn"),  # bare → catalog.schema.fn
        ("myschema.fn", "cat.myschema.fn"),  # schema.fn → catalog.schema.fn
        ("cat.s.fn", "cat.s.fn"),  # already qualified → unchanged
    ],
)
def test_fgac_policy_config_qualifies_partial_function_name(
    policy_type, given, expected
):
    """A partially-qualified function is completed from the policy's own
    catalog/schema; a fully-qualified name is preserved."""
    data = _mask_or_filter_policy_catalog(policy_type, function=given)
    config = ResourcesConfig.model_validate(data)

    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.function == expected


def test_fgac_policy_config_qualifies_schema_dotted_function_at_catalog_level():
    """A catalog-level policy with a 'schema.fn' function qualifies against its catalog."""
    config = ResourcesConfig.model_validate(_catalog_level_fgac_policy("s.fn"))

    assert config.catalogs["cat"].policies[0].function == "cat.s.fn"


def test_fgac_policy_config_qualifies_bare_function_at_catalog_level_to_default_schema():
    """A catalog-level policy has no schema to prepend, so a bare function name
    falls back to the catalog's 'default' schema."""
    config = ResourcesConfig.model_validate(_catalog_level_fgac_policy("fn"))

    assert config.catalogs["cat"].policies[0].function == "cat.default.fn"


def test_mask_policy_config_accepts_single_column_via_column_alias():
    """A MaskPolicyConfig given a singular 'column' dict is normalised to columns=[<dict>]."""
    data = _mask_or_filter_policy_catalog("mask")
    policy = data["catalogs"]["cat"]["schemas"][0]["tables"][0]["policies"][0]
    policy.pop("columns")
    policy["column"] = {"alias": "email", "has_tags": {"pii": "email"}}

    config = ResourcesConfig.model_validate(data)

    resolved = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert len(resolved.columns) == 1
    assert resolved.columns[0].alias == "email"
    assert resolved.columns[0].has_tags == {"pii": "email"}


def test_filter_policy_config_accepts_single_column_via_column_alias():
    """A FilterPolicyConfig given a singular 'column' dict is normalised to columns=[<dict>]."""
    data = _mask_or_filter_policy_catalog("filter")
    policy = data["catalogs"]["cat"]["schemas"][0]["tables"][0]["policies"][0]
    policy.pop("columns")
    policy["column"] = {"alias": "region", "has_tags": {"geo": "eu"}}

    config = ResourcesConfig.model_validate(data)

    resolved = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert len(resolved.columns) == 1
    assert resolved.columns[0].alias == "region"
    assert resolved.columns[0].has_tags == {"geo": "eu"}


@pytest.mark.parametrize("bad_value", ["email", ["email"], 42, None])
def test_fgac_policy_config_rejects_column_when_not_a_dict(bad_value):
    """If 'column' is supplied but is not a mapping, a validation error is raised."""
    data = _mask_or_filter_policy_catalog("mask")
    policy = data["catalogs"]["cat"]["schemas"][0]["tables"][0]["policies"][0]
    policy.pop("columns")
    policy["column"] = bad_value

    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(data)


def test_fgac_policy_config_rejects_both_column_and_columns_provided():
    """Supplying both 'column' and 'columns' on the same policy raises a validation error."""
    data = _mask_or_filter_policy_catalog("mask")
    policy = data["catalogs"]["cat"]["schemas"][0]["tables"][0]["policies"][0]
    policy["column"] = {"alias": "email", "has_tags": {"pii": "email"}}
    # 'columns' is already set by the helper

    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(data)


def test_fgac_policy_config_omits_column_attribute_after_normalisation():
    """After parsing, the resulting model exposes only 'columns' — no leftover 'column' attribute."""
    data = _mask_or_filter_policy_catalog("mask")
    policy = data["catalogs"]["cat"]["schemas"][0]["tables"][0]["policies"][0]
    policy.pop("columns")
    policy["column"] = {"alias": "email", "has_tags": {"pii": "email"}}

    config = ResourcesConfig.model_validate(data)

    resolved = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert not hasattr(resolved, "column")
    assert hasattr(resolved, "columns")


def test_mask_policy_config_accepts_none_except():
    """A MaskPolicyConfig with 'except' explicitly set to None parses successfully
    with exceptions=None."""
    data = _mask_or_filter_policy_catalog("mask")
    data["catalogs"]["cat"]["schemas"][0]["tables"][0]["policies"][0]["except"] = None
    config = ResourcesConfig.model_validate(data)

    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.exceptions is None


def test_mask_policy_config_allows_missing_except():
    """A MaskPolicyConfig without an 'except' key parses successfully with
    exceptions=None — 'except' is optional, not required."""
    data = _mask_or_filter_policy_catalog("mask")
    data["catalogs"]["cat"]["schemas"][0]["tables"][0]["policies"][0].pop("except")
    config = ResourcesConfig.model_validate(data)

    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.exceptions is None


# ---------------------------------------------------------------------------
# DomainConfig
# ---------------------------------------------------------------------------


def test_domain_config_parses_governed_tag_reference():
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {},
            "domains": {
                "finance-domain": {"governed_tag": "finance"},
            },
        }
    )

    assert config.domains is not None
    assert config.domains["finance-domain"].governed_tag == "finance"


def test_domain_config_parses_all_metadata_attributes():
    """A domain with all metadata attributes (description, subtitle, draft, icon)
    parses successfully and each field is accessible."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {},
            "domains": {
                "finance-domain": {
                    "governed_tag": "finance",
                    "description": "Curated finance datasets for the analytics org.",
                    "subtitle": "Financial data assets",
                    "draft": True,
                    "icon": {"name": "BANK", "color": "#1B5E20"},
                }
            },
        }
    )

    assert config.domains is not None
    domain = config.domains["finance-domain"]
    assert domain.governed_tag == "finance"
    assert domain.description == "Curated finance datasets for the analytics org."
    assert domain.subtitle == "Financial data assets"
    assert domain.draft is True
    assert domain.icon is not None
    assert domain.icon.name == "BANK"
    assert domain.icon.color == "#1B5E20"


def test_domain_config_parses_business_and_technical_owners():
    """A domain declares business_owners/technical_owners as principal-name lists."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {},
            "domains": {
                "finance-domain": {
                    "governed_tag": "finance",
                    "business_owners": ["finance-stewards", "alice@co"],
                    "technical_owners": ["data-eng"],
                }
            },
        }
    )

    domain = config.domains["finance-domain"]
    assert domain.business_owners == ["finance-stewards", "alice@co"]
    assert domain.technical_owners == ["data-eng"]


def test_domain_config_leaves_owners_none_when_omitted():
    """Omitting owner fields leaves them None (unmanaged); an empty list is kept."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {},
            "domains": {
                "no-owners": {"governed_tag": "finance"},
                "cleared-owners": {
                    "governed_tag": "marketing",
                    "business_owners": [],
                },
            },
        }
    )

    assert config.domains["no-owners"].business_owners is None
    assert config.domains["no-owners"].technical_owners is None
    assert config.domains["cleared-owners"].business_owners == []


def test_domain_config_rejects_invalid_icon_name():
    """A domain with an invalid icon name raises ValidationError."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {},
                "domains": {
                    "finance-domain": {
                        "governed_tag": "finance",
                        "icon": {"name": "NOT_A_REAL_ICON"},
                    }
                },
            }
        )


def test_domain_config_rejects_invalid_icon_color():
    """A domain with an invalid icon color (non-hex format) raises ValidationError."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {},
                "domains": {
                    "finance-domain": {
                        "governed_tag": "finance",
                        "icon": {"name": "BANK", "color": "red"},
                    }
                },
            }
        )


def test_domain_config_rejects_subtitle_exceeding_max_length():
    """A domain with a subtitle exceeding 280 characters raises ValidationError."""
    long_subtitle = "x" * 281
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {},
                "domains": {
                    "finance-domain": {
                        "governed_tag": "finance",
                        "subtitle": long_subtitle,
                    }
                },
            }
        )


def test_domain_config_rejects_blank_description():
    """A domain with a blank (whitespace-only) description raises ValidationError."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {},
                "domains": {
                    "finance-domain": {
                        "governed_tag": "finance",
                        "description": "   ",
                    }
                },
            }
        )


def test_domain_config_rejects_unknown_attribute():
    """A domain with a misspelled attribute (unknown key) raises ValidationError."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            {
                "catalogs": {},
                "domains": {
                    "finance-domain": {
                        "governed_tag": "finance",
                        "descriptio": "typo in key",
                    }
                },
            }
        )


# ---------------------------------------------------------------------------
# GovernedTagConfig
# ---------------------------------------------------------------------------


def test_resources_config_parses_governed_tags():
    """A ResourcesConfig with a governed_tags block parses each entry into a GovernedTagConfig."""
    data = {
        "catalogs": {"cat": {"name": "cat"}},
        "governed_tags": {
            "pii": {
                "name": "pii",
                "description": "Personally identifiable information",
                "allowed_values": ["name", "email", "phone"],
            }
        },
    }
    config = ResourcesConfig.model_validate(data)

    assert config.governed_tags is not None
    gt = config.governed_tags["pii"]
    assert gt.name == "pii"
    assert gt.description == "Personally identifiable information"
    assert gt.allowed_values == ["name", "email", "phone"]


def test_governed_tag_config_accepts_comment_as_alias_for_description():
    """`comment` is accepted on input as a backward-compatible alias of `description`."""
    data = {
        "catalogs": {"cat": {"name": "cat"}},
        "governed_tags": {
            "pii": {
                "name": "pii",
                "comment": "Legacy field name",
                "allowed_values": ["name"],
            }
        },
    }
    config = ResourcesConfig.model_validate(data)

    assert config.governed_tags["pii"].description == "Legacy field name"


def test_governed_tag_config_rejects_allowed_values_on_system_tag():
    """A system-defined governed tag (name contains '.') with non-empty allowed_values
    is rejected — allowed values are managed by Databricks."""
    data = {
        "catalogs": {"cat": {"name": "cat"}},
        "governed_tags": {
            "class.email_address": {
                "allowed_values": ["work", "personal"],
            }
        },
    }
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(data)
    assert "allowed_values" in str(exc_info.value)


def test_governed_tag_config_allows_system_tag_without_allowed_values():
    """A system-defined governed tag with empty allowed_values (managing only its
    assigners / description) validates fine."""
    data = {
        "catalogs": {"cat": {"name": "cat"}},
        "governed_tags": {
            "class.email_address": {
                "assigners": ["data_stewards"],
                "description": "email classification",
            }
        },
    }
    config = ResourcesConfig.model_validate(data)

    assert config.governed_tags["class.email_address"].allowed_values == []
    assert config.governed_tags["class.email_address"].assigners == ["data_stewards"]


def test_governed_tag_config_allows_allowed_values_on_user_tag():
    """A user-defined governed tag (no '.') with allowed_values is unaffected."""
    data = {
        "catalogs": {"cat": {"name": "cat"}},
        "governed_tags": {
            "pii": {"allowed_values": ["name", "email"]},
        },
    }
    config = ResourcesConfig.model_validate(data)

    assert config.governed_tags["pii"].allowed_values == ["name", "email"]


def test_resources_config_injects_governed_tag_name_from_key():
    """When a governed_tags entry has no explicit 'name', the dict key is used."""
    data = {
        "catalogs": {"cat": {"name": "cat"}},
        "governed_tags": {
            "classification": {
                "allowed_values": ["public", "internal"],
            }
        },
    }
    config = ResourcesConfig.model_validate(data)

    assert config.governed_tags["classification"].name == "classification"


def test_resources_config_allows_missing_governed_tags():
    """A config without a governed_tags block is valid; governed_tags defaults to None."""
    data = {"catalogs": {"cat": {"name": "cat"}}}
    config = ResourcesConfig.model_validate(data)

    assert config.governed_tags is None


def test_governed_tag_config_defaults_empty_allowed_values():
    """A governed_tags entry without allowed_values parses with an empty list default."""
    data = {
        "catalogs": {"cat": {"name": "cat"}},
        "governed_tags": {
            "bare": {"name": "bare", "description": "Nothing but a name"},
        },
    }
    config = ResourcesConfig.model_validate(data)

    assert config.governed_tags["bare"].allowed_values == []


def test_governed_tag_config_accepts_assigners():
    """assigners is parsed as a list of principal display names."""
    data = {
        "catalogs": {"cat": {"name": "cat"}},
        "governed_tags": {
            "pii": {
                "name": "pii",
                "allowed_values": ["name"],
                "assigners": ["data_governance_team", "user@company.com"],
            }
        },
    }
    config = ResourcesConfig.model_validate(data)

    gt = config.governed_tags["pii"]
    assert gt.assigners == ["data_governance_team", "user@company.com"]


@pytest.mark.parametrize("value", [True, False])
def test_governed_tag_config_accepts_auto_tagging_enabled(value):
    """A governed tag accepts an explicit auto_tagging_enabled boolean."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {},
            "governed_tags": {"pii": {"name": "pii", "auto_tagging_enabled": value}},
        }
    )

    assert config.governed_tags["pii"].auto_tagging_enabled is value


def test_governed_tag_config_assigners_defaults_to_none():
    """Omitted assigners are None (unmanaged), not an empty list."""
    config = ResourcesConfig.model_validate(
        {"catalogs": {}, "governed_tags": {"pii": {"name": "pii"}}}
    )

    assert config.governed_tags["pii"].assigners is None


def test_governed_tag_config_accepts_empty_assigners():
    """An explicit empty assigners list is kept as [] (remove all)."""
    config = ResourcesConfig.model_validate(
        {"catalogs": {}, "governed_tags": {"pii": {"name": "pii", "assigners": []}}}
    )

    assert config.governed_tags["pii"].assigners == []


# ---------------------------------------------------------------------------
# rfa_destinations validation
# ---------------------------------------------------------------------------


_VALID_RFA_DESTINATIONS = [
    "data-gov@example.com",
    "https://hooks.example.com/incoming/abc123",
    "550e8400-e29b-41d4-a716-446655440000",
]


def test_catalog_config_accepts_rfa_destinations_list():
    """A CatalogConfig with rfa_destinations: [email, url, uuid] validates."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "rfa_destinations": list(_VALID_RFA_DESTINATIONS),
                },
            },
        }
    )
    cat = config.catalogs["my_cat"]
    assert list(cat.rfa_destinations) == list(_VALID_RFA_DESTINATIONS)


def test_schema_config_accepts_rfa_destinations_list():
    """A SchemaConfig with rfa_destinations: [email, url, uuid] validates."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "schemas": [
                        {
                            "name": "sales",
                            "rfa_destinations": list(_VALID_RFA_DESTINATIONS),
                        },
                    ],
                },
            },
        }
    )
    schema = config.catalogs["my_cat"].schemas[0]
    assert list(schema.rfa_destinations) == list(_VALID_RFA_DESTINATIONS)


def test_table_config_accepts_rfa_destinations_list():
    """A TableConfig with rfa_destinations: [email, url, uuid] validates."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "schemas": [
                        {
                            "name": "sales",
                            "tables": [
                                {
                                    "name": "orders",
                                    "rfa_destinations": list(_VALID_RFA_DESTINATIONS),
                                },
                            ],
                        },
                    ],
                },
            },
        }
    )
    table = config.catalogs["my_cat"].schemas[0].tables[0]
    assert list(table.rfa_destinations) == list(_VALID_RFA_DESTINATIONS)


def test_volume_config_accepts_rfa_destinations_list():
    """A VolumeConfig with rfa_destinations: [email, url, uuid] validates."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {
                    "schemas": [
                        {
                            "name": "landing",
                            "volumes": [
                                {
                                    "name": "raw",
                                    "rfa_destinations": list(_VALID_RFA_DESTINATIONS),
                                },
                            ],
                        },
                    ],
                },
            },
        }
    )
    volume = config.catalogs["my_cat"].schemas[0].volumes[0]
    assert list(volume.rfa_destinations) == list(_VALID_RFA_DESTINATIONS)


def test_function_config_accepts_rfa_destinations_list():
    """A FunctionConfig with rfa_destinations: [email, url, uuid] validates."""
    function = FunctionConfig.model_validate(
        {
            "name": "mask_pii_email",
            "owner": None,
            "catalog_name": "my_catalog",
            "schema_name": "shared",
            "parameters": [{"name": "col", "type": "STRING"}],
            "return": "CASE WHEN is_member('admins') THEN col ELSE '***' END",
            "rfa_destinations": list(_VALID_RFA_DESTINATIONS),
        }
    )
    assert list(function.rfa_destinations) == list(_VALID_RFA_DESTINATIONS)


def test_catalog_config_rejects_unrecognised_rfa_destination():
    """A single unrecognised RFA destination string raises ValidationError; the
    error message mentions the offending value."""
    bogus = "not-a-real-destination"
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_cat": {
                        "rfa_destinations": [bogus],
                    },
                },
            }
        )
    assert bogus in str(exc_info.value)


def test_catalog_config_lists_every_offender_when_multiple_invalid():
    """Two unrecognised RFA destinations surface together in a single
    ValidationError that names both offenders."""
    bogus_one = "garbage-one"
    bogus_two = "garbage-two"
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_cat": {
                        "rfa_destinations": [
                            "valid@example.com",
                            bogus_one,
                            bogus_two,
                        ],
                    },
                },
            }
        )
    rendered = str(exc_info.value)
    assert bogus_one in rendered
    assert bogus_two in rendered


def test_catalog_config_rfa_destinations_defaults_to_none():
    """When 'rfa_destinations' is omitted, the model attribute defaults to None."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "my_cat": {},
            },
        }
    )
    assert config.catalogs["my_cat"].rfa_destinations is None


def test_column_config_rejects_rfa_destinations_entirely():
    """Any rfa_destinations value on a ColumnConfig — even a syntactically
    valid one — raises ValidationError with a message that mentions
    rfa_destinations / not being supported on columns."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "my_cat": {
                        "schemas": [
                            {
                                "name": "sales",
                                "tables": [
                                    {
                                        "name": "orders",
                                        "columns": [
                                            {
                                                "name": "email",
                                                "rfa_destinations": [
                                                    "data-gov@example.com"
                                                ],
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
    rendered = str(exc_info.value).lower()
    assert "rfa_destinations" in rendered or "not supported on columns" in rendered


# ---------------------------------------------------------------------------
# Securable name '__' prefix rejection (reserved for hidden system securables)
# ---------------------------------------------------------------------------


def test_resources_config_rejects_catalog_name_with_double_underscore():
    """A catalog whose name starts with '__' is rejected."""
    with pytest.raises(ValidationError, match="__"):
        ResourcesConfig.model_validate({"catalogs": {"__hidden": {}}})


def test_resources_config_rejects_schema_name_with_double_underscore():
    """A schema whose name starts with '__' is rejected."""
    with pytest.raises(ValidationError, match="__"):
        ResourcesConfig.model_validate(
            {"catalogs": {"cat": {"schemas": [{"name": "__hidden"}]}}}
        )


def test_resources_config_rejects_table_name_with_double_underscore():
    """A table whose name starts with '__' is rejected."""
    with pytest.raises(ValidationError, match="__"):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "cat": {"schemas": [{"name": "s", "tables": [{"name": "__t"}]}]}
                }
            }
        )


def test_resources_config_rejects_volume_name_with_double_underscore():
    """A volume whose name starts with '__' is rejected."""
    with pytest.raises(ValidationError, match="__"):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "cat": {"schemas": [{"name": "s", "volumes": [{"name": "__v"}]}]}
                }
            }
        )


def test_resources_config_rejects_function_name_with_double_underscore():
    """A function whose name starts with '__' is rejected."""
    with pytest.raises(ValidationError, match="__"):
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "cat": {
                        "schemas": [
                            {
                                "name": "s",
                                "functions": [{"name": "__fn", "return": "1"}],
                            }
                        ]
                    }
                }
            }
        )


def test_resources_config_allows_column_name_with_double_underscore():
    """Columns are exempt from the '__' securable-name restriction."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "schemas": [
                        {
                            "name": "s",
                            "tables": [{"name": "t", "columns": [{"name": "__c"}]}],
                        }
                    ]
                }
            }
        }
    )
    assert config.catalogs["cat"].schemas[0].tables[0].columns[0].name == "__c"


def test_resources_config_allows_single_underscore_securable_name():
    """A single leading underscore is allowed — only '__' is reserved."""
    config = ResourcesConfig.model_validate(
        {"catalogs": {"cat": {"schemas": [{"name": "_staging"}]}}}
    )
    assert config.catalogs["cat"].schemas[0].name == "_staging"


# ---------------------------------------------------------------------------
# Policy 'for' (for_securable_type)
# ---------------------------------------------------------------------------


def _grant_policy_in_catalog(policy: dict) -> dict:
    """Wrap a single grant policy dict in a minimal catalog-attached config."""
    return {"catalogs": {"cat": {"name": "cat", "policies": [policy]}}}


def test_policy_config_normalises_for_securable_type_case():
    """'for' accepts any case and resolves to the canonical SecurableType."""
    config = ResourcesConfig.model_validate(
        _grant_policy_in_catalog(
            {
                "name": "g",
                "type": "grant",
                "privileges": ["use_schema"],
                "to": ["analysts"],
                "for": "Schema",
            }
        )
    )
    assert config.catalogs["cat"].policies[0].for_securable_type == SecurableType.SCHEMA


@pytest.mark.parametrize(
    "plural,expected",
    [
        ("tables", SecurableType.TABLE),
        ("schemas", SecurableType.SCHEMA),
        ("catalogs", SecurableType.CATALOG),
        ("volumes", SecurableType.VOLUME),
    ],
)
def test_policy_config_normalises_for_securable_type_plural(plural, expected):
    """'for' accepts trailing-'s' plurals and resolves them to the singular type.

    Uses 'manage' as the privilege since it is valid for every securable type."""
    config = ResourcesConfig.model_validate(
        _grant_policy_in_catalog(
            {
                "name": "g",
                "type": "grant",
                "privileges": ["manage"],
                "to": ["analysts"],
                "for": plural,
            }
        )
    )
    assert config.catalogs["cat"].policies[0].for_securable_type == expected


def test_grant_policy_config_allows_all_privileges_when_for_omitted():
    """With 'for' omitted, any privilege list is accepted (no type constraint)."""
    config = ResourcesConfig.model_validate(
        _grant_policy_in_catalog(
            {
                "name": "g",
                "type": "grant",
                "privileges": ["select", "read_volume", "use_catalog"],
                "to": ["analysts"],
            }
        )
    )
    assert config.catalogs["cat"].policies[0].for_securable_type is None


def test_grant_policy_config_accepts_privileges_matching_for_securable_type():
    """Privileges applicable to the 'for' type validate successfully."""
    config = ResourcesConfig.model_validate(
        _grant_policy_in_catalog(
            {
                "name": "g",
                "type": "grant",
                "privileges": ["read_volume", "write_volume"],
                "to": ["analysts"],
                "for": "volume",
            }
        )
    )
    assert config.catalogs["cat"].policies[0].for_securable_type == SecurableType.VOLUME


@pytest.mark.parametrize(
    "for_type",
    ["catalog", "schema", "table", "volume"],
)
def test_grant_policy_config_accepts_read_metadata_for_every_securable_type(for_type):
    """READ METADATA applies to every securable type the engine governs, so a
    grant policy listing it validates regardless of the 'for' type."""
    config = ResourcesConfig.model_validate(
        _grant_policy_in_catalog(
            {
                "name": "g",
                "type": "grant",
                "privileges": ["read_metadata"],
                "to": ["data_stewards"],
                "for": for_type,
            }
        )
    )
    assert config.catalogs["cat"].policies[0].privileges == [
        PrivilegeType.READ_METADATA
    ]


def test_grant_policy_config_rejects_privileges_mismatching_for_securable_type():
    """A privilege not applicable to the 'for' type raises a validation error."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            _grant_policy_in_catalog(
                {
                    "name": "g",
                    "type": "grant",
                    "privileges": ["select"],
                    "to": ["analysts"],
                    "for": "volume",
                }
            )
        )
    assert "volume" in str(exc_info.value).lower()


def test_grant_policy_config_accepts_abstraction_with_partial_overlap():
    """An abstraction validates when at least one expanded privilege applies
    (read -> read_volume is applicable to volume)."""
    config = ResourcesConfig.model_validate(
        _grant_policy_in_catalog(
            {
                "name": "g",
                "type": "grant",
                "privileges": ["read"],
                "to": ["analysts"],
                "for": "volume",
            }
        )
    )
    assert config.catalogs["cat"].policies[0].for_securable_type == SecurableType.VOLUME


def test_grant_policy_config_rejects_abstraction_with_no_overlap():
    """An abstraction fails when none of its expanded privileges apply
    (use -> use_catalog/use_schema, neither applicable to table)."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            _grant_policy_in_catalog(
                {
                    "name": "g",
                    "type": "grant",
                    "privileges": ["use"],
                    "to": ["analysts"],
                    "for": "table",
                }
            )
        )


def test_grant_policy_config_rejects_unsupported_for_securable_type():
    """A securable type with no grantable privileges (e.g. function) is rejected
    cleanly rather than crashing."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            _grant_policy_in_catalog(
                {
                    "name": "g",
                    "type": "grant",
                    "privileges": ["execute"],
                    "to": ["analysts"],
                    "for": "function",
                }
            )
        )


def test_mask_policy_config_accepts_for_table_aliases():
    """A mask policy accepts 'for' written as a case-variant or plural of table."""
    for value in ("Table", "tables", "TABLE"):
        config = ResourcesConfig.model_validate(
            _fgac_policy_in_table(
                {
                    "name": "p",
                    "type": "mask",
                    "function": "cat.s.fn",
                    "columns": [{"alias": "c", "has_tags": {"pii": "email"}}],
                    "for": value,
                }
            )
        )
        policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
        assert policy.for_securable_type == SecurableType.TABLE


def test_mask_policy_config_rejects_non_table_for():
    """A mask policy may only target TABLE; any other 'for' is rejected."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            _fgac_policy_in_table(
                {
                    "name": "p",
                    "type": "mask",
                    "function": "cat.s.fn",
                    "columns": [{"alias": "c", "has_tags": {"pii": "email"}}],
                    "for": "schema",
                }
            )
        )


def test_fgac_policy_config_allows_null_for():
    """An explicit 'for: null' is accepted on an FGAC policy (coalesced to TABLE
    downstream by the compiler)."""
    config = ResourcesConfig.model_validate(
        _fgac_policy_in_table(
            {
                "name": "p",
                "type": "mask",
                "function": "cat.s.fn",
                "columns": [{"alias": "c", "has_tags": {"pii": "email"}}],
                "for": None,
            }
        )
    )
    assert (
        config.catalogs["cat"].schemas[0].tables[0].policies[0].for_securable_type
        is None
    )


# ---------------------------------------------------------------------------
# extra="forbid" — unknown keys are rejected (BaseConfig)
# ---------------------------------------------------------------------------


def test_unknown_key_on_catalog_is_rejected():
    """An unknown top-level key on a catalog is a hard error, not silently dropped."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {"catalogs": {"c": {"name": "c", "owener": "someone"}}}
        )
    assert any("owener" in str(e["loc"]) for e in exc_info.value.errors())


def test_unknown_key_on_schema_is_rejected():
    """An unknown key on a nested schema is rejected."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "c": {
                        "name": "c",
                        "schemas": [
                            {"name": "s", "unexpected": 1},
                        ],
                    }
                }
            }
        )
    assert any("unexpected" in str(e["loc"]) for e in exc_info.value.errors())


def test_unknown_key_on_function_is_rejected():
    """An unknown key on a function is rejected (alias `return` is still fine)."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "c": {
                        "name": "c",
                        "schemas": [
                            {
                                "name": "s",
                                "functions": [
                                    {"name": "f", "return": "1", "typpo": "x"},
                                ],
                            },
                        ],
                    }
                }
            }
        )
    assert any("typpo" in str(e["loc"]) for e in exc_info.value.errors())


def test_unknown_key_on_grant_policy_is_rejected():
    """`tags` is not a policy field (policies match via has_tags) — it must be rejected."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "c": {
                        "name": "c",
                        "policies": [
                            {
                                "name": "g",
                                "type": "grant",
                                "privileges": ["select"],
                                "to": ["team"],
                                "tags": {"env": "prod"},
                            },
                        ],
                    }
                }
            }
        )
    assert any("tags" in str(e["loc"]) for e in exc_info.value.errors())


def test_unknown_key_on_governed_tag_is_rejected():
    """An unknown key on a governed tag is rejected."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {"catalogs": {}, "governed_tags": {"t": {"name": "t", "bogus": 1}}}
        )
    assert any("bogus" in str(e["loc"]) for e in exc_info.value.errors())


def test_unknown_key_on_group_is_rejected():
    """An unknown key on a group is rejected."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {"catalogs": {}, "groups": {"g": {"name": "g", "bogus": 1}}}
        )
    assert any("bogus" in str(e["loc"]) for e in exc_info.value.errors())


def test_alias_spellings_still_validate_under_forbid():
    """The documented aliases (`return`, `for`, `except`) are known keys, not extras."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "c": {
                    "name": "c",
                    "schemas": [
                        {
                            "name": "s",
                            "functions": [
                                {
                                    "name": "fn",
                                    "return": "1",
                                    "parameters": [{"name": "p", "type": "string"}],
                                },
                            ],
                            "tables": [
                                {
                                    "name": "t",
                                    "policies": [
                                        {
                                            "name": "m",
                                            "type": "mask",
                                            "function": "c.s.fn",
                                            "columns": [
                                                {
                                                    "alias": "col",
                                                    "has_tags": {"pii": "email"},
                                                }
                                            ],
                                            "for": "table",
                                            "except": ["svc"],
                                        },
                                    ],
                                },
                            ],
                        },
                    ],
                }
            }
        }
    )
    fn = config.catalogs["c"].schemas[0].functions[0]
    assert fn.definition == "1"
    policy = config.catalogs["c"].schemas[0].tables[0].policies[0]
    assert policy.for_securable_type == SecurableType.TABLE
    assert policy.exceptions == ["svc"]


# ---------------------------------------------------------------------------
# referenced_tag_keys()
# ---------------------------------------------------------------------------


def test_grant_policy_config_referenced_tag_keys_combines_has_tags_and_has_any_of_tags():
    """A grant policy's referenced_tag_keys combines keys from both has_tags and
    has_any_of_tags."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g1",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                            "has_tags": {"domain": "analytics"},
                            "has_any_of_tags": {"zone": "landing", "tier": "staging"},
                        }
                    ],
                }
            }
        }
    )
    policy = config.catalogs["cat"].policies[0]
    assert policy.referenced_tag_keys() == {"domain", "zone", "tier"}


def test_grant_policy_config_referenced_tag_keys_empty_when_no_tags():
    """A grant policy with no tag conditions references no tags."""
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "cat": {
                    "policies": [
                        {
                            "name": "g1",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["team"],
                        }
                    ],
                }
            }
        }
    )
    policy = config.catalogs["cat"].policies[0]
    assert policy.referenced_tag_keys() == frozenset()


def test_mask_policy_config_referenced_tag_keys_includes_has_none_of_tags():
    """A mask policy's referenced_tag_keys includes keys from has_none_of_tags
    (which grant policies don't support)."""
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
                                    "policies": [
                                        {
                                            "name": "p",
                                            "type": "mask",
                                            "function": "cat.s.fn",
                                            "has_tags": {"pii": "true"},
                                            "has_none_of_tags": {"geo": "us"},
                                            "columns": [
                                                {
                                                    "alias": "c",
                                                    "has_tags": {"pii": "email"},
                                                }
                                            ],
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
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    # Should include 'pii' and 'geo' from policy level, 'pii' from column
    assert policy.referenced_tag_keys() == {"pii", "geo"}


def test_mask_policy_config_referenced_tag_keys_from_alias_columns():
    """A mask policy's referenced_tag_keys includes tag keys from alias columns."""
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
                                    "policies": [
                                        {
                                            "name": "p",
                                            "type": "mask",
                                            "function": "cat.s.fn",
                                            "columns": [
                                                {
                                                    "alias": "c",
                                                    "has_tags": {
                                                        "pii": "email",
                                                        "classification": "high",
                                                    },
                                                }
                                            ],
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
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.referenced_tag_keys() == {"pii", "classification"}


def test_mask_policy_config_referenced_tag_keys_from_expression_columns():
    """A mask policy's referenced_tag_keys includes the tag name from expression
    columns (tag-introspection expressions)."""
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
                                    "policies": [
                                        {
                                            "name": "p",
                                            "type": "mask",
                                            "function": "cat.s.fn",
                                            "columns": [
                                                {
                                                    "alias": "email",
                                                    "has_tags": {"pii": "email"},
                                                },
                                                {
                                                    "expression": "get_tag_value",
                                                    "arguments": {
                                                        "tag": "access_level"
                                                    },
                                                },
                                            ],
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
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.referenced_tag_keys() == {"pii", "access_level"}


def test_mask_policy_config_referenced_tag_keys_from_column_tag_value_extraction():
    """A mask policy's referenced_tag_keys includes the tag from column
    tag-value-extraction expressions (get_column_tag_value)."""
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
                                    "policies": [
                                        {
                                            "name": "p",
                                            "type": "mask",
                                            "function": "cat.s.fn",
                                            "columns": [
                                                {
                                                    "alias": "email",
                                                    "has_tags": {"pii": "email"},
                                                },
                                                {
                                                    "expression": "get_column_tag_value",
                                                    "arguments": {
                                                        "alias": "email",
                                                        "tag": "format",
                                                    },
                                                },
                                            ],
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
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.referenced_tag_keys() == {"pii", "format"}


def test_mask_policy_config_referenced_tag_keys_constant_column_ignored():
    """A mask policy's referenced_tag_keys excludes constant columns (which
    reference no tags)."""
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
                                    "policies": [
                                        {
                                            "name": "p",
                                            "type": "mask",
                                            "function": "cat.s.fn",
                                            "columns": [
                                                {
                                                    "alias": "email",
                                                    "has_tags": {"pii": "email"},
                                                },
                                                {"constant": "***"},
                                            ],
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
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.referenced_tag_keys() == {"pii"}


def test_mask_policy_config_referenced_tag_keys_identity_attribute_tag_matches():
    """A mask policy's referenced_tag_keys includes the VALUES (not keys) of
    identity-attribute tag-match maps."""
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
                                    "policies": [
                                        {
                                            "name": "p",
                                            "type": "mask",
                                            "function": "cat.s.fn",
                                            "has_identity_attribute_tag_matches": {
                                                "department": "dept_level",
                                                "role": "role_classification",
                                            },
                                            "columns": [
                                                {
                                                    "alias": "c",
                                                    "has_tags": {"pii": "email"},
                                                }
                                            ],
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
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    # Identity attribute keys are 'department', 'role', but we want the tag values
    assert policy.referenced_tag_keys() == {
        "pii",
        "dept_level",
        "role_classification",
    }


def test_filter_policy_config_referenced_tag_keys():
    """A filter policy's referenced_tag_keys works like mask (including
    has_none_of_tags and identity attributes)."""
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
                                    "policies": [
                                        {
                                            "name": "p",
                                            "type": "filter",
                                            "function": "cat.s.fn",
                                            "has_tags": {"classification": "sensitive"},
                                            "has_none_of_tags": {"public": "true"},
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
    policy = config.catalogs["cat"].schemas[0].tables[0].policies[0]
    assert policy.referenced_tag_keys() == {"classification", "public"}


# ---------------------------------------------------------------------------
# file_path
# ---------------------------------------------------------------------------


def test_catalog_config_pushes_file_path_down_to_all_descendants():
    """A catalog with file_path set pushes it down to all descendants that do not
    have their own file_path: schema → table → column; schema → volume;
    schema → function with parameter; table-level mask policy with alias column;
    catalog-level grant policy."""
    from pathlib import Path

    file_path = Path("defs/c.yaml")

    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "c": {
                    "name": "c",
                    "file_path": file_path,
                    "schemas": [
                        {
                            "name": "s",
                            "tables": [
                                {
                                    "name": "t",
                                    "columns": [{"name": "col1"}],
                                    "policies": [
                                        {
                                            "name": "mask_policy",
                                            "type": "mask",
                                            "function": "c.s.fn",
                                            "columns": [
                                                {
                                                    "alias": "col1",
                                                    "has_tags": {"pii": "email"},
                                                }
                                            ],
                                        }
                                    ],
                                }
                            ],
                            "volumes": [{"name": "vol1"}],
                            "functions": [
                                {
                                    "name": "fn",
                                    "return": "STRING",
                                    "parameters": [{"name": "p1", "type": "STRING"}],
                                }
                            ],
                        }
                    ],
                    "policies": [
                        {
                            "name": "grant_policy",
                            "type": "grant",
                            "privileges": ["select"],
                            "to": ["analysts"],
                        }
                    ],
                }
            }
        }
    )

    # Verify catalog has the file_path
    catalog = config.catalogs["c"]
    assert catalog.file_path == file_path

    # Verify schema inherits file_path
    schema = catalog.schemas[0]
    assert schema.file_path == file_path

    # Verify table inherits file_path
    table = schema.tables[0]
    assert table.file_path == file_path

    # Verify column inherits file_path
    column = table.columns[0]
    assert column.file_path == file_path

    # Verify volume inherits file_path
    volume = schema.volumes[0]
    assert volume.file_path == file_path

    # Verify function inherits file_path
    function = schema.functions[0]
    assert function.file_path == file_path

    # Verify function parameter inherits file_path
    parameter = function.parameters[0]
    assert parameter.file_path == file_path

    # Verify table-level mask policy inherits file_path
    table_policy = table.policies[0]
    assert table_policy.file_path == file_path

    # Verify mask policy column inherits file_path
    policy_column = table_policy.columns[0]
    assert policy_column.file_path == file_path

    # Verify catalog-level grant policy inherits file_path
    catalog_policy = catalog.policies[0]
    assert catalog_policy.file_path == file_path


def test_schema_config_child_keeps_own_file_path_when_set():
    """A child that has its own file_path keeps it instead of inheriting from parent.

    When a catalog with file_path=A has a schema with file_path=B, and the schema
    has a table without its own file_path, the schema keeps B and the table inherits B.
    """
    from pathlib import Path

    catalog_file_path = Path("a.yaml")
    schema_file_path = Path("b.yaml")

    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "c": {
                    "name": "c",
                    "file_path": catalog_file_path,
                    "schemas": [
                        {
                            "name": "s",
                            "file_path": schema_file_path,
                            "tables": [{"name": "t"}],
                        }
                    ],
                }
            }
        }
    )

    catalog = config.catalogs["c"]
    schema = catalog.schemas[0]
    table = schema.tables[0]

    assert catalog.file_path == catalog_file_path
    assert schema.file_path == schema_file_path
    assert table.file_path == schema_file_path


def test_mask_policy_config_pushes_file_path_to_singular_column():
    """A mask policy using singular 'column' shorthand pushes file_path to the column.

    When a mask policy with file_path uses the singular 'column' dict form instead of
    'columns' list, the column entry inherits the policy's file_path.
    """
    from pathlib import Path

    file_path = Path("policies.yaml")

    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "c": {
                    "schemas": [
                        {
                            "name": "s",
                            "tables": [
                                {
                                    "name": "t",
                                    "policies": [
                                        {
                                            "name": "mask_policy",
                                            "type": "mask",
                                            "function": "c.s.fn",
                                            "file_path": file_path,
                                            "column": {
                                                "alias": "x",
                                                "has_tags": {"pii": "email"},
                                            },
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

    policy = config.catalogs["c"].schemas[0].tables[0].policies[0]
    assert policy.file_path == file_path
    assert len(policy.columns) == 1
    assert policy.columns[0].file_path == file_path


def test_domain_config_pushes_file_path_to_icon():
    """A DomainConfig with an icon and file_path pushes it to the icon child.

    When a domain config declares both an icon and file_path, the icon inherits
    the domain's file_path.
    """
    from pathlib import Path

    file_path = Path("domains.yaml")

    config = ResourcesConfig.model_validate(
        {
            "catalogs": {"c": {}},
            "governed_tags": {"tag1": {"name": "tag1"}},
            "domains": {
                "d": {
                    "governed_tag": "tag1",
                    "file_path": file_path,
                    "icon": {"name": "BANK", "color": "#1B5E20"},
                }
            },
        }
    )

    domain = config.domains["d"]
    assert domain.file_path == file_path
    assert domain.icon is not None
    assert domain.icon.file_path == file_path


def test_base_config_rejects_string_file_path_from_yaml():
    """A plain string value for file_path is rejected as a ValidationError.

    The Strict() validator ensures file_path must be a Path object, never a string
    (which YAML would produce from a user-written `file_path:` key). This forces
    the engine to stamp file_path, not the user.
    """
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "c": {
                        "name": "c",
                        "file_path": "defs/c.yaml",
                    }
                }
            }
        )

    errors = exc_info.value.errors()
    assert any("file_path" in str(e["loc"]) for e in errors)


def test_base_config_rejects_explicit_null_file_path():
    """A nested config with explicit file_path=None is rejected as a ValidationError.

    A catalog stamped with file_path can have child schemas/tables, but a child
    that explicitly sets file_path: None (YAML ~) is rejected — only omission or
    a Path value are allowed.
    """
    from pathlib import Path

    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            {
                "catalogs": {
                    "c": {
                        "name": "c",
                        "file_path": Path("a.yaml"),
                        "schemas": [
                            {
                                "name": "s",
                                "file_path": None,
                            }
                        ],
                    }
                }
            }
        )

    errors = exc_info.value.errors()
    assert any("file_path" in str(e["loc"]) for e in errors)


def test_catalog_config_drops_file_path_stamp_from_tag_maps():
    """A Path-valued file_path key in plain dict fields (tags, has_tags) is dropped.

    When a shared $ref fragment or resolver stamps file_path into a plain dict field
    like tags (which is dict[str, str], not a config model), that Path value leaks
    into the input data. The model must drop it during validation, retaining only
    true user tags.
    """
    from pathlib import Path

    file_path_stamp = Path("defs/tags.yaml")

    # Test 1: file_path stamp in tags dict is dropped
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "c": {
                    "name": "c",
                    "tags": {
                        "owner": "a",
                        "file_path": file_path_stamp,
                    },
                }
            }
        }
    )
    catalog = config.catalogs["c"]
    assert catalog.tags == {"owner": "a"}
    assert "file_path" not in catalog.tags

    # Test 2: file_path stamp in mask policy's has_tags is dropped
    config2 = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "c": {
                    "schemas": [
                        {
                            "name": "s",
                            "tables": [
                                {
                                    "name": "t",
                                    "policies": [
                                        {
                                            "name": "mask_policy",
                                            "type": "mask",
                                            "function": "c.s.fn",
                                            "columns": [
                                                {
                                                    "alias": "col",
                                                    "has_tags": {
                                                        "pii": "email",
                                                        "file_path": file_path_stamp,
                                                    },
                                                }
                                            ],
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
    policy_column = config2.catalogs["c"].schemas[0].tables[0].policies[0].columns[0]
    assert policy_column.has_tags == {"pii": "email"}
    assert "file_path" not in policy_column.has_tags


def test_catalog_config_keeps_user_tag_named_file_path():
    """A user tag literally named 'file_path' with a STRING value is preserved.

    When a user intentionally tags a resource with a tag key named 'file_path' and
    a string value (not a Path object), it should be kept as a normal tag. This
    distinguishes user intent from engine-stamped Path objects.
    """
    config = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "c": {
                    "name": "c",
                    "tags": {
                        "file_path": "some-value",
                        "owner": "data-team",
                    },
                }
            }
        }
    )
    catalog = config.catalogs["c"]
    assert catalog.tags == {"file_path": "some-value", "owner": "data-team"}
    assert catalog.tags["file_path"] == "some-value"


def test_base_config_excludes_file_path_from_dumps_and_repr():
    """The engine-owned file_path attribute is excluded from model_dump() and repr().

    file_path is engine-owned metadata (not user-configured), so a dumped config must
    not include it. This allows re-validating the dump without triggering
    "engine-owned" rejection. The attribute remains readable on the instance itself.
    """
    from pathlib import Path

    # Create a catalog with file_path, including nested schemas
    c = ResourcesConfig.model_validate(
        {
            "catalogs": {
                "c": {
                    "name": "c",
                    "file_path": Path("a.yaml"),
                    "schemas": [{"name": "s"}],
                }
            }
        }
    ).catalogs["c"]

    # Verify file_path is readable on the instance
    assert c.file_path == Path("a.yaml")
    schema = c.schemas[0]
    assert schema.file_path == Path("a.yaml")

    # Verify file_path is excluded from model_dump()
    dumped = c.model_dump()
    assert "file_path" not in dumped
    assert "file_path" not in dumped.get("schemas", [{}])[0]

    # Computed fields (full_name) are excluded too, as they never round-trip under extra="forbid"
    re_validated = type(c).model_validate(
        c.model_dump(mode="json", exclude_computed_fields=True)
    )
    assert re_validated.name == "c"
    assert re_validated.schemas is not None
    assert len(re_validated.schemas) == 1

    # Verify file_path is excluded from repr()
    repr_str = repr(c)
    assert "file_path" not in repr_str


# ---------------------------------------------------------------------------
# FunctionConfig filter rules (match_rules / match_any_of_rules)
# ---------------------------------------------------------------------------


def _filter_fn(parameters=None, **body):
    """Return a FunctionConfig dict with the given parameters and body fields."""
    data = {
        "name": "fn_filter",
        "catalog_name": "cat",
        "schema_name": "sch",
    }
    if parameters is not None:
        data["parameters"] = parameters
    data.update(body)
    return data


_REGION_AMOUNT_PARAMS = [
    {"name": "region", "type": "string"},
    {"name": "amount", "type": "decimal(18,2)"},
]


def _mapping_rule(rls_mapping, **fields):
    """Return an rls_mapping rule dict with optional extra fields."""
    return {"rls_mapping": rls_mapping, **fields}


def _single_param_fn(param_type: str, rule: dict) -> dict:
    """A function with one parameter ``p`` of ``param_type`` and a single match rule."""
    return _filter_fn(
        parameters=[{"name": "p", "type": param_type}],
        match_rules=[rule],
    )


def test_function_config_accepts_match_rules_instead_of_return():
    """A function body may be defined by match_rules alone, with no `return`."""
    fn = FunctionConfig.model_validate(
        _filter_fn(
            parameters=_REGION_AMOUNT_PARAMS,
            match_rules=[
                {
                    "parameter": "region",
                    "rls_mapping": {
                        "AMER": "amer_readers",
                        "EMEA": ["emea_readers", "emea_leads"],
                        "*": "global_readers",
                    },
                }
            ],
        )
    )
    assert fn.definition is None
    assert fn.has_filter_rules is True
    assert len(fn.match_rules) == 1


def test_function_config_accepts_match_any_of_rules_alone():
    """A function body may be defined by match_any_of_rules alone."""
    fn = FunctionConfig.model_validate(
        _filter_fn(
            parameters=_REGION_AMOUNT_PARAMS,
            match_any_of_rules=[
                {"condition": "amount < 10000"},
                {"rls_mapping": {"*": "fraud"}},
            ],
        )
    )
    assert fn.has_filter_rules is True
    assert fn.match_rules is None
    assert len(fn.match_any_of_rules) == 2


def test_function_config_accepts_match_rules_and_match_any_of_rules_combined():
    """match_rules and match_any_of_rules may be combined in one function."""
    fn = FunctionConfig.model_validate(
        _filter_fn(
            parameters=_REGION_AMOUNT_PARAMS,
            match_rules=[
                {
                    "parameter": "region",
                    "rls_mapping": {"AMER": "amer_readers", "*": "global_readers"},
                }
            ],
            match_any_of_rules=[
                {"condition": "amount < 10000"},
                {"rls_mapping": {"*": "fraud"}},
            ],
        )
    )
    assert fn.has_filter_rules is True
    assert len(fn.match_rules) == 1
    assert len(fn.match_any_of_rules) == 2


def test_function_config_has_filter_rules_is_false_when_return_is_set():
    """A `return`-bodied function reports has_filter_rules False."""
    fn = FunctionConfig.model_validate(
        _filter_fn(parameters=[{"name": "c", "type": "string"}], **{"return": "c"})
    )
    assert fn.has_filter_rules is False
    assert fn.definition == "c"


@pytest.mark.parametrize("match_field", ["match_rules", "match_any_of_rules"])
def test_function_config_rejects_return_combined_with_match_rules(match_field):
    """`return` and a match-rules field are mutually exclusive body forms."""
    with pytest.raises(ValidationError, match="return"):
        FunctionConfig.model_validate(
            _filter_fn(
                parameters=[{"name": "c", "type": "string"}],
                **{
                    "return": "true",
                    match_field: [{"condition": "c = 'x'"}],
                },
            )
        )


def test_function_config_rejects_missing_body():
    """A function with neither `return` nor any match-rules field is rejected."""
    with pytest.raises(ValidationError):
        FunctionConfig.model_validate(
            _filter_fn(parameters=[{"name": "c", "type": "string"}])
        )


@pytest.mark.parametrize("match_field", ["match_rules", "match_any_of_rules"])
def test_function_config_rejects_empty_match_rules_list(match_field):
    """An empty match-rules list is rejected rather than treated as no body."""
    with pytest.raises(ValidationError):
        FunctionConfig.model_validate(
            _filter_fn(
                parameters=[{"name": "c", "type": "string"}], **{match_field: []}
            )
        )


@pytest.mark.parametrize(
    "rule",
    [
        {"condition": "c = 'a'", "rls_mapping": {"*": "g"}},
        {},
    ],
    ids=["both", "neither"],
)
def test_function_config_rejects_rule_without_exactly_one_of_condition_or_mapping(
    rule,
):
    """A rule must set exactly one of `condition` / `rls_mapping`."""
    with pytest.raises(ValidationError, match="condition"):
        FunctionConfig.model_validate(
            _filter_fn(parameters=[{"name": "c", "type": "string"}], match_rules=[rule])
        )


def test_function_config_rejects_extra_key_on_condition_rule():
    """A condition rule doesn't accept rls_mapping-only keys such as `operator`."""
    with pytest.raises(ValidationError, match="operator"):
        FunctionConfig.model_validate(
            _filter_fn(
                parameters=[{"name": "c", "type": "string"}],
                match_rules=[{"condition": "c = 'a'", "operator": "="}],
            )
        )


@pytest.mark.parametrize("condition", ["", "   "])
def test_function_config_rejects_blank_condition(condition):
    """A blank or whitespace-only condition is rejected."""
    with pytest.raises(ValidationError, match="condition"):
        FunctionConfig.model_validate(
            _filter_fn(
                parameters=[{"name": "c", "type": "string"}],
                match_rules=[{"condition": condition}],
            )
        )


def test_function_config_rejects_missing_parameter_when_function_has_several():
    """A non-wildcard mapping on a multi-parameter function must name its parameter."""
    with pytest.raises(ValidationError, match="parameter"):
        FunctionConfig.model_validate(
            _filter_fn(
                parameters=_REGION_AMOUNT_PARAMS,
                match_rules=[_mapping_rule({"AMER": "amer_readers"})],
            )
        )


def test_function_config_accepts_wildcard_only_mapping_without_parameter():
    """A wildcard-only mapping needs no parameter, even with several parameters."""
    fn = FunctionConfig.model_validate(
        _filter_fn(
            parameters=_REGION_AMOUNT_PARAMS,
            match_rules=[_mapping_rule({"*": "global_readers"})],
        )
    )
    assert fn.has_filter_rules is True


def test_function_config_defaults_parameter_to_sole_function_parameter():
    """On a single-parameter function, a mapping rule's parameter defaults to it."""
    fn = FunctionConfig.model_validate(
        _filter_fn(
            parameters=[{"name": "region", "type": "string"}],
            match_rules=[_mapping_rule({"AMER": "amer_readers"})],
        )
    )
    assert fn.match_rules[0].parameter == "region"


def test_function_config_rejects_undeclared_rule_parameter():
    """A rule `parameter` must be one of the function's declared parameters."""
    with pytest.raises(ValidationError, match="country"):
        FunctionConfig.model_validate(
            _filter_fn(
                parameters=_REGION_AMOUNT_PARAMS,
                match_rules=[_mapping_rule({"AMER": "g"}, parameter="country")],
            )
        )


def test_function_config_rejects_non_wildcard_mapping_when_function_has_no_parameters():
    """A non-wildcard mapping has nothing to compare against on a parameterless function."""
    with pytest.raises(ValidationError, match="parameter"):
        FunctionConfig.model_validate(
            _filter_fn(match_rules=[_mapping_rule({"AMER": "amer_readers"})])
        )


@pytest.mark.parametrize("operator", ["!=", "IN"])
def test_function_config_rejects_operator_outside_allowlist(operator):
    """Only allowlisted operators may be used on an rls_mapping rule."""
    with pytest.raises(ValidationError, match="operator"):
        FunctionConfig.model_validate(
            _single_param_fn("string", _mapping_rule({"a": "g"}, operator=operator))
        )


@pytest.mark.parametrize(
    ("param_type", "operator", "key"),
    [
        ("int", "<=", 10),
        ("string", "ILIKE", "a%"),
        ("array<string>", "array_contains", "a"),
        ("map<string,int>", "map_contains_key", "a"),
        ("string", "regexp_like", "^a.*"),
    ],
)
def test_function_config_accepts_allowlisted_operator(param_type, operator, key):
    """Allowlisted operators validate on a compatible parameter type."""
    fn = FunctionConfig.model_validate(
        _single_param_fn(param_type, _mapping_rule({key: "g"}, operator=operator))
    )
    assert fn.match_rules[0].operator == operator


def test_function_config_rejects_is_member_identity():
    """`is_member` (workspace-local groups) is not an allowed identity."""
    with pytest.raises(ValidationError, match="is_member"):
        FunctionConfig.model_validate(
            _single_param_fn("string", _mapping_rule({"a": "g"}, identity="is_member"))
        )


def test_function_config_accepts_current_user_identity():
    """`current_user` is an allowed identity."""
    fn = FunctionConfig.model_validate(
        _single_param_fn(
            "string",
            _mapping_rule({"a": "someone@example.com"}, identity="current_user"),
        )
    )
    assert fn.match_rules[0].identity == "current_user"


def test_rls_mapping_rule_config_defaults_identity_to_none():
    """An rls_mapping rule with no `identity` leaves it None, meaning the
    per-principal-type default is applied at resolution time."""
    rule = RlsMappingRuleConfig.model_validate({"rls_mapping": {"a": "group_a"}})
    assert rule.identity is None


def test_rls_mapping_rule_config_accepts_session_user_identity():
    """`session_user` is an allowed identity."""
    rule = RlsMappingRuleConfig.model_validate(
        {"rls_mapping": {"a": "someone@example.com"}, "identity": "session_user"}
    )
    assert rule.identity == "session_user"


def test_rls_mapping_rule_config_still_accepts_current_user_identity():
    """`current_user` remains an allowed identity alongside `session_user`."""
    rule = RlsMappingRuleConfig.model_validate(
        {"rls_mapping": {"a": "someone@example.com"}, "identity": "current_user"}
    )
    assert rule.identity == "current_user"


def test_rls_mapping_rule_config_rejects_is_member_identity():
    """`is_member` is not an allowed identity."""
    with pytest.raises(ValidationError):
        RlsMappingRuleConfig.model_validate(
            {"rls_mapping": {"a": "group_a"}, "identity": "is_member"}
        )


def test_function_config_accepts_defaulted_and_explicit_group_identity_rules_as_distinct():
    """A defaulted-identity rule and an otherwise-identical rule with explicit
    `is_account_group_member` are not duplicates, so both are accepted."""
    mapping = {"a": "group_a", "*": "global_readers"}
    fn = FunctionConfig.model_validate(
        _filter_fn(
            parameters=[{"name": "p", "type": "string"}],
            match_any_of_rules=[
                _mapping_rule(mapping),
                _mapping_rule(mapping, identity="is_account_group_member"),
            ],
        )
    )
    assert [r.identity for r in fn.match_any_of_rules] == [
        None,
        "is_account_group_member",
    ]


def test_function_config_coerces_single_principal_to_one_element_list():
    """A single principal name is normalised to a one-element list, so every
    rls_mapping value is a list of principals."""
    fn = FunctionConfig.model_validate(
        _single_param_fn(
            "string", _mapping_rule({"a": "group_a", "b": ["group_b", "group_c"]})
        )
    )
    assert fn.match_rules[0].rls_mapping == {
        "a": ["group_a"],
        "b": ["group_b", "group_c"],
    }


@pytest.mark.parametrize(
    ("param_type", "operator", "key"),
    [
        ("int", "LIKE", 1),
        ("boolean", "<=", True),
        ("array<string>", "=", "a"),
        ("string", "map_contains_key", "a"),
    ],
)
def test_function_config_rejects_operator_incompatible_with_parameter_type(
    param_type, operator, key
):
    """An operator that can't apply to the parameter's type is rejected."""
    with pytest.raises(ValidationError):
        FunctionConfig.model_validate(
            _single_param_fn(param_type, _mapping_rule({key: "g"}, operator=operator))
        )


def test_function_config_rejects_bool_key_on_string_parameter():
    """An unquoted YAML boolean key on a string parameter is rejected, hinting to quote it."""
    with pytest.raises(ValidationError, match="quote"):
        FunctionConfig.model_validate(
            _single_param_fn("string", _mapping_rule({False: "g"}))
        )


def test_function_config_rejects_unparseable_string_key_on_int_parameter():
    """A string key that doesn't parse as the parameter's type is rejected."""
    with pytest.raises(ValidationError):
        FunctionConfig.model_validate(
            _single_param_fn("int", _mapping_rule({"abc": "g"}))
        )


@pytest.mark.parametrize(
    ("param_type", "key"),
    [
        ("int", 42),
        ("int", "42"),
        ("date", date(2026, 5, 2)),
        ("date", "2026-05-02"),
    ],
    ids=["native-int", "string-int", "native-date", "string-date"],
)
def test_function_config_accepts_key_matching_comparison_type(param_type, key):
    """Native keys of the comparison type, and string keys that parse as it, are accepted."""
    fn = FunctionConfig.model_validate(
        _single_param_fn(param_type, _mapping_rule({key: "g"}))
    )
    assert fn.has_filter_rules is True


@pytest.mark.parametrize(
    "param_type", ["string", "int", "date", "boolean", "decimal(18,2)", "binary"]
)
def test_function_config_accepts_wildcard_key_with_any_parameter_type(param_type):
    """The `'*'` wildcard key is valid whatever the parameter's type."""
    fn = FunctionConfig.model_validate(
        _single_param_fn(param_type, _mapping_rule({"*": "g"}))
    )
    assert fn.has_filter_rules is True


def test_function_config_rejects_keys_that_canonicalise_to_the_same_literal():
    """`"042"` and `42` are the same int literal, so they're duplicate keys."""
    with pytest.raises(ValidationError):
        FunctionConfig.model_validate(
            _single_param_fn("int", _mapping_rule({"042": "a", 42: "b"}))
        )


def test_function_config_rejects_mapping_on_unsupported_comparison_type():
    """An rls_mapping can't compare a binary parameter; the error points to `condition`."""
    with pytest.raises(ValidationError, match="condition"):
        FunctionConfig.model_validate(
            _single_param_fn("binary", _mapping_rule({"abc": "g"}))
        )


@pytest.mark.parametrize(
    "rls_mapping",
    [
        {},
        {"a": []},
        {"a": ""},
        {"a": "   "},
        {"a": ["g", "g"]},
        {None: "g"},
    ],
    ids=[
        "empty-mapping",
        "empty-list",
        "empty-principal",
        "blank-principal",
        "duplicate-principal",
        "none-key",
    ],
)
def test_function_config_rejects_invalid_rls_mapping(rls_mapping):
    """Empty mappings, empty/blank/duplicate principals, and null keys are rejected."""
    with pytest.raises(ValidationError):
        FunctionConfig.model_validate(
            _single_param_fn("string", _mapping_rule(rls_mapping))
        )


@pytest.mark.parametrize(
    "rule",
    [
        {"name": "x", "condition": "c = 'a'"},
        {"name": "x", "rls_mapping": {"*": "g"}},
    ],
    ids=["condition", "rls_mapping"],
)
def test_function_config_rejects_name_on_filter_rule(rule):
    """Filter rules have no `name` field, so a rule carrying one is rejected."""
    with pytest.raises(ValidationError, match="name"):
        FunctionConfig.model_validate(
            _filter_fn(parameters=[{"name": "c", "type": "string"}], match_rules=[rule])
        )


def test_function_config_error_identifies_rule_by_position():
    """A rule error names the rule by its list field and 0-based index."""
    with pytest.raises(ValidationError, match=re.escape("match_any_of_rules[1]")):
        FunctionConfig.model_validate(
            _filter_fn(
                parameters=[{"name": "p", "type": "int"}],
                match_any_of_rules=[
                    _mapping_rule({"*": "g"}),
                    _mapping_rule({"abc": "g"}),
                ],
            )
        )


_DUPLICABLE_RULES = {
    "condition": {"condition": "p = 'a'"},
    "rls_mapping": _mapping_rule({"a": "group_a", "*": "global_readers"}),
}


@pytest.mark.parametrize("match_field", ["match_rules", "match_any_of_rules"])
@pytest.mark.parametrize("rule_kind", list(_DUPLICABLE_RULES))
def test_function_config_rejects_duplicate_rule_within_a_list(match_field, rule_kind):
    """A rule that exactly repeats an earlier rule in the same list is rejected,
    and the error names both positions."""
    rule = _DUPLICABLE_RULES[rule_kind]
    with pytest.raises(
        ValidationError,
        match=rf"{match_field}\[1\].*{match_field}\[0\]",
    ):
        FunctionConfig.model_validate(
            _filter_fn(
                parameters=[{"name": "p", "type": "string"}],
                **{match_field: [dict(rule), dict(rule)]},
            )
        )


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (
            _mapping_rule({"a": "group_a"}),
            _mapping_rule({"a": "group_a"}, parameter="p"),
        ),
        (
            _mapping_rule({"a": "group_a"}),
            _mapping_rule({"a": ["group_a"]}),
        ),
    ],
    ids=["defaulted-parameter", "single-principal-vs-list"],
)
def test_function_config_rejects_rules_equal_after_defaulting(first, second):
    """Rules are compared after validation, so a defaulted parameter or a
    single principal equals its explicit / one-element-list form."""
    with pytest.raises(
        ValidationError, match=r"match_any_of_rules\[1\].*match_any_of_rules\[0\]"
    ):
        FunctionConfig.model_validate(
            _filter_fn(
                parameters=[{"name": "p", "type": "string"}],
                match_any_of_rules=[first, second],
            )
        )


def test_function_config_accepts_rules_differing_only_by_parameter():
    """The same mapping applied to different parameters is not a duplicate."""
    mapping = {"AMER": "amer_readers", "*": "global_readers"}
    fn = FunctionConfig.model_validate(
        _filter_fn(
            parameters=[
                {"name": "from_region", "type": "string"},
                {"name": "to_region", "type": "string"},
            ],
            match_any_of_rules=[
                _mapping_rule(mapping, parameter="from_region"),
                _mapping_rule(mapping, parameter="to_region"),
            ],
        )
    )
    assert [r.parameter for r in fn.match_any_of_rules] == ["from_region", "to_region"]


def test_function_config_accepts_same_rule_in_both_lists():
    """A rule may appear once in match_rules and once in match_any_of_rules."""
    rule = _mapping_rule({"a": "group_a"})
    fn = FunctionConfig.model_validate(
        _filter_fn(
            parameters=[{"name": "p", "type": "string"}],
            match_rules=[dict(rule)],
            match_any_of_rules=[dict(rule)],
        )
    )
    assert len(fn.match_rules) == 1
    assert len(fn.match_any_of_rules) == 1


# ---------------------------------------------------------------------------
# ResourcesConfig: mask policies vs filter-rule functions
# ---------------------------------------------------------------------------


def _schema_with_function_and_policy(function: dict, policy: dict) -> dict:
    """A resources config with one schema holding ``function`` and a table ``policy``."""
    return {
        "catalogs": {
            "cat": {
                "name": "cat",
                "schemas": [
                    {
                        "name": "s",
                        "functions": [function],
                        "tables": [{"name": "t", "policies": [policy]}],
                    }
                ],
            }
        }
    }


_FILTER_RULE_FUNCTION = {
    "name": "fn",
    "parameters": [{"name": "region", "type": "string"}],
    "match_rules": [{"rls_mapping": {"AMER": "amer_readers"}}],
}

_MASK_POLICY = {
    "name": "m",
    "type": "mask",
    "function": "cat.s.fn",
    "columns": [{"alias": "c", "has_tags": {"pii": "email"}}],
}


def test_resources_config_rejects_mask_policy_using_filter_rule_function():
    """A filter-rule function returns a row predicate, so a mask policy can't use it."""
    with pytest.raises(ValidationError, match="mask"):
        ResourcesConfig.model_validate(
            _schema_with_function_and_policy(_FILTER_RULE_FUNCTION, _MASK_POLICY)
        )


def _config_with_policy_at(level: str, function: dict, policy: dict) -> dict:
    """A resources config with one schema holding ``function`` and ``policy`` attached
    at the catalog or schema ``level``."""
    schema = {"name": "s", "functions": [function]}
    catalog = {"name": "cat", "schemas": [schema]}
    target = catalog if level == "catalog" else schema
    target["policies"] = [policy]
    return {"catalogs": {"cat": catalog}}


@pytest.mark.parametrize("level", ["catalog", "schema"])
def test_resources_config_rejects_mask_policy_using_filter_rule_function_at_level(
    level,
):
    """A mask policy attached at the catalog or schema level is rejected too."""
    with pytest.raises(ValidationError, match="only be used by filter policies"):
        ResourcesConfig.model_validate(
            _config_with_policy_at(level, _FILTER_RULE_FUNCTION, _MASK_POLICY)
        )


@pytest.mark.parametrize("level", ["catalog", "schema"])
def test_resources_config_accepts_mask_policy_using_return_function_at_level(level):
    """The same catalog- or schema-level mask policy is valid with a `return`
    function, so the rejection above is due to the filter rules alone."""
    return_function = {
        "name": "fn",
        "parameters": [{"name": "c", "type": "string"}],
        "return": "c",
    }
    ResourcesConfig.model_validate(
        _config_with_policy_at(level, return_function, _MASK_POLICY)
    )


def test_resources_config_accepts_filter_policy_using_filter_rule_function():
    """A filter policy may use a function defined by filter rules."""
    config = ResourcesConfig.model_validate(
        _schema_with_function_and_policy(
            _FILTER_RULE_FUNCTION,
            {
                "name": "f",
                "type": "filter",
                "function": "cat.s.fn",
                "columns": [{"alias": "region", "has_tags": {"geo": "region"}}],
            },
        )
    )
    assert config.catalogs["cat"].schemas[0].functions[0].has_filter_rules is True


def test_resources_config_accepts_mask_policy_using_return_function():
    """A mask policy using a `return`-bodied function is unaffected."""
    config = ResourcesConfig.model_validate(
        _schema_with_function_and_policy(
            {
                "name": "fn",
                "parameters": [{"name": "c", "type": "string"}],
                "return": "c",
            },
            _MASK_POLICY,
        )
    )
    assert config.catalogs["cat"].schemas[0].tables[0].policies[0].type == "mask"


# ---------------------------------------------------------------------------
# GrantPolicyConfig: tagless 'for' must be reachable from the attachment type
# ---------------------------------------------------------------------------


def _grant_policy_attached_to(attachment: str, policy: dict) -> dict:
    """Wrap a grant policy dict under the given attachment securable type."""
    if attachment == "catalog":
        return {"catalogs": {"cat": {"name": "cat", "policies": [policy]}}}
    if attachment == "schema":
        schema = {"name": "sch", "policies": [policy]}
    elif attachment == "table":
        schema = {
            "name": "sch",
            "tables": [{"name": "tbl", "policies": [policy]}],
        }
    elif attachment == "volume":
        schema = {
            "name": "sch",
            "volumes": [{"name": "vol", "policies": [policy]}],
        }
    else:
        raise ValueError(attachment)
    return {"catalogs": {"cat": {"name": "cat", "schemas": [schema]}}}


def _tagless_grant(for_type: str | None, **overrides) -> dict:
    policy = {
        "name": "tagless_grant",
        "type": "grant",
        "privileges": ["read_metadata"],
        "to": ["data_stewards"],
    }
    if for_type is not None:
        policy["for"] = for_type
    policy.update(overrides)
    return policy


@pytest.mark.parametrize(
    ("attachment", "for_type"),
    [
        ("catalog", "catalog"),
        ("catalog", "schema"),
        ("catalog", "table"),
        ("catalog", "volume"),
        ("schema", "schema"),
        ("schema", "table"),
        ("schema", "volume"),
        ("table", "table"),
        ("volume", "volume"),
    ],
)
def test_grant_policy_config_accepts_tagless_for_when_attachment_type_or_descendant(
    attachment, for_type
):
    """A tagless grant policy loads when 'for' is its attachment type or a
    strictly-descendant type."""
    config = ResourcesConfig.model_validate(
        _grant_policy_attached_to(attachment, _tagless_grant(for_type))
    )
    assert config.catalogs["cat"] is not None


@pytest.mark.parametrize(
    ("attachment", "for_type"),
    [
        ("schema", "catalog"),
        ("table", "schema"),
        ("table", "volume"),
        ("table", "catalog"),
        ("volume", "table"),
        ("volume", "schema"),
        ("volume", "catalog"),
    ],
)
def test_grant_policy_config_rejects_tagless_for_when_not_attachment_type_or_descendant(
    attachment, for_type
):
    """A tagless grant policy whose 'for' is an ancestor or sibling of its
    attachment type can never match anything, so config load fails."""
    with pytest.raises(ValidationError) as exc_info:
        ResourcesConfig.model_validate(
            _grant_policy_attached_to(attachment, _tagless_grant(for_type))
        )
    message = str(exc_info.value)
    assert "tagless_grant" in message or "for" in message


@pytest.mark.parametrize(
    "tag_fields",
    [
        {"has_tags": {"domain": "analytics"}},
        {"has_any_of_tags": {"domain": "analytics"}},
    ],
    ids=["has_tags", "has_any_of_tags"],
)
def test_grant_policy_config_accepts_tagged_for_when_not_reachable_from_attachment(
    tag_fields,
):
    """The reachability rule applies only to tagless policies: a tagged
    schema-attached policy with 'for: catalog' keeps loading as before."""
    config = ResourcesConfig.model_validate(
        _grant_policy_attached_to("schema", _tagless_grant("catalog", **tag_fields))
    )
    assert config.catalogs["cat"] is not None


@pytest.mark.parametrize("attachment", ["catalog", "schema", "table", "volume"])
def test_grant_policy_config_accepts_tagless_when_for_omitted(attachment):
    """A tagless grant policy without 'for' is valid on every attachment type."""
    config = ResourcesConfig.model_validate(
        _grant_policy_attached_to(attachment, _tagless_grant(None))
    )
    assert config.catalogs["cat"] is not None


def test_grant_policy_config_accepts_tagless_manage_for_schema_on_catalog():
    """A catalog-attached tagless policy granting MANAGE on schemas loads."""
    config = ResourcesConfig.model_validate(
        _grant_policy_attached_to(
            "catalog", _tagless_grant("schema", privileges=["manage"])
        )
    )
    assert config.catalogs["cat"].policies[0].for_securable_type == SecurableType.SCHEMA


def test_grant_policy_config_rejects_privilege_mismatch_for_reachable_tagless_for():
    """Privilege compatibility is still enforced when 'for' is reachable
    (select is not applicable to volume; read_volume is valid on schema via
    inheritance, so it is not a mismatch example)."""
    with pytest.raises(ValidationError):
        ResourcesConfig.model_validate(
            _grant_policy_attached_to(
                "catalog", _tagless_grant("volume", privileges=["select"])
            )
        )
