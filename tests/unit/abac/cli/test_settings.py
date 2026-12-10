from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from abac.cli.settings import resolve_settings
from abac.errors import DuplicateKeyError


@pytest.mark.parametrize(
    ("file_value", "env_value", "cli_value", "expected"),
    [
        pytest.param(None, None, None, "system", id="default"),
        pytest.param("from-file", None, None, "from-file", id="settings-file"),
        pytest.param(
            "from-file", "from-env", None, "from-env", id="environment-over-file"
        ),
        pytest.param(
            "from-file", "from-env", "from-cli", "from-cli", id="cli-over-environment"
        ),
    ],
)
def test_given_system_catalog_sources_when_settings_are_resolved_then_normal_precedence_applies(
    file_value: str | None,
    env_value: str | None,
    cli_value: str | None,
    expected: str,
    monkeypatch,
    tmp_path: Path,
):
    # Given
    monkeypatch.chdir(tmp_path)
    if file_value is not None:
        (tmp_path / "uc_abac.yml").write_text(
            yaml.dump({"system_catalog": file_value}), encoding="utf-8"
        )
    if env_value is not None:
        monkeypatch.setenv("UC_ABAC_SYSTEM_CATALOG", env_value)
    cli_overrides = {"system_catalog": cli_value} if cli_value is not None else {}

    # When
    settings = resolve_settings(cli_overrides, settings_file=None)

    # Then
    assert settings.system_catalog == expected


@pytest.mark.parametrize(
    ("file_value", "env_value", "cli_value", "expected"),
    [
        pytest.param(None, None, None, False, id="default"),
        pytest.param(True, None, None, True, id="settings-file"),
        pytest.param(True, "false", None, False, id="environment-over-file"),
        pytest.param(False, "true", None, True, id="environment-over-file-enabled"),
        pytest.param(True, "true", False, False, id="cli-over-environment"),
    ],
)
def test_given_per_catalog_information_schema_sources_when_settings_are_resolved_then_normal_precedence_applies(
    file_value: bool | None,
    env_value: str | None,
    cli_value: bool | None,
    expected: bool,
    monkeypatch,
    tmp_path: Path,
):
    # Given
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("UC_ABAC_PER_CATALOG_INFORMATION_SCHEMA", raising=False)
    if file_value is not None:
        (tmp_path / "uc_abac.yml").write_text(
            yaml.dump({"per_catalog_information_schema": file_value}),
            encoding="utf-8",
        )
    if env_value is not None:
        monkeypatch.setenv("UC_ABAC_PER_CATALOG_INFORMATION_SCHEMA", env_value)
    cli_overrides = (
        {"per_catalog_information_schema": cli_value} if cli_value is not None else {}
    )

    # When
    settings = resolve_settings(cli_overrides, settings_file=None)

    # Then
    assert settings.per_catalog_information_schema is expected


def test_settings_loads_per_catalog_information_schema_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_PER_CATALOG_INFORMATION_SCHEMA", "true")
    settings = resolve_settings({}, settings_file=None)
    assert settings.per_catalog_information_schema is True


def test_settings_loads_per_catalog_information_schema_from_file(tmp_path: Path):
    settings_path = tmp_path / "settings.yml"
    settings_path.write_text(
        yaml.dump({"per_catalog_information_schema": True}), encoding="utf-8"
    )
    settings = resolve_settings({}, settings_file=settings_path)
    assert settings.per_catalog_information_schema is True


def test_settings_per_catalog_information_schema_defaults_to_false(
    monkeypatch, tmp_path: Path
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("UC_ABAC_PER_CATALOG_INFORMATION_SCHEMA", raising=False)
    settings = resolve_settings({}, settings_file=None)
    assert settings.per_catalog_information_schema is False


def test_settings_prefers_cli_flag_over_env_var(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("UC_ABAC_WAREHOUSE_ID", "from-env")
    settings = resolve_settings(
        {"warehouse_id": "from-cli"},
        settings_file=None,
    )
    assert settings.warehouse_id == "from-cli"


def test_settings_prefers_env_var_over_settings_file(tmp_path: Path, monkeypatch):
    settings_path = tmp_path / "uc_abac.yml"
    settings_path.write_text(yaml.dump({"warehouse_id": "from-file"}), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("UC_ABAC_WAREHOUSE_ID", "from-env")
    settings = resolve_settings({}, settings_file=None)
    assert settings.warehouse_id == "from-env"


def test_settings_rejects_unknown_key_in_settings_file(tmp_path: Path):
    settings_path = tmp_path / "settings.yml"
    settings_path.write_text(yaml.dump({"not_a_real_field": True}), encoding="utf-8")
    with pytest.raises(ValidationError):
        resolve_settings({}, settings_file=settings_path)


def test_settings_rejects_duplicate_key_in_settings_file(tmp_path: Path):
    """A duplicate key in the settings file fails loudly rather than silently
    keeping the last value."""
    settings_path = tmp_path / "settings.yml"
    settings_path.write_text(
        "warehouse_id: first\nwarehouse_id: second\n", encoding="utf-8"
    )
    with pytest.raises(DuplicateKeyError):
        resolve_settings({}, settings_file=settings_path)


def test_settings_loads_boolean_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_ENABLE_TAG_MANAGEMENT", "true")
    settings = resolve_settings({}, settings_file=None)
    assert settings.enable_tag_management is True


def test_settings_warn_on_nonexistent_securables_defaults_to_false(
    monkeypatch, tmp_path: Path
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("UC_ABAC_WARN_ON_NONEXISTENT_SECURABLES", raising=False)

    settings = resolve_settings({}, settings_file=None)

    assert settings.warn_on_nonexistent_securables is False


def test_settings_loads_warn_on_nonexistent_securables_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_WARN_ON_NONEXISTENT_SECURABLES", "true")

    settings = resolve_settings({}, settings_file=None)

    assert settings.warn_on_nonexistent_securables is True


def test_settings_loads_enable_group_deletion_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_ENABLE_GROUP_DELETION", "true")
    settings = resolve_settings({}, settings_file=None)
    assert settings.enable_group_deletion is True


def test_settings_loads_namespace_scope_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_MANAGE_TAGS_FOR_NAMESPACES", "cat_env.sch1")
    settings = resolve_settings({}, settings_file=None)
    assert settings.manage_tags_for_namespaces == "cat_env.sch1"


def test_settings_loads_domain_modification_scopes_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_DOMAIN_MODIFICATION_SCOPES", "finance*")
    settings = resolve_settings({}, settings_file=None)
    assert settings.domain_modification_scopes == "finance*"


def test_settings_loads_domain_deletion_scopes_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_DOMAIN_DELETION_SCOPES", "finance*")
    settings = resolve_settings({}, settings_file=None)
    assert settings.domain_deletion_scopes == "finance*"


def test_settings_loads_domain_creation_scopes_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_DOMAIN_CREATION_SCOPES", "finance*")
    settings = resolve_settings({}, settings_file=None)
    assert settings.domain_creation_scopes == "finance*"


def test_settings_empty_retain_prefixes_env_clears_default(monkeypatch):
    monkeypatch.setenv("UC_ABAC_RETAIN_TAG_PREFIXES", "")
    settings = resolve_settings({}, settings_file=None)
    assert settings.retain_tag_prefixes == ""


def test_settings_empty_bool_env_does_not_override_default(monkeypatch):
    monkeypatch.setenv("UC_ABAC_ENABLE_TAG_MANAGEMENT", "")
    settings = resolve_settings({}, settings_file=None)
    assert settings.enable_tag_management is False


# ---------------------------------------------------------------------------
# timezone
# ---------------------------------------------------------------------------


def test_settings_timezone_defaults_to_utc_when_unset(monkeypatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("UC_ABAC_TIMEZONE", raising=False)
    settings = resolve_settings({}, settings_file=None)
    assert settings.timezone == "UTC"


@pytest.mark.parametrize(
    ("file_value", "env_value", "cli_value", "expected"),
    [
        pytest.param(None, None, None, "UTC", id="default"),
        pytest.param(
            "Australia/Melbourne", None, None, "Australia/Melbourne", id="settings-file"
        ),
        pytest.param(
            "Australia/Melbourne",
            "America/New_York",
            None,
            "America/New_York",
            id="environment-over-file",
        ),
        pytest.param(
            "Australia/Melbourne",
            "America/New_York",
            "Europe/London",
            "Europe/London",
            id="cli-over-environment",
        ),
    ],
)
def test_given_timezone_sources_when_settings_are_resolved_then_normal_precedence_applies(
    file_value: str | None,
    env_value: str | None,
    cli_value: str | None,
    expected: str,
    monkeypatch,
    tmp_path: Path,
):
    # Given
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("UC_ABAC_TIMEZONE", raising=False)
    if file_value is not None:
        (tmp_path / "uc_abac.yml").write_text(
            yaml.dump({"timezone": file_value}), encoding="utf-8"
        )
    if env_value is not None:
        monkeypatch.setenv("UC_ABAC_TIMEZONE", env_value)
    cli_overrides = {"timezone": cli_value} if cli_value is not None else {}

    # When
    settings = resolve_settings(cli_overrides, settings_file=None)

    # Then
    assert settings.timezone == expected


def test_settings_loads_timezone_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_TIMEZONE", "Australia/Melbourne")
    settings = resolve_settings({}, settings_file=None)
    assert settings.timezone == "Australia/Melbourne"


def test_settings_accepts_valid_iana_timezone_from_file(tmp_path: Path):
    settings_path = tmp_path / "settings.yml"
    settings_path.write_text(
        yaml.dump({"timezone": "Australia/Melbourne"}), encoding="utf-8"
    )
    settings = resolve_settings({}, settings_file=settings_path)
    assert settings.timezone == "Australia/Melbourne"


def test_settings_rejects_unknown_timezone(monkeypatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("UC_ABAC_TIMEZONE", raising=False)
    with pytest.raises(ValidationError):
        resolve_settings({"timezone": "Not/AZone"}, settings_file=None)


# ---------------------------------------------------------------------------
# dump subcommand settings: target_schema
# ---------------------------------------------------------------------------


def test_settings_target_schema_from_env(monkeypatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("UC_ABAC_TARGET_SCHEMA", "main.state")
    settings = resolve_settings({}, settings_file=None)
    assert settings.target_schema == "main.state"


def test_settings_target_schema_from_file(tmp_path: Path):
    settings_path = tmp_path / "uc_abac.yml"
    settings_path.write_text(
        yaml.dump({"target_schema": "main.state"}), encoding="utf-8"
    )
    settings = resolve_settings({}, settings_file=settings_path)
    assert settings.target_schema == "main.state"


def test_settings_cli_target_schema_overrides_env(monkeypatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("UC_ABAC_TARGET_SCHEMA", "main.env_schema")
    settings = resolve_settings(
        {"target_schema": "main.cli_schema"},
        settings_file=None,
    )
    assert settings.target_schema == "main.cli_schema"


def test_settings_env_target_schema_overrides_file(monkeypatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)
    settings_path = tmp_path / "uc_abac.yml"
    settings_path.write_text(
        yaml.dump({"target_schema": "main.file_schema"}), encoding="utf-8"
    )
    monkeypatch.setenv("UC_ABAC_TARGET_SCHEMA", "main.env_schema")
    settings = resolve_settings({}, settings_file=None)
    assert settings.target_schema == "main.env_schema"


def test_settings_loads_securable_modification_scopes_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_SECURABLE_MODIFICATION_SCOPES", "main.*")
    settings = resolve_settings({}, settings_file=None)
    assert settings.securable_modification_scopes == "main.*"


def test_settings_loads_securable_creation_scopes_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_SECURABLE_CREATION_SCOPES", "staging.*")
    settings = resolve_settings({}, settings_file=None)
    assert settings.securable_creation_scopes == "staging.*"


def test_settings_loads_legacy_taggable_scopes_from_settings_file(tmp_path: Path):
    settings_path = tmp_path / "uc_abac.yml"
    settings_path.write_text(
        yaml.dump(
            {
                "taggable_management_scopes": "main.*",
                "taggable_creation_scopes": "staging.*",
            }
        ),
        encoding="utf-8",
    )
    settings = resolve_settings({}, settings_file=settings_path)
    assert settings.taggable_management_scopes == "main.*"
    assert settings.taggable_creation_scopes == "staging.*"


def test_settings_loads_group_modification_scopes_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_GROUP_MODIFICATION_SCOPES", "team_*")
    settings = resolve_settings({}, settings_file=None)
    assert settings.group_modification_scopes == "team_*"


def test_settings_loads_legacy_management_scopes_from_settings_file(tmp_path: Path):
    settings_path = tmp_path / "uc_abac.yml"
    settings_path.write_text(
        yaml.dump(
            {
                "securable_management_scopes": "main.*",
                "group_management_scopes": "team_*",
                "domain_management_scopes": "fin*",
            }
        ),
        encoding="utf-8",
    )
    settings = resolve_settings({}, settings_file=settings_path)
    assert settings.securable_management_scopes == "main.*"
    assert settings.group_management_scopes == "team_*"
    assert settings.domain_management_scopes == "fin*"


def test_settings_loads_tag_assignment_scopes_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_TAG_ASSIGNMENT_SCOPES", "main.sales*")
    settings = resolve_settings({}, settings_file=None)
    assert settings.tag_assignment_scopes == "main.sales*"


# ---------------------------------------------------------------------------
# dump subcommand settings: replace_tables
# ---------------------------------------------------------------------------


def test_settings_replace_tables_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_REPLACE_TABLES", "true")
    settings = resolve_settings({}, settings_file=None)
    assert settings.replace_tables is True


def test_settings_replace_tables_from_file(tmp_path: Path):
    settings_path = tmp_path / "uc_abac.yml"
    settings_path.write_text(yaml.dump({"replace_tables": True}), encoding="utf-8")
    settings = resolve_settings({}, settings_file=settings_path)
    assert settings.replace_tables is True


def test_settings_cli_replace_tables_overrides_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_REPLACE_TABLES", "false")
    settings = resolve_settings({"replace_tables": True}, settings_file=None)
    assert settings.replace_tables is True


def test_settings_env_replace_tables_overrides_file(monkeypatch, tmp_path: Path):
    settings_path = tmp_path / "uc_abac.yml"
    settings_path.write_text(yaml.dump({"replace_tables": False}), encoding="utf-8")
    monkeypatch.setenv("UC_ABAC_REPLACE_TABLES", "true")
    settings = resolve_settings({}, settings_file=settings_path)
    assert settings.replace_tables is True


def test_settings_replace_tables_defaults_to_false(monkeypatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("UC_ABAC_REPLACE_TABLES", raising=False)
    settings = resolve_settings({}, settings_file=None)
    assert settings.replace_tables is False


@pytest.mark.parametrize(
    ("file_value", "env_value", "cli_value", "expected"),
    [
        pytest.param(
            None,
            None,
            None,
            "system.information_schema",
            id="default",
        ),
        pytest.param(
            "synthetic_file.state_views",
            None,
            None,
            "synthetic_file.state_views",
            id="settings-file",
        ),
        pytest.param(
            "synthetic_file.state_views",
            "synthetic_env.state_views",
            None,
            "synthetic_env.state_views",
            id="environment-over-file",
        ),
        pytest.param(
            "synthetic_file.state_views",
            "synthetic_env.state_views",
            "synthetic_cli.state_views",
            "synthetic_cli.state_views",
            id="cli-over-environment",
        ),
    ],
)
def test_given_information_schema_sources_when_settings_are_resolved_then_normal_precedence_applies(
    file_value: str | None,
    env_value: str | None,
    cli_value: str | None,
    expected: str,
    monkeypatch,
    tmp_path: Path,
):
    # Given
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("UC_ABAC_INFORMATION_SCHEMA", raising=False)
    if file_value is not None:
        (tmp_path / "uc_abac.yml").write_text(
            yaml.dump({"information_schema": file_value}),
            encoding="utf-8",
        )
    if env_value is not None:
        monkeypatch.setenv("UC_ABAC_INFORMATION_SCHEMA", env_value)
    cli_overrides = {"information_schema": cli_value} if cli_value is not None else {}

    # When
    settings = resolve_settings(cli_overrides, settings_file=None)

    # Then
    assert settings.information_schema == expected


def test_settings_loads_information_schema_from_env(monkeypatch):
    monkeypatch.setenv("UC_ABAC_INFORMATION_SCHEMA", "synthetic_proxy.state_views")
    settings = resolve_settings({}, settings_file=None)
    assert settings.information_schema == "synthetic_proxy.state_views"


def test_settings_loads_information_schema_from_file(tmp_path: Path):
    settings_path = tmp_path / "settings.yml"
    settings_path.write_text(
        yaml.dump({"information_schema": "synthetic_proxy.state_views"}),
        encoding="utf-8",
    )
    settings = resolve_settings({}, settings_file=settings_path)
    assert settings.information_schema == "synthetic_proxy.state_views"


def test_settings_information_schema_defaults_to_system_information_schema(
    monkeypatch, tmp_path: Path
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("UC_ABAC_INFORMATION_SCHEMA", raising=False)
    settings = resolve_settings({}, settings_file=None)
    assert settings.information_schema == "system.information_schema"


@pytest.mark.parametrize(
    ("superseded_key", "value"),
    [
        ("use_proxy_information_schema", "synthetic_proxy.state_views"),
        ("use_catalog_information_schema", True),
    ],
)
def test_settings_rejects_superseded_information_schema_keys(
    tmp_path: Path, superseded_key, value
):
    settings_path = tmp_path / "settings.yml"
    settings_path.write_text(yaml.dump({superseded_key: value}), encoding="utf-8")

    with pytest.raises(ValidationError):
        resolve_settings({}, settings_file=settings_path)


# ---
# env prefix and settings file names
# ---


def _assert_names_in_message(message: str, names: tuple[str, ...]) -> None:
    # Whole-token match so "ABAC_WAREHOUSE_ID" is not satisfied by "UC_ABAC_WAREHOUSE_ID".
    for name in names:
        pattern = rf"(?<![A-Za-z_]){re.escape(name)}(?![A-Za-z_])"
        assert re.search(pattern, message), f"{name!r} not in message: {message!r}"


def test_settings_reads_abac_prefixed_env_vars(monkeypatch, tmp_path: Path):
    # Given
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ABAC_WAREHOUSE_ID", "wh-abac")
    monkeypatch.setenv("ABAC_FORCE", "true")
    monkeypatch.setenv("ABAC_MAX_PARALLEL_CHANGES", "4")

    # When
    settings = resolve_settings({}, settings_file=None)

    # Then
    assert settings.warehouse_id == "wh-abac"
    assert settings.force is True
    assert settings.max_parallel_changes == 4


def test_settings_reads_legacy_uc_abac_prefixed_env_vars(monkeypatch, tmp_path: Path):
    # Given
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("UC_ABAC_WAREHOUSE_ID", "wh-legacy")
    monkeypatch.setenv("UC_ABAC_FORCE", "true")
    monkeypatch.setenv("UC_ABAC_MAX_PARALLEL_CHANGES", "4")

    # When
    settings = resolve_settings({}, settings_file=None)

    # Then
    assert settings.warehouse_id == "wh-legacy"
    assert settings.force is True
    assert settings.max_parallel_changes == 4


@pytest.mark.parametrize(
    ("abac_name", "abac_value", "legacy_name", "legacy_value"),
    [
        pytest.param(
            "ABAC_WAREHOUSE_ID",
            "wh-abac",
            "UC_ABAC_WAREHOUSE_ID",
            "wh-legacy",
            id="same-field",
        ),
        pytest.param(
            "ABAC_WAREHOUSE_ID",
            "wh-abac",
            "UC_ABAC_PROFILE",
            "legacy-profile",
            id="different-fields",
        ),
    ],
)
def test_settings_raises_when_abac_and_uc_abac_env_vars_are_mixed(
    monkeypatch,
    tmp_path: Path,
    abac_name: str,
    abac_value: str,
    legacy_name: str,
    legacy_value: str,
):
    # Given
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(abac_name, abac_value)
    monkeypatch.setenv(legacy_name, legacy_value)

    # When / Then
    with pytest.raises(ValueError) as exc_info:
        resolve_settings({}, settings_file=None)
    _assert_names_in_message(str(exc_info.value), (abac_name, legacy_name))


def test_settings_raises_when_mixed_env_vars_include_empty_meaningful_field(
    monkeypatch, tmp_path: Path
):
    # Given: "" is a meaningful value for retain_tag_prefixes, so it counts as set.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ABAC_WAREHOUSE_ID", "wh-abac")
    monkeypatch.setenv("UC_ABAC_RETAIN_TAG_PREFIXES", "")

    # When / Then
    with pytest.raises(ValueError) as exc_info:
        resolve_settings({}, settings_file=None)
    _assert_names_in_message(
        str(exc_info.value), ("ABAC_WAREHOUSE_ID", "UC_ABAC_RETAIN_TAG_PREFIXES")
    )


def test_settings_ignores_empty_env_vars_when_checking_for_mixed_prefixes(
    monkeypatch, tmp_path: Path
):
    # Given: an empty UC_ABAC_PROFILE is unset, so this is not a mix.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ABAC_WAREHOUSE_ID", "wh-abac")
    monkeypatch.setenv("UC_ABAC_PROFILE", "")

    # When
    settings = resolve_settings({}, settings_file=None)

    # Then
    assert settings.warehouse_id == "wh-abac"


def test_settings_loads_abac_yml_from_working_directory(monkeypatch, tmp_path: Path):
    # Given
    monkeypatch.chdir(tmp_path)
    (tmp_path / "abac.yml").write_text(
        yaml.dump({"warehouse_id": "wh-abac-file"}), encoding="utf-8"
    )

    # When
    settings = resolve_settings({}, settings_file=None)

    # Then
    assert settings.warehouse_id == "wh-abac-file"


def test_settings_loads_legacy_uc_abac_yml_from_working_directory(
    monkeypatch, tmp_path: Path
):
    # Given
    monkeypatch.chdir(tmp_path)
    (tmp_path / "uc_abac.yml").write_text(
        yaml.dump({"warehouse_id": "wh-legacy-file"}), encoding="utf-8"
    )

    # When
    settings = resolve_settings({}, settings_file=None)

    # Then
    assert settings.warehouse_id == "wh-legacy-file"


def test_settings_raises_when_abac_yml_and_uc_abac_yml_both_present(
    monkeypatch, tmp_path: Path
):
    # Given
    monkeypatch.chdir(tmp_path)
    (tmp_path / "abac.yml").write_text(
        yaml.dump({"warehouse_id": "wh-abac-file"}), encoding="utf-8"
    )
    (tmp_path / "uc_abac.yml").write_text(
        yaml.dump({"warehouse_id": "wh-legacy-file"}), encoding="utf-8"
    )

    # When / Then
    with pytest.raises(ValueError) as exc_info:
        resolve_settings({}, settings_file=None)
    _assert_names_in_message(str(exc_info.value), ("abac.yml", "uc_abac.yml"))


def test_settings_explicit_settings_file_ignores_default_files_when_both_present(
    monkeypatch, tmp_path: Path
):
    # Given
    monkeypatch.chdir(tmp_path)
    (tmp_path / "abac.yml").write_text(
        yaml.dump({"warehouse_id": "wh-abac-file"}), encoding="utf-8"
    )
    (tmp_path / "uc_abac.yml").write_text(
        yaml.dump({"warehouse_id": "wh-legacy-file"}), encoding="utf-8"
    )
    explicit = tmp_path / "custom.yml"
    explicit.write_text(
        yaml.dump({"warehouse_id": "wh-explicit-file"}), encoding="utf-8"
    )

    # When
    settings = resolve_settings({}, settings_file=explicit)

    # Then
    assert settings.warehouse_id == "wh-explicit-file"


def test_settings_prefers_abac_env_var_over_abac_yml(monkeypatch, tmp_path: Path):
    # Given
    monkeypatch.chdir(tmp_path)
    (tmp_path / "abac.yml").write_text(
        yaml.dump({"warehouse_id": "wh-file"}), encoding="utf-8"
    )
    monkeypatch.setenv("ABAC_WAREHOUSE_ID", "wh-env")

    # When
    settings = resolve_settings({}, settings_file=None)

    # Then
    assert settings.warehouse_id == "wh-env"


def test_settings_prefers_cli_flag_over_abac_env_var(monkeypatch, tmp_path: Path):
    # Given
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ABAC_WAREHOUSE_ID", "wh-env")

    # When
    settings = resolve_settings({"warehouse_id": "wh-cli"}, settings_file=None)

    # Then
    assert settings.warehouse_id == "wh-cli"


# --- Dump table selection settings ---


@pytest.mark.parametrize("field", ["include_tables", "exclude_tables"])
@pytest.mark.parametrize("prefix", ["ABAC_", "UC_ABAC_"])
@pytest.mark.parametrize(
    ("file_value", "env_value", "cli_value", "expected"),
    [
        (None, None, None, None),
        ("securables", None, None, "securables"),
        ("securables", "principals", None, "principals"),
        ("securables", "principals", "group_members", "group_members"),
        ("securables", "", None, "securables"),
        ("securables", None, "", ""),
    ],
)
def test_settings_resolves_dump_table_filters_with_normal_precedence(
    monkeypatch, tmp_path, field, prefix, file_value, env_value, cli_value, expected
):
    monkeypatch.chdir(tmp_path)
    if file_value is not None:
        (tmp_path / "abac.yml").write_text(yaml.safe_dump({field: file_value}))
    if env_value is not None:
        monkeypatch.setenv(f"{prefix}{field.upper()}", env_value)
    overrides = {} if cli_value is None else {field: cli_value}

    settings = resolve_settings(overrides)

    assert getattr(settings, field) == expected
