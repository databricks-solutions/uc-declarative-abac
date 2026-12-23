from __future__ import annotations

import logging
import re
from pathlib import Path

import pytest

import abac.cli.commands as cli
from abac.cli.settings import RunSettings

# ---------------------------------------------------------------------------
# Legacy flat invocation (regression coverage for pre-subcommand CLI)
# ---------------------------------------------------------------------------


def _run_legacy(monkeypatch, argv: list[str]) -> dict:
    captured: dict = {}

    def _fake_run(**kwargs):
        captured.update(kwargs)

    monkeypatch.setattr(cli, "run", _fake_run)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())
    exit_code = cli.run_cli(
        ["--config-dir", "cfg", "--warehouse-id", "wh", *argv],
    )
    assert exit_code == 0
    return captured


def test_main_passes_new_namespace_flag_through_to_run(monkeypatch):
    captured = _run_legacy(
        monkeypatch,
        ["--manage-tags-for-namespaces", "cat_a.sch1"],
    )
    assert captured["manage_tags_for_namespaces"] == "cat_a.sch1"


def test_main_defaults_namespace_flag_to_star_when_unset(monkeypatch):
    captured = _run_legacy(monkeypatch, [])
    assert captured["manage_tags_for_namespaces"] == "*"
    assert captured["create_taggables_for_namespaces"] == "*"


def test_main_converts_deprecated_catalog_flag_and_warns(monkeypatch, caplog):
    with caplog.at_level(logging.WARNING, logger="abac"):
        captured = _run_legacy(
            monkeypatch,
            ["--manage-tags-for-catalogs", "cat_a"],
        )
    assert captured["manage_tags_for_namespaces"] == "cat_a"
    assert any(
        "manage-tags-for-catalogs" in r.getMessage()
        and "manage-tags-for-namespaces" in r.getMessage()
        for r in caplog.records
    )


def test_main_fails_when_old_and_new_namespace_flags_combined(monkeypatch):
    exit_code = cli.run_cli(
        [
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--manage-tags-for-catalogs",
            "cat_a",
            "--manage-tags-for-namespaces",
            "cat_a",
        ],
    )
    assert exit_code == 2


def test_main_passes_namespace_scope_from_env_through_to_run(monkeypatch):
    monkeypatch.setenv("UC_ABAC_MANAGE_TAGS_FOR_NAMESPACES", "cat_env.sch1")
    captured = _run_legacy(monkeypatch, [])
    assert captured["manage_tags_for_namespaces"] == "cat_env.sch1"


def test_main_fails_on_conflicting_namespace_flags_for_deploy(monkeypatch):
    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--manage-tags-for-catalogs",
            "cat_a",
            "--manage-tags-for-namespaces",
            "cat_a",
        ],
    )
    assert exit_code == 2


def test_main_passes_enable_policy_deletion_through_to_run(monkeypatch):
    captured = _run_legacy(monkeypatch, ["--enable-policy-deletion"])
    assert captured["enable_policy_deletion"] is True


def test_main_defaults_enable_policy_deletion_off(monkeypatch):
    captured = _run_legacy(monkeypatch, [])
    assert captured["enable_policy_deletion"] is False


def test_main_passes_enable_group_deletion_through_to_run(monkeypatch):
    captured = _run_legacy(monkeypatch, ["--enable-group-deletion"])
    assert captured["enable_group_deletion"] is True


def test_main_defaults_enable_group_deletion_off(monkeypatch):
    captured = _run_legacy(monkeypatch, [])
    assert captured["enable_group_deletion"] is False


def test_main_passes_delete_policies_namespaces_through_to_run(monkeypatch):
    captured = _run_legacy(
        monkeypatch,
        ["--delete-policies-for-namespaces", "cat_a.sch1"],
    )
    assert captured["delete_policies_for_namespaces"] == "cat_a.sch1"


def test_main_defaults_delete_policies_namespaces_to_star(monkeypatch):
    captured = _run_legacy(monkeypatch, [])
    assert captured["delete_policies_for_namespaces"] == "*"


def test_main_passes_skip_users_fetch_through_to_run(monkeypatch):
    captured = _run_legacy(monkeypatch, ["--skip-users-fetch"])
    assert captured["skip_users_fetch"] is True


def test_main_defaults_skip_users_fetch_off(monkeypatch):
    captured = _run_legacy(monkeypatch, [])
    assert captured["skip_users_fetch"] is False


def test_main_passes_warn_on_nonexistent_securables_through_to_run(monkeypatch):
    captured = _run_legacy(monkeypatch, ["--warn-on-nonexistent-securables"])

    assert captured["warn_on_nonexistent_securables"] is True


def test_main_defaults_warn_on_nonexistent_securables_off(monkeypatch):
    captured = _run_legacy(monkeypatch, [])

    assert captured["warn_on_nonexistent_securables"] is False


def test_main_passes_per_catalog_information_schema_through_to_run(monkeypatch):
    captured = _run_legacy(monkeypatch, ["--per-catalog-information-schema"])
    assert captured.get("per_catalog_information_schema") is True


def test_main_defaults_per_catalog_information_schema_off(monkeypatch):
    captured = _run_legacy(monkeypatch, [])
    assert captured.get("per_catalog_information_schema") is False


def test_cli_warns_when_invoked_with_legacy_flat_flags(monkeypatch, caplog):
    monkeypatch.setattr(cli, "run", lambda **_: None)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())
    with caplog.at_level(logging.WARNING, logger="abac"):
        cli.run_cli(["--config-dir", "cfg", "--warehouse-id", "wh"])
    assert any("deprecated" in r.getMessage().lower() for r in caplog.records)


def test_commands_validate_does_not_construct_workspace_client(
    monkeypatch, tmp_path: Path
):
    config_dir = tmp_path / "configs"
    config_dir.mkdir()
    (config_dir / "resources.yaml").write_text(
        "resources:\n  catalogs: {}\n",
        encoding="utf-8",
    )
    constructed = False

    def _fail_workspace_client(**_):
        nonlocal constructed
        constructed = True
        raise AssertionError("WorkspaceClient should not be constructed for validate")

    monkeypatch.setattr(cli, "WorkspaceClient", _fail_workspace_client)
    exit_code = cli.run_cli(["validate", "--config-dir", str(config_dir)])
    assert exit_code == 0
    assert constructed is False


def test_commands_reports_success_when_config_is_valid(tmp_path: Path, caplog):
    config_dir = tmp_path / "configs"
    config_dir.mkdir()
    (config_dir / "resources.yaml").write_text(
        "resources:\n  catalogs: {}\n",
        encoding="utf-8",
    )

    with caplog.at_level(logging.INFO, logger="abac"):
        exit_code = cli.run_cli(["validate", "--config-dir", str(config_dir)])

    output = caplog.text
    assert exit_code == 0
    assert "✔" in output or "[OK]" in output
    assert "Config validation successful." in output


@pytest.mark.parametrize(
    "information_schema_args",
    [
        ["--information-schema", "synthetic_proxy.state_views"],
        ["--per-catalog-information-schema"],
        [
            "--information-schema",
            "system.information_schema",
            "--per-catalog-information-schema",
        ],
    ],
    ids=["custom-information-schema", "per-catalog", "per-catalog-with-default"],
)
def test_commands_validate_accepts_information_schema_options(
    tmp_path: Path, information_schema_args
):
    config_dir = tmp_path / "configs"
    config_dir.mkdir()
    (config_dir / "resources.yaml").write_text(
        "resources:\n  catalogs: {}\n",
        encoding="utf-8",
    )

    exit_code = cli.run_cli(
        ["validate", "--config-dir", str(config_dir), *information_schema_args]
    )

    assert exit_code == 0


@pytest.mark.parametrize(
    "conflicting_args",
    [
        [
            "--information-schema",
            "synthetic_proxy.state_views",
            "--per-catalog-information-schema",
        ],
        [
            "--system-catalog",
            "synthetic_legacy",
            "--information-schema",
            "synthetic_proxy.state_views",
        ],
        [
            "--system-catalog",
            "synthetic_legacy",
            "--per-catalog-information-schema",
        ],
    ],
    ids=[
        "custom-with-per-catalog",
        "legacy-with-custom",
        "legacy-with-per-catalog",
    ],
)
def test_commands_validate_rejects_conflicting_information_schema_options(
    tmp_path: Path, conflicting_args
):
    config_dir = tmp_path / "configs"
    config_dir.mkdir()
    (config_dir / "resources.yaml").write_text(
        "resources:\n  catalogs: {}\n",
        encoding="utf-8",
    )

    exit_code = cli.run_cli(
        ["validate", "--config-dir", str(config_dir), *conflicting_args]
    )

    assert exit_code == 2


def test_commands_return_config_error_code_when_yaml_invalid(tmp_path: Path):
    config_dir = tmp_path / "configs"
    config_dir.mkdir()
    (config_dir / "bad.yaml").write_text("not: [valid", encoding="utf-8")
    exit_code = cli.run_cli(["validate", "--config-dir", str(config_dir)])
    assert exit_code == 3


def test_commands_deploy_dry_run_passes_dry_run_true(monkeypatch):
    captured: dict = {}

    def _fake_run(**kwargs):
        captured.update(kwargs)

    monkeypatch.setattr(cli, "run", _fake_run)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())
    exit_code = cli.run_cli(
        ["deploy", "--dry-run", "--config-dir", "cfg", "--warehouse-id", "wh"],
    )
    assert exit_code == 0
    assert captured["dry_run"] is True


def test_commands_deploy_passes_dry_run_false(monkeypatch):
    captured: dict = {}

    def _fake_run(**kwargs):
        captured.update(kwargs)

    monkeypatch.setattr(cli, "run", _fake_run)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())
    exit_code = cli.run_cli(
        ["deploy", "--config-dir", "cfg", "--warehouse-id", "wh"],
    )
    assert exit_code == 0
    assert captured["dry_run"] is False


def test_commands_deploy_forwards_system_catalog_from_run_settings_to_orchestrator(
    monkeypatch,
):
    captured: dict = {}
    settings = RunSettings(
        config_dir=Path("cfg"),
        warehouse_id="wh",
        system_catalog="synthetic_legacy",
    )

    monkeypatch.setattr(cli, "resolve_settings", lambda *_args, **_kwargs: settings)
    monkeypatch.setattr(cli, "run", lambda **kwargs: captured.update(kwargs))
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(["deploy"])

    assert exit_code == 0
    assert captured["system_catalog"] == "synthetic_legacy"


def test_commands_deploy_forwards_per_catalog_information_schema_to_orchestrator(
    monkeypatch,
):
    captured: dict = {}
    settings = RunSettings(
        config_dir=Path("cfg"),
        warehouse_id="wh",
        per_catalog_information_schema=True,
    )

    monkeypatch.setattr(cli, "resolve_settings", lambda *_args, **_kwargs: settings)
    monkeypatch.setattr(cli, "run", lambda **kwargs: captured.update(kwargs))
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(["deploy"])

    assert exit_code == 0
    assert captured["per_catalog_information_schema"] is True


def test_commands_deploy_defaults_per_catalog_information_schema_to_false(
    monkeypatch,
):
    captured: dict = {}
    settings = RunSettings(config_dir=Path("cfg"), warehouse_id="wh")

    monkeypatch.setattr(cli, "resolve_settings", lambda *_args, **_kwargs: settings)
    monkeypatch.setattr(cli, "run", lambda **kwargs: captured.update(kwargs))
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(["deploy"])

    assert exit_code == 0
    assert captured["per_catalog_information_schema"] is False


def test_commands_deploy_forwards_information_schema_to_orchestrator(
    monkeypatch,
):
    captured: dict = {}
    settings = RunSettings(
        config_dir=Path("cfg"),
        warehouse_id="wh",
        information_schema="synthetic_proxy.state_views",
    )

    monkeypatch.setattr(cli, "resolve_settings", lambda *_args, **_kwargs: settings)
    monkeypatch.setattr(cli, "run", lambda **kwargs: captured.update(kwargs))
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(["deploy"])

    assert exit_code == 0
    assert captured["information_schema"] == "synthetic_proxy.state_views"


def test_commands_deploy_defaults_information_schema_to_system_information_schema(
    monkeypatch,
):
    captured: dict = {}
    settings = RunSettings(config_dir=Path("cfg"), warehouse_id="wh")

    monkeypatch.setattr(cli, "resolve_settings", lambda *_args, **_kwargs: settings)
    monkeypatch.setattr(cli, "run", lambda **kwargs: captured.update(kwargs))
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(["deploy"])

    assert exit_code == 0
    assert captured["information_schema"] == "system.information_schema"


@pytest.mark.parametrize(
    "information_schema",
    [
        "synthetic_proxy",
        "synthetic_proxy.state.views",
        "synthetic_proxy.",
        ".state_views",
        "synthetic-proxy.state_views",
        "synthetic_proxy.state-views",
        "`synthetic_proxy`.state_views",
        "synthetic_proxy.`state_views`",
        "synthetic_proxy.state_views;DROP",
    ],
)
@pytest.mark.parametrize(
    "command_args",
    [
        ["deploy", "--config-dir", "cfg", "--warehouse-id", "wh"],
        ["validate", "--config-dir", "cfg"],
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "synthetic_output.state",
        ],
    ],
    ids=["deploy", "validate", "dump"],
)
def test_commands_information_schema_rejects_malformed_names_with_usage_error(
    monkeypatch, tmp_path: Path, information_schema, command_args
):
    downstream_calls: list[dict] = []
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "load_config", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(cli, "run", lambda **kwargs: downstream_calls.append(kwargs))
    monkeypatch.setattr(
        cli,
        "dump_state",
        lambda _workspace_client, **kwargs: downstream_calls.append(kwargs),
    )
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [*command_args, "--information-schema", information_schema],
    )

    assert exit_code == 2
    assert downstream_calls == []


def test_commands_deploy_rejects_custom_information_schema_with_per_catalog_mode(
    monkeypatch, tmp_path: Path
):
    run_calls: list[dict] = []
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "run", lambda **kwargs: run_calls.append(kwargs))
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--information-schema",
            "synthetic_proxy.state_views",
            "--per-catalog-information-schema",
        ],
    )

    assert exit_code == 2
    assert run_calls == []


@pytest.mark.parametrize(
    "extra_args",
    [
        ["--information-schema", "synthetic_proxy.state_views"],
        ["--per-catalog-information-schema"],
    ],
    ids=["custom-information-schema", "per-catalog"],
)
def test_commands_deploy_rejects_custom_system_catalog_with_new_information_schema_options(
    monkeypatch, tmp_path: Path, extra_args
):
    run_calls: list[dict] = []
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "run", lambda **kwargs: run_calls.append(kwargs))
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--system-catalog",
            "synthetic_legacy",
            *extra_args,
        ],
    )

    assert exit_code == 2
    assert run_calls == []


def test_commands_deploy_warns_deprecated_system_catalog_and_forwards_it_unchanged(
    monkeypatch, tmp_path: Path, caplog
):
    captured: dict = {}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "run", lambda **kwargs: captured.update(kwargs))
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    with caplog.at_level(logging.WARNING, logger="abac"):
        exit_code = cli.run_cli(
            [
                "deploy",
                "--config-dir",
                "cfg",
                "--warehouse-id",
                "wh",
                "--system-catalog",
                "synthetic_legacy",
            ],
        )

    assert exit_code == 0
    assert captured["system_catalog"] == "synthetic_legacy"
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any(
        "deprecated" in msg.lower()
        and "--system-catalog" in msg
        and "--information-schema" in msg
        for msg in warnings
    ), warnings


def test_commands_deploy_does_not_warn_about_system_catalog_by_default(
    monkeypatch, tmp_path: Path, caplog
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "run", lambda **_: None)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    with caplog.at_level(logging.WARNING, logger="abac"):
        exit_code = cli.run_cli(
            ["deploy", "--config-dir", "cfg", "--warehouse-id", "wh"]
        )

    assert exit_code == 0
    assert not any("--system-catalog" in r.getMessage() for r in caplog.records)


def test_commands_deploy_accepts_information_schema_with_default_system_catalog(
    monkeypatch, tmp_path: Path
):
    captured: dict = {}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "run", lambda **kwargs: captured.update(kwargs))
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--system-catalog",
            "system",
            "--information-schema",
            "synthetic_proxy.state_views",
        ],
    )

    assert exit_code == 0
    assert captured["information_schema"] == "synthetic_proxy.state_views"


def test_commands_deploy_accepts_per_catalog_mode_with_explicit_default_information_schema(
    monkeypatch, tmp_path: Path
):
    captured: dict = {}
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "run", lambda **kwargs: captured.update(kwargs))
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--information-schema",
            "system.information_schema",
            "--per-catalog-information-schema",
        ],
    )

    assert exit_code == 0
    assert captured["information_schema"] == "system.information_schema"
    assert captured["per_catalog_information_schema"] is True


def test_commands_deploy_forwards_timezone_from_run_settings_to_orchestrator(
    monkeypatch,
):
    captured: dict = {}
    settings = RunSettings(
        config_dir=Path("cfg"),
        warehouse_id="wh",
        timezone="Australia/Melbourne",
    )

    monkeypatch.setattr(cli, "resolve_settings", lambda *_args, **_kwargs: settings)
    monkeypatch.setattr(cli, "run", lambda **kwargs: captured.update(kwargs))
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(["deploy"])

    assert exit_code == 0
    assert captured["timezone"] == "Australia/Melbourne"


def test_commands_deploy_missing_warehouse_returns_config_error(monkeypatch):
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())
    exit_code = cli.run_cli(["deploy", "--config-dir", "cfg"])
    assert exit_code == 3


def test_commands_reports_actionable_error_when_warehouse_id_is_missing(
    monkeypatch, capsys, tmp_path: Path
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("UC_ABAC_WAREHOUSE_ID", raising=False)

    exit_code = cli.run_cli(["deploy", "--config-dir", "cfg"])

    error = capsys.readouterr().err
    assert exit_code == 3
    assert "[ERROR]" in error or "✖" in error
    assert "--warehouse-id" in error
    assert "HOW TO FIX" in error or (
        "Hint:" in error and ("--warehouse-id" in error or "settings" in error.lower())
    )


def test_commands_legacy_missing_warehouse_returns_config_error(monkeypatch):
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())
    exit_code = cli.run_cli(["--config-dir", "cfg"])
    assert exit_code == 3


# ---------------------------------------------------------------------------
# New --*-scopes flags: pass-through, conflict, deprecation, validation
# ---------------------------------------------------------------------------


def test_main_passes_new_scope_flag_through_to_run(monkeypatch):
    captured = _run_legacy(monkeypatch, ["--privilege-management-scopes", "main.*"])
    assert captured["privilege_management_scopes"] == "main.*"


def test_main_new_scope_defaults_to_none_when_unset(monkeypatch):
    captured = _run_legacy(monkeypatch, [])
    assert captured["tag_management_scopes"] is None
    assert captured["group_deletion_scopes"] is None


def test_main_passes_new_scope_from_env_through_to_run(monkeypatch):
    monkeypatch.setenv("UC_ABAC_TAG_MANAGEMENT_SCOPES", "main.sales*")
    captured = _run_legacy(monkeypatch, [])
    assert captured["tag_management_scopes"] == "main.sales*"


def test_main_fails_when_new_scope_combined_with_deprecated_enable(monkeypatch):
    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--enable-tag-management",
            "--tag-management-scopes",
            "*",
        ],
    )
    assert exit_code == 2


def test_main_fails_when_new_scope_combined_with_deprecated_namespaces(monkeypatch):
    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--manage-tags-for-namespaces",
            "cat_a",
            "--tag-management-scopes",
            "cat_a",
        ],
    )
    assert exit_code == 2


def test_main_new_scope_for_one_feature_does_not_conflict_with_legacy_of_another(
    monkeypatch,
):
    # Staged migration: new-style privileges alongside legacy tag management.
    captured = _run_legacy(
        monkeypatch,
        [
            "--enable-tag-management",
            "--privilege-management-scopes",
            "main.*",
        ],
    )
    assert captured["privilege_management_scopes"] == "main.*"
    assert captured["enable_tag_management"] is True


def test_main_warns_when_deprecated_enable_used_alone(monkeypatch, caplog):
    with caplog.at_level(logging.WARNING, logger="abac"):
        _run_legacy(monkeypatch, ["--enable-privilege-management"])
    assert any(
        "--enable-privilege-management" in r.getMessage()
        and "--privilege-management-scopes" in r.getMessage()
        for r in caplog.records
    )


def test_main_fails_on_malformed_new_scope(monkeypatch):
    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--privilege-management-scopes",
            "main.**.orders",
        ],
    )
    assert exit_code == 2


def test_main_passes_tag_assignment_scopes_through_to_run(monkeypatch):
    captured = _run_legacy(monkeypatch, ["--tag-assignment-scopes", "main.sales*"])
    assert captured["tag_assignment_scopes"] == "main.sales*"


def test_main_fails_on_malformed_tag_assignment_scope(monkeypatch):
    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--tag-assignment-scopes",
            "ma**in",
        ],
    )
    assert exit_code == 2


def test_main_passes_group_creation_scope_through_to_run(monkeypatch):
    captured = _run_legacy(monkeypatch, ["--group-creation-scopes", "team_*"])
    assert captured["group_creation_scopes"] == "team_*"


def test_main_passes_domain_modification_scopes_through_to_run(monkeypatch):
    captured = _run_legacy(monkeypatch, ["--domain-modification-scopes", "finance*"])
    assert captured["domain_modification_scopes"] == "finance*"


def test_main_passes_domain_deletion_scopes_through_to_run(monkeypatch):
    captured = _run_legacy(monkeypatch, ["--domain-deletion-scopes", "finance*"])
    assert captured["domain_deletion_scopes"] == "finance*"


def test_main_fails_on_malformed_domain_deletion_scope():
    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--domain-deletion-scopes",
            "finance**legacy",
        ],
    )
    assert exit_code == 2


def test_main_passes_domain_creation_scopes_through_to_run(monkeypatch):
    captured = _run_legacy(monkeypatch, ["--domain-creation-scopes", "finance*"])
    assert captured["domain_creation_scopes"] == "finance*"


# ---------------------------------------------------------------------------
# Securable scope renaming: deprecated taggable_*_scopes → securable_*_scopes
# ---------------------------------------------------------------------------


def test_main_passes_securable_scope_flags_through_to_run(monkeypatch):
    captured = _run_legacy(
        monkeypatch,
        [
            "--securable-modification-scopes",
            "main.*",
            "--securable-creation-scopes",
            "cat_*",
        ],
    )
    assert captured["securable_modification_scopes"] == "main.*"
    assert captured["securable_creation_scopes"] == "cat_*"


@pytest.mark.parametrize(
    "flag_name,kwarg_name,deprecated_flag",
    [
        (
            "taggable_management_scopes",
            "securable_modification_scopes",
            "--taggable-management-scopes",
        ),
        (
            "taggable_creation_scopes",
            "securable_creation_scopes",
            "--taggable-creation-scopes",
        ),
    ],
)
def test_main_converts_deprecated_taggable_scope_flag_and_warns(
    monkeypatch, caplog, flag_name, kwarg_name, deprecated_flag
):
    with caplog.at_level(logging.WARNING, logger="abac"):
        captured = _run_legacy(monkeypatch, [deprecated_flag, "main.sales*"])
    assert captured[kwarg_name] == "main.sales*"
    assert flag_name not in captured or captured[flag_name] is None
    assert any(
        deprecated_flag in r.getMessage()
        and (
            "--securable-modification-scopes" in r.getMessage()
            or "--securable-creation-scopes" in r.getMessage()
        )
        for r in caplog.records
    )


def test_main_converts_deprecated_taggable_scope_from_settings_file_and_warns(
    monkeypatch, caplog, tmp_path: Path
):
    settings_file = tmp_path / "uc_abac.yml"
    settings_file.write_text("taggable_management_scopes: 'cat_a'", encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="abac"):
        captured: dict = {}

        def _fake_run(**kwargs):
            captured.update(kwargs)

        monkeypatch.setattr(cli, "run", _fake_run)
        monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())
        exit_code = cli.run_cli(
            [
                "--config-dir",
                "cfg",
                "--warehouse-id",
                "wh",
                "--settings-file",
                str(settings_file),
            ],
        )
    assert exit_code == 0
    assert captured["securable_modification_scopes"] == "cat_a"
    assert any(
        "--taggable-management-scopes" in r.getMessage()
        and "--securable-modification-scopes" in r.getMessage()
        for r in caplog.records
    )


def test_main_converts_deprecated_taggable_scope_from_env_and_warns(
    monkeypatch, caplog
):
    monkeypatch.setenv("UC_ABAC_TAGGABLE_CREATION_SCOPES", "team_*")
    with caplog.at_level(logging.WARNING, logger="abac"):
        captured = _run_legacy(monkeypatch, [])
    assert captured["securable_creation_scopes"] == "team_*"
    assert any(
        "--taggable-creation-scopes" in r.getMessage()
        and "--securable-creation-scopes" in r.getMessage()
        for r in caplog.records
    )


@pytest.mark.parametrize(
    "scope_flag,scope_kwarg,deprecated_flag",
    [
        (
            "--securable-modification-scopes",
            "securable_modification_scopes",
            "--taggable-management-scopes",
        ),
        (
            "--securable-creation-scopes",
            "securable_creation_scopes",
            "--taggable-creation-scopes",
        ),
    ],
)
def test_main_fails_when_taggable_and_securable_scope_flags_combined(
    monkeypatch, scope_flag, scope_kwarg, deprecated_flag
):
    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            deprecated_flag,
            "main.*",
            scope_flag,
            "main.*",
        ],
    )
    assert exit_code == 2


def test_main_fails_when_securable_scope_combined_with_deprecated_enable_taggable(
    monkeypatch,
):
    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--enable-taggable-management",
            "--securable-modification-scopes",
            "main.*",
        ],
    )
    assert exit_code == 2


def test_main_warns_deprecated_enable_taggable_points_to_securable_scopes(
    monkeypatch, caplog
):
    with caplog.at_level(logging.WARNING, logger="abac"):
        _run_legacy(monkeypatch, ["--enable-taggable-management"])
    assert any(
        "--enable-taggable-management" in r.getMessage()
        and "--securable-modification-scopes" in r.getMessage()
        for r in caplog.records
    )


# ---------------------------------------------------------------------------
# Modification scope renaming: deprecated *_management_scopes → *_modification_scopes
# ---------------------------------------------------------------------------


def test_main_passes_modification_scope_flags_through_to_run(monkeypatch):
    captured = _run_legacy(
        monkeypatch,
        [
            "--securable-modification-scopes",
            "main.*",
            "--group-modification-scopes",
            "team_*",
            "--domain-modification-scopes",
            "finance*",
        ],
    )
    assert captured["securable_modification_scopes"] == "main.*"
    assert captured["group_modification_scopes"] == "team_*"
    assert captured["domain_modification_scopes"] == "finance*"


@pytest.mark.parametrize(
    "feature_name,scope_kwarg,deprecated_flag,scope_value",
    [
        (
            "securable",
            "securable_modification_scopes",
            "--securable-management-scopes",
            "main.*",
        ),
        (
            "group",
            "group_modification_scopes",
            "--group-management-scopes",
            "team_*",
        ),
        (
            "domain",
            "domain_modification_scopes",
            "--domain-management-scopes",
            "finance*",
        ),
    ],
)
def test_main_converts_deprecated_management_scope_flag_and_warns(
    monkeypatch, caplog, feature_name, scope_kwarg, deprecated_flag, scope_value
):
    with caplog.at_level(logging.WARNING, logger="abac"):
        captured = _run_legacy(monkeypatch, [deprecated_flag, scope_value])
    # Value should reach run() under the new kwarg
    assert captured[scope_kwarg] == scope_value
    # Warning should mention both the deprecated flag and the new flag
    expected_new_flag = deprecated_flag.replace("management", "modification")
    assert any(
        deprecated_flag in r.getMessage() and expected_new_flag in r.getMessage()
        for r in caplog.records
    )


def test_main_converts_deprecated_taggable_management_scope_directly_to_modification(
    monkeypatch, caplog
):
    """Verify --taggable-management-scopes maps directly to --securable-modification-scopes,
    not --securable-management-scopes."""
    with caplog.at_level(logging.WARNING, logger="abac"):
        captured = _run_legacy(monkeypatch, ["--taggable-management-scopes", "main.*"])
    assert captured["securable_modification_scopes"] == "main.*"
    # Warning must mention --securable-modification-scopes and NOT suggest --securable-management-scopes
    warning_found = False
    for r in caplog.records:
        msg = r.getMessage()
        if "--taggable-management-scopes" in msg:
            assert "--securable-modification-scopes" in msg
            assert "--securable-management-scopes" not in msg
            warning_found = True
    assert warning_found, "No warning about --taggable-management-scopes found"


@pytest.mark.parametrize(
    "feature_name,scope_field,scope_kwarg,deprecated_field,scope_value",
    [
        (
            "group",
            "group_management_scopes",
            "group_modification_scopes",
            "--group-management-scopes",
            "team_*",
        ),
        (
            "domain",
            "domain_management_scopes",
            "domain_modification_scopes",
            "--domain-management-scopes",
            "finance*",
        ),
    ],
)
def test_main_converts_deprecated_management_scope_from_settings_file_and_warns(
    monkeypatch,
    caplog,
    tmp_path: Path,
    feature_name,
    scope_field,
    scope_kwarg,
    deprecated_field,
    scope_value,
):
    settings_file = tmp_path / "uc_abac.yml"
    settings_file.write_text(f"{scope_field}: '{scope_value}'", encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="abac"):
        captured: dict = {}

        def _fake_run(**kwargs):
            captured.update(kwargs)

        monkeypatch.setattr(cli, "run", _fake_run)
        monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())
        exit_code = cli.run_cli(
            [
                "--config-dir",
                "cfg",
                "--warehouse-id",
                "wh",
                "--settings-file",
                str(settings_file),
            ],
        )
    assert exit_code == 0
    assert captured[scope_kwarg] == scope_value
    # Warning should mention both the deprecated flag and new flag
    expected_new_flag = deprecated_field.replace("management", "modification")
    assert any(
        deprecated_field in r.getMessage() and expected_new_flag in r.getMessage()
        for r in caplog.records
    )


@pytest.mark.parametrize(
    "feature_name,env_var,scope_kwarg,scope_value",
    [
        (
            "group",
            "UC_ABAC_GROUP_MANAGEMENT_SCOPES",
            "group_modification_scopes",
            "team_*",
        ),
        (
            "domain",
            "UC_ABAC_DOMAIN_MANAGEMENT_SCOPES",
            "domain_modification_scopes",
            "finance*",
        ),
    ],
)
def test_main_converts_deprecated_management_scope_from_env_and_warns(
    monkeypatch, caplog, feature_name, env_var, scope_kwarg, scope_value
):
    monkeypatch.setenv(env_var, scope_value)
    with caplog.at_level(logging.WARNING, logger="abac"):
        captured = _run_legacy(monkeypatch, [])
    assert captured[scope_kwarg] == scope_value
    # Build expected new flag name from env var
    deprecated_flag = "--" + env_var[len("UC_ABAC_") :].replace("_", "-").lower()
    expected_new_flag = deprecated_flag.replace("management", "modification")
    assert any(
        deprecated_flag in r.getMessage() and expected_new_flag in r.getMessage()
        for r in caplog.records
    )


@pytest.mark.parametrize(
    "feature_name,management_flag,modification_flag,scope_value",
    [
        (
            "securable",
            "--securable-management-scopes",
            "--securable-modification-scopes",
            "main.*",
        ),
        (
            "group",
            "--group-management-scopes",
            "--group-modification-scopes",
            "team_*",
        ),
        (
            "domain",
            "--domain-management-scopes",
            "--domain-modification-scopes",
            "finance*",
        ),
    ],
)
def test_main_fails_when_management_and_modification_scope_flags_combined(
    monkeypatch, feature_name, management_flag, modification_flag, scope_value
):
    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            management_flag,
            scope_value,
            modification_flag,
            scope_value,
        ],
    )
    assert exit_code == 2


def test_main_fails_when_taggable_and_securable_management_scopes_combined(monkeypatch):
    """When both --taggable-management-scopes and --securable-management-scopes are used,
    error message must name both deprecated flags."""
    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--taggable-management-scopes",
            "main.*",
            "--securable-management-scopes",
            "main.*",
        ],
    )
    assert exit_code == 2


def test_main_fails_when_group_modification_scope_combined_with_deprecated_enable_group_management(
    monkeypatch,
):
    exit_code = cli.run_cli(
        [
            "deploy",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--enable-group-management",
            "--group-modification-scopes",
            "team_*",
        ],
    )
    assert exit_code == 2


def test_main_warns_deprecated_enable_group_management_points_to_group_modification_scopes(
    monkeypatch, caplog
):
    with caplog.at_level(logging.WARNING, logger="abac"):
        _run_legacy(monkeypatch, ["--enable-group-management"])
    assert any(
        "--enable-group-management" in r.getMessage()
        and "--group-modification-scopes" in r.getMessage()
        for r in caplog.records
    )


# ---------------------------------------------------------------------------
# dump subcommand
# ---------------------------------------------------------------------------


def test_commands_dump_calls_dump_state_with_correct_args(monkeypatch, tmp_path: Path):
    captured: dict = {}

    def _fake_dump_state(ws_client, **kwargs):
        captured.update(kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "main.state",
        ],
    )

    assert exit_code == 0
    assert captured["config_dir"] == Path("cfg")
    assert captured["warehouse_id"] == "wh"
    assert captured["target_schema"] == "main.state"
    assert captured["system_catalog"] == "system"
    assert captured["ref_override_strategy"] == "merge"
    assert captured["max_parallel_tables"] == 8
    assert captured["dry_run"] is False


def test_commands_dump_passes_dry_run_true(monkeypatch, tmp_path: Path):
    captured: dict = {}

    def _fake_dump_state(ws_client, **kwargs):
        captured.update(kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "main.state",
            "--dry-run",
        ],
    )

    assert exit_code == 0
    assert captured["dry_run"] is True


def test_commands_dump_passes_max_parallel_changes(monkeypatch, tmp_path: Path):
    captured: dict = {}

    def _fake_dump_state(ws_client, **kwargs):
        captured.update(kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "main.state",
            "--max-parallel-changes",
            "3",
        ],
    )

    assert exit_code == 0
    assert captured["max_parallel_tables"] == 3


def test_commands_dump_constructs_workspace_client_with_profile(
    monkeypatch, tmp_path: Path
):
    captured_profile: dict = {}

    def _fake_workspace_client(**kwargs):
        captured_profile.update(kwargs)
        return object()

    def _fake_dump_state(ws_client, **kwargs):
        pass

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", _fake_workspace_client)

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "main.state",
            "--profile",
            "staging",
        ],
    )

    assert exit_code == 0
    assert captured_profile["profile"] == "staging"


def test_commands_dump_missing_target_schema_returns_config_error(
    monkeypatch, tmp_path: Path
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
        ],
    )

    assert exit_code == 3


def test_commands_dump_missing_warehouse_id_returns_config_error(
    monkeypatch, tmp_path: Path
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--target-schema",
            "main.state",
        ],
    )

    assert exit_code == 3


def test_commands_dump_target_schema_via_env_var(monkeypatch, tmp_path: Path):
    captured: dict = {}

    def _fake_dump_state(ws_client, **kwargs):
        captured.update(kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("UC_ABAC_TARGET_SCHEMA", "main.env_state")
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
        ],
    )

    assert exit_code == 0
    assert captured["target_schema"] == "main.env_state"


def test_commands_dump_execution_batch_error_returns_error_code(
    monkeypatch, tmp_path: Path
):
    def _fake_dump_state(ws_client, **kwargs):
        from abac.errors import ExecutionBatchError, ExecutionError

        raise ExecutionBatchError(
            [
                ExecutionError(
                    context="main.state.securables", exception=RuntimeError("boom")
                )
            ]
        )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "main.state",
        ],
    )

    assert exit_code == 1


@pytest.mark.parametrize(
    "target_schema",
    [
        "main",
        "a.b.c",
        ".state",
        "main.",
        "main.state.extra",
    ],
    ids=[
        "single-segment",
        "three-segments",
        "leading-dot",
        "trailing-dot",
        "four-segments",
    ],
)
def test_commands_dump_malformed_target_schema_returns_usage_error(
    monkeypatch, tmp_path: Path, target_schema: str
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            target_schema,
        ],
    )

    assert exit_code == 2


def test_commands_dump_forwards_timezone_to_dump_state(monkeypatch, tmp_path: Path):
    captured: dict = {}

    def _fake_dump_state(ws_client, **kwargs):
        captured.update(kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "main.state",
            "--timezone",
            "Australia/Melbourne",
        ],
    )

    assert exit_code == 0
    assert captured["timezone"] == "Australia/Melbourne"


def test_commands_dump_forwards_per_catalog_information_schema_to_dump_state(
    monkeypatch, tmp_path: Path
):
    captured: dict = {}

    def _fake_dump_state(ws_client, **kwargs):
        captured.update(kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "synthetic_output.state",
            "--per-catalog-information-schema",
        ],
    )

    assert exit_code == 0
    assert captured["per_catalog_information_schema"] is True


def test_commands_dump_defaults_per_catalog_information_schema_to_false(
    monkeypatch, tmp_path: Path
):
    captured: dict = {}

    def _fake_dump_state(ws_client, **kwargs):
        captured.update(kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "synthetic_output.state",
        ],
    )

    assert exit_code == 0
    assert captured["per_catalog_information_schema"] is False


def test_commands_dump_forwards_information_schema_to_dump_state(
    monkeypatch, tmp_path: Path
):
    captured: dict = {}

    def _fake_dump_state(ws_client, **kwargs):
        captured.update(kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "synthetic_output.state",
            "--information-schema",
            "synthetic_proxy.state_views",
        ],
    )

    assert exit_code == 0
    assert captured["information_schema"] == "synthetic_proxy.state_views"


def test_commands_dump_defaults_information_schema_to_system_information_schema(
    monkeypatch, tmp_path: Path
):
    captured: dict = {}

    def _fake_dump_state(ws_client, **kwargs):
        captured.update(kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "synthetic_output.state",
        ],
    )

    assert exit_code == 0
    assert captured["information_schema"] == "system.information_schema"


@pytest.mark.parametrize(
    "extra_args",
    [
        [
            "--information-schema",
            "synthetic_proxy.state_views",
            "--per-catalog-information-schema",
        ],
        [
            "--information-schema",
            "synthetic_proxy.state_views",
            "--system-catalog",
            "synthetic_legacy",
        ],
        [
            "--per-catalog-information-schema",
            "--system-catalog",
            "synthetic_legacy",
        ],
    ],
    ids=[
        "custom-with-per-catalog",
        "custom-with-system-catalog",
        "per-catalog-with-system-catalog",
    ],
)
def test_commands_dump_rejects_conflicting_information_schema_options(
    monkeypatch, tmp_path: Path, extra_args
):
    dump_calls: list[dict] = []
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", lambda _ws, **kw: dump_calls.append(kw))
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "synthetic_output.state",
            *extra_args,
        ],
    )

    assert exit_code == 2
    assert dump_calls == []


def test_commands_dump_warns_deprecated_system_catalog_and_forwards_it_unchanged(
    monkeypatch, tmp_path: Path, caplog
):
    captured: dict = {}

    def _fake_dump_state(ws_client, **kwargs):
        captured.update(kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    with caplog.at_level(logging.WARNING, logger="abac"):
        exit_code = cli.run_cli(
            [
                "dump",
                "--config-dir",
                "cfg",
                "--warehouse-id",
                "wh",
                "--target-schema",
                "synthetic_output.state",
                "--system-catalog",
                "synthetic_legacy",
            ],
        )

    assert exit_code == 0
    assert captured["system_catalog"] == "synthetic_legacy"
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert any(
        "deprecated" in msg.lower()
        and "--system-catalog" in msg
        and "--information-schema" in msg
        for msg in warnings
    ), warnings


def test_commands_dump_defaults_timezone_to_utc(monkeypatch, tmp_path: Path):
    captured: dict = {}

    def _fake_dump_state(ws_client, **kwargs):
        captured.update(kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "main.state",
        ],
    )

    assert exit_code == 0
    assert captured["timezone"] == "UTC"


def test_commands_dump_passes_replace_tables_true(monkeypatch, tmp_path: Path):
    captured: dict = {}

    def _fake_dump_state(ws_client, **kwargs):
        captured.update(kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "main.state",
            "--replace-tables",
        ],
    )

    assert exit_code == 0
    assert captured["replace_tables"] is True


def test_commands_dump_defaults_replace_tables_to_false(monkeypatch, tmp_path: Path):
    captured: dict = {}

    def _fake_dump_state(ws_client, **kwargs):
        captured.update(kwargs)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "dump_state", _fake_dump_state)
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "main.state",
        ],
    )

    assert exit_code == 0
    assert captured["replace_tables"] is False


# ---------------------------------------------------------------------------
# Settings resolution errors surface as config errors (exit code 3)
# ---------------------------------------------------------------------------


def test_commands_return_config_error_code_when_env_var_prefixes_mixed(
    tmp_path: Path, monkeypatch, capsys
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ABAC_WAREHOUSE_ID", "wh-abac")
    monkeypatch.setenv("UC_ABAC_PROFILE", "legacy-profile")
    config_dir = tmp_path / "configs"
    config_dir.mkdir()
    (config_dir / "resources.yaml").write_text(
        "resources:\n  catalogs: {}\n",
        encoding="utf-8",
    )

    exit_code = cli.run_cli(["validate", "--config-dir", str(config_dir)])

    assert exit_code == 3
    stderr = capsys.readouterr().err
    assert "ABAC_WAREHOUSE_ID" in stderr
    assert "UC_ABAC_PROFILE" in stderr


def test_commands_return_config_error_code_when_both_default_settings_files_present(
    tmp_path: Path, monkeypatch, capsys
):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "abac.yml").write_text("warehouse_id: wh-abac-file\n", encoding="utf-8")
    (tmp_path / "uc_abac.yml").write_text(
        "warehouse_id: wh-legacy-file\n", encoding="utf-8"
    )
    config_dir = tmp_path / "configs"
    config_dir.mkdir()
    (config_dir / "resources.yaml").write_text(
        "resources:\n  catalogs: {}\n",
        encoding="utf-8",
    )

    exit_code = cli.run_cli(["validate", "--config-dir", str(config_dir)])

    assert exit_code == 3
    stderr = capsys.readouterr().err
    assert "uc_abac.yml" in stderr
    assert re.search(r"(?<![A-Za-z_])abac\.yml", stderr)


# --- Dump table selection passthrough ---


@pytest.mark.parametrize("source", ["cli", "environment", "settings-file"])
def test_commands_forwards_both_dump_table_filters(monkeypatch, tmp_path, source):
    monkeypatch.chdir(tmp_path)
    captured = {}
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **_: object())
    monkeypatch.setattr(cli, "dump_state", lambda _ws, **kw: captured.update(kw))
    include = "principals,securables"
    exclude = "principals"
    args = [
        "dump",
        "--config-dir",
        "cfg",
        "--warehouse-id",
        "wh",
        "--target-schema",
        "main.state",
    ]
    if source == "cli":
        args.extend(["--include-tables", include, "--exclude-tables", exclude])
    elif source == "environment":
        monkeypatch.setenv("ABAC_INCLUDE_TABLES", include)
        monkeypatch.setenv("ABAC_EXCLUDE_TABLES", exclude)
    else:
        (tmp_path / "abac.yml").write_text(
            f"include_tables: {include}\nexclude_tables: {exclude}\n"
        )

    exit_code = cli.run_cli(args)

    assert exit_code == 0
    assert captured.get("include_tables") == include
    assert captured.get("exclude_tables") == exclude


@pytest.mark.parametrize("flag", ["--include-tables", "--exclude-tables"])
def test_commands_rejects_unknown_dump_table_before_building_client(
    monkeypatch, tmp_path, flag
):
    monkeypatch.chdir(tmp_path)
    clients = []
    dumps = []
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **kw: clients.append(kw))
    monkeypatch.setattr(cli, "dump_state", lambda _ws, **kw: dumps.append(kw))

    exit_code = cli.run_cli(
        [
            "dump",
            "--config-dir",
            "cfg",
            "--warehouse-id",
            "wh",
            "--target-schema",
            "main.state",
            flag,
            "misspelled_table",
        ]
    )

    assert exit_code != 0
    assert clients == []
    assert dumps == []


@pytest.mark.parametrize("source", ["cli", "environment", "settings-file"])
def test_commands_skips_client_and_dump_when_table_selection_is_empty(
    monkeypatch, tmp_path, source
):
    monkeypatch.chdir(tmp_path)
    clients = []
    dumps = []
    monkeypatch.setattr(cli, "WorkspaceClient", lambda **kw: clients.append(kw))
    monkeypatch.setattr(cli, "dump_state", lambda _ws, **kw: dumps.append(kw))
    args = [
        "dump",
        "--config-dir",
        "cfg",
        "--warehouse-id",
        "wh",
        "--target-schema",
        "main.state",
    ]
    if source == "cli":
        args.extend(
            ["--include-tables", "principals", "--exclude-tables", "principals"]
        )
    elif source == "environment":
        monkeypatch.setenv("ABAC_INCLUDE_TABLES", "principals")
        monkeypatch.setenv("ABAC_EXCLUDE_TABLES", "principals")
    else:
        (tmp_path / "abac.yml").write_text(
            "include_tables: principals\nexclude_tables: principals\n"
        )

    exit_code = cli.run_cli(args)

    assert exit_code == 0
    assert clients == []
    assert dumps == []
