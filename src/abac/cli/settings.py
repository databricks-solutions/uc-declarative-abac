from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field, field_validator

from abac.utils import load_yaml_file

_ENV_PREFIX = "ABAC_"
_LEGACY_ENV_PREFIX = "UC_ABAC_"
_DEFAULT_SETTINGS_FILE = Path("abac.yml")
_LEGACY_SETTINGS_FILE = Path("uc_abac.yml")

_BOOL_ENV_VALUES = frozenset({"1", "true", "yes", "on"})

# Fields where an empty string is a meaningful value ("clear the list"), not
# "unset". For every other field an empty env var is treated as absent, so that
# the GitHub Action — which sets every ABAC_* var, often to '' — does not
# clobber defaults or settings-file values with empty strings.
_EMPTY_MEANINGFUL_FIELDS = frozenset(
    {"retain_tag_prefixes", "ignore_unresolvable_principals"}
)

# Maps RunSettings field names to ABAC_* environment variable suffixes. The
# same suffixes are read under the legacy UC_ABAC_* prefix (see _load_env_settings).
_ENV_FIELD_MAP: dict[str, str] = {
    "config_dir": "CONFIG_DIR",
    "system_catalog": "SYSTEM_CATALOG",
    "information_schema": "INFORMATION_SCHEMA",
    "per_catalog_information_schema": "PER_CATALOG_INFORMATION_SCHEMA",
    "warehouse_id": "WAREHOUSE_ID",
    "target_schema": "TARGET_SCHEMA",
    "profile": "PROFILE",
    "timezone": "TIMEZONE",
    "use_workspace_scim": "USE_WORKSPACE_SCIM",
    "skip_users_fetch": "SKIP_USERS_FETCH",
    "enable_tag_management": "ENABLE_TAG_MANAGEMENT",
    "enable_privilege_management": "ENABLE_PRIVILEGE_MANAGEMENT",
    "enable_taggable_management": "ENABLE_TAGGABLE_MANAGEMENT",
    "enable_taggable_creation": "ENABLE_TAGGABLE_CREATION",
    "manage_tags_for_namespaces": "MANAGE_TAGS_FOR_NAMESPACES",
    "manage_privileges_for_namespaces": "MANAGE_PRIVILEGES_FOR_NAMESPACES",
    "manage_taggables_for_namespaces": "MANAGE_TAGGABLES_FOR_NAMESPACES",
    "create_taggables_for_namespaces": "CREATE_TAGGABLES_FOR_NAMESPACES",
    "delete_policies_for_namespaces": "DELETE_POLICIES_FOR_NAMESPACES",
    "retain_tag_prefixes": "RETAIN_TAG_PREFIXES",
    "ignore_unresolvable_principals": "IGNORE_UNRESOLVABLE_PRINCIPALS",
    "warn_on_nonexistent_securables": "WARN_ON_NONEXISTENT_SECURABLES",
    "enable_group_creation": "ENABLE_GROUP_CREATION",
    "enable_group_management": "ENABLE_GROUP_MANAGEMENT",
    "enable_group_deletion": "ENABLE_GROUP_DELETION",
    "enable_governed_tag_deletion": "ENABLE_GOVERNED_TAG_DELETION",
    "enable_policy_deletion": "ENABLE_POLICY_DELETION",
    # New unified scope flags (supersede the enable_* + *_for_namespaces pairs).
    "tag_management_scopes": "TAG_MANAGEMENT_SCOPES",
    "tag_assignment_scopes": "TAG_ASSIGNMENT_SCOPES",
    "privilege_management_scopes": "PRIVILEGE_MANAGEMENT_SCOPES",
    "securable_modification_scopes": "SECURABLE_MODIFICATION_SCOPES",
    "securable_creation_scopes": "SECURABLE_CREATION_SCOPES",
    "policy_deletion_scopes": "POLICY_DELETION_SCOPES",
    "group_creation_scopes": "GROUP_CREATION_SCOPES",
    "group_modification_scopes": "GROUP_MODIFICATION_SCOPES",
    "group_deletion_scopes": "GROUP_DELETION_SCOPES",
    "governed_tag_deletion_scopes": "GOVERNED_TAG_DELETION_SCOPES",
    "domain_creation_scopes": "DOMAIN_CREATION_SCOPES",
    "domain_modification_scopes": "DOMAIN_MODIFICATION_SCOPES",
    "domain_deletion_scopes": "DOMAIN_DELETION_SCOPES",
    # Deprecated aliases of renamed scopes (resolved and warned in commands.py).
    "taggable_management_scopes": "TAGGABLE_MANAGEMENT_SCOPES",
    "taggable_creation_scopes": "TAGGABLE_CREATION_SCOPES",
    "securable_management_scopes": "SECURABLE_MANAGEMENT_SCOPES",
    "group_management_scopes": "GROUP_MANAGEMENT_SCOPES",
    "domain_management_scopes": "DOMAIN_MANAGEMENT_SCOPES",
    "force": "FORCE",
    "ref_override_strategy": "REF_OVERRIDE_STRATEGY",
    "max_parallel_changes": "MAX_PARALLEL_CHANGES",
    "replace_tables": "REPLACE_TABLES",
    "include_tables": "INCLUDE_TABLES",
    "exclude_tables": "EXCLUDE_TABLES",
}


class RunSettings(BaseModel):
    """Resolved runtime settings for validate / deploy / dump."""

    model_config = ConfigDict(extra="forbid")

    config_dir: Path | None = None
    system_catalog: str = "system"
    information_schema: str = "system.information_schema"
    per_catalog_information_schema: bool = False
    warehouse_id: str | None = None
    target_schema: str | None = None
    profile: str | None = None
    timezone: str = "UTC"
    use_workspace_scim: bool = False
    skip_users_fetch: bool = False
    enable_tag_management: bool = False
    enable_privilege_management: bool = False
    enable_taggable_management: bool = False
    enable_taggable_creation: bool = False
    manage_tags_for_namespaces: str | None = None
    manage_privileges_for_namespaces: str | None = None
    manage_taggables_for_namespaces: str | None = None
    create_taggables_for_namespaces: str | None = None
    delete_policies_for_namespaces: str | None = None
    retain_tag_prefixes: str = "class."
    ignore_unresolvable_principals: str = ""
    warn_on_nonexistent_securables: bool = False
    enable_group_creation: bool = False
    enable_group_management: bool = False
    enable_group_deletion: bool = False
    enable_governed_tag_deletion: bool = False
    enable_policy_deletion: bool = False
    # New unified per-feature scope flags. None ⇒ not set (fall back to the
    # legacy enable_* + *_for_namespaces machinery); any string value (including
    # "") ⇒ new-style scope, where "" disables and "*" covers everything.
    tag_management_scopes: str | None = None
    tag_assignment_scopes: str | None = None
    privilege_management_scopes: str | None = None
    securable_modification_scopes: str | None = None
    securable_creation_scopes: str | None = None
    policy_deletion_scopes: str | None = None
    group_creation_scopes: str | None = None
    group_modification_scopes: str | None = None
    group_deletion_scopes: str | None = None
    governed_tag_deletion_scopes: str | None = None
    domain_creation_scopes: str | None = None
    domain_modification_scopes: str | None = None
    domain_deletion_scopes: str | None = None
    # Deprecated aliases of renamed scopes (resolved and warned in commands.py).
    taggable_management_scopes: str | None = None
    taggable_creation_scopes: str | None = None
    securable_management_scopes: str | None = None
    group_management_scopes: str | None = None
    domain_management_scopes: str | None = None
    force: bool = False
    ref_override_strategy: Literal["merge", "replace"] = "merge"
    max_parallel_changes: int = Field(default=8, ge=1)
    replace_tables: bool = False
    include_tables: str | None = None
    exclude_tables: str | None = None

    @field_validator("timezone")
    @classmethod
    def _validate_timezone(cls, v: str) -> str:
        """Reject an unknown IANA timezone at load time (fail loud), so a typo
        never silently skews the run date used for expiry_date evaluation."""
        try:
            ZoneInfo(v)
        except Exception as exc:
            raise ValueError(f"unknown timezone '{v}'") from exc
        return v


def _coerce_env_value(field_name: str, raw: str, field_info: Any) -> Any:
    annotation = getattr(field_info, "annotation", None)
    if annotation is bool:
        return raw.strip().lower() in _BOOL_ENV_VALUES
    if annotation is int:
        return int(raw)
    if field_name == "config_dir":
        return Path(raw)
    return raw


def _load_settings_file(path: Path) -> dict[str, Any]:
    data = load_yaml_file(path) or {}
    if not isinstance(data, dict):
        raise TypeError(
            f"Settings file {path} must contain a YAML mapping at the top level."
        )
    return data


def _loadable_env_values(prefix: str) -> dict[str, tuple[str, Any]]:
    """Map each field set under ``prefix`` to ``(env_var_name, coerced_value)``.

    An unset var is skipped, and so is an empty one unless the field treats ""
    as meaningful (see _EMPTY_MEANINGFUL_FIELDS).
    """
    field_lookup = {name: RunSettings.model_fields[name] for name in _ENV_FIELD_MAP}
    found: dict[str, tuple[str, Any]] = {}
    for field_name, suffix in _ENV_FIELD_MAP.items():
        env_name = f"{prefix}{suffix}"
        raw = os.environ.get(env_name)
        if raw is None:
            continue
        if raw == "" and field_name not in _EMPTY_MEANINGFUL_FIELDS:
            continue
        found[field_name] = (
            env_name,
            _coerce_env_value(field_name, raw, field_lookup[field_name]),
        )
    return found


def _raise_if_prefixes_mixed(
    abac_values: dict[str, tuple[str, Any]],
    legacy_values: dict[str, tuple[str, Any]],
) -> None:
    """Reject a run that sets both ABAC_* and legacy UC_ABAC_* variables.

    Mixing is an error rather than a precedence rule so a stale legacy var
    cannot silently override the new name (or vice versa) in CI.
    """
    if not (abac_values and legacy_values):
        return
    names = sorted(name for name, _ in [*abac_values.values(), *legacy_values.values()])
    raise ValueError(
        f"Environment variables with both the {_ENV_PREFIX} and legacy "
        f"{_LEGACY_ENV_PREFIX} prefixes are set ({'; '.join(names)}). "
        f"Use only {_ENV_PREFIX}* variables."
    )


def _load_env_settings() -> dict[str, Any]:
    abac_values = _loadable_env_values(_ENV_PREFIX)
    legacy_values = _loadable_env_values(_LEGACY_ENV_PREFIX)
    _raise_if_prefixes_mixed(abac_values, legacy_values)
    chosen = abac_values or legacy_values
    return {field_name: value for field_name, (_, value) in chosen.items()}


def _normalize_cli_overrides(overrides: dict[str, Any]) -> dict[str, Any]:
    normalized: dict[str, Any] = {}
    for key, value in overrides.items():
        if key == "dry_run":
            continue
        if value is None:
            continue
        normalized[key] = value
    return normalized


def _discover_settings_file() -> Path | None:
    """Find the settings file in the working directory, if there is one.

    ``abac.yml`` is preferred by name, and the legacy ``uc_abac.yml`` is accepted
    as a silent alias. Both present is an error because the two could disagree
    and picking one silently would hide that.
    """
    present = [
        path
        for path in (_DEFAULT_SETTINGS_FILE, _LEGACY_SETTINGS_FILE)
        if path.is_file()
    ]
    if len(present) == 2:
        raise ValueError(
            f"Both {_DEFAULT_SETTINGS_FILE} and the legacy {_LEGACY_SETTINGS_FILE} "
            "settings files exist in the working directory. Remove "
            f"{_LEGACY_SETTINGS_FILE}, or pass --settings-file."
        )
    return present[0] if present else None


def resolve_settings(
    cli_overrides: dict[str, Any],
    settings_file: Path | None = None,
) -> RunSettings:
    """Merge defaults, settings file, env vars, and explicit CLI overrides."""
    merged: dict[str, Any] = RunSettings().model_dump()

    resolved_file = settings_file
    if resolved_file is None:
        resolved_file = _discover_settings_file()
    if resolved_file is not None:
        merged.update(_load_settings_file(resolved_file))

    merged.update(_load_env_settings())
    merged.update(_normalize_cli_overrides(cli_overrides))
    return RunSettings.model_validate(merged)
