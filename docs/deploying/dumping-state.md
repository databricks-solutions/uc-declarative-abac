(dumping-state)=

# Dumping current state

The `abac dump` command reads the current Unity Catalog governance state behind a config and writes it as queryable tables into a target schema, so you can report on or audit what is deployed without running a deploy. The {ref}`policy-explorer` app visualises these tables.

## Command

```bash
abac dump --config-dir ./configs --warehouse-id <warehouse-id> --target-schema main.uc_abac_state
```

## Flags

- `--config-dir`: Path to the YAML config directory (required)
- `--warehouse-id`: SQL warehouse ID (required)
- `--target-schema <catalog>.<schema>`: Schema to write the tables into; created, with a comment describing it, when it does not exist (required). Also settable as `target_schema` in `abac.yml` or `ABAC_TARGET_SCHEMA`
- `--include-tables`: Comma-separated snapshot table names to dump; defaults to all tables
- `--exclude-tables`: Comma-separated snapshot table names to omit; exclusions take precedence over inclusions
- `--profile`: Optional Databricks CLI profile name from `~/.databrickscfg`; omit to use unified auth via env vars
- `--system-catalog`: Deprecated; use `--information-schema`. Catalog containing the `information_schema` views; defaults to `system`
- `--information-schema`: Existing `<catalog>.<schema>` holding the views used to read state; defaults to `system.information_schema`; see {ref}`system-table-proxy-catalogs`
- `--per-catalog-information-schema`: Read state from each managed catalog's own `information_schema` instead; see {ref}`system-table-proxy-catalogs`
- `--timezone`: IANA timezone for the run date used to evaluate grant-policy expiry; defaults to UTC
- `--max-parallel-changes`: Maximum number of SQL statements run concurrently while writing tables; defaults to 8
- `--replace-tables`: Recreate each table before loading (brief empty window); default is false (swap rows atomically)
- `--dry-run`: Log what would be written without executing

(dump-table-selection)=
## Selecting tables

Use the names in {ref}`dump-table-list` to select the snapshot tables to write. Both flags can be set: `--include-tables` bounds the selection, then `--exclude-tables` removes tables from it, regardless of flag order. Without either flag, all 12 tables are dumped. Names are case-sensitive; surrounding whitespace and duplicates are ignored. Unknown names fail the run before any state is read or written. An empty include value means all tables; an empty final selection does nothing.

For example, omit the assigner and assumer tables to avoid reading their account access-control rule sets:

```bash
abac dump --config-dir ./configs --warehouse-id <warehouse-id> \
  --target-schema main.uc_abac_state \
  --exclude-tables governed_tag_assigners,group_assumers
```

The settings keys are `include_tables` and `exclude_tables`, with environment variables `ABAC_INCLUDE_TABLES` and `ABAC_EXCLUDE_TABLES`. Both use comma-separated strings and the usual {ref}`settings` precedence.

Only selected tables are created or refreshed, including in dry-run previews. Existing excluded tables keep their previous contents. Selected tables can still require shared data: tag assigners need the governed-tag inventory, and principal-valued rows need principal metadata. Excluding `securable_tags` skips tag reads; privileges are still dumped, but their `config_file_path` can be NULL when attribution depends on tags.

To feed {ref}`policy-explorer`, refresh all eight tables it requires together: `securables`, `securable_tags`, `securable_privileges`, `abac_policies`, `pseudo_policies`, `governed_tags`, `principals`, and `group_members`. The example above retains all of them.

## Atomic semantics

Rows are loaded into a `_tmp_<table>` staging table first and then swapped into the table in one atomic step, so readers never see an empty or partly loaded table. A table that fails to load keeps its previous contents, and the run exits non-zero. Pass `--replace-tables` to always recreate each table, so its columns are in spec order; a recreated table is briefly empty while it reloads, and is left empty if that reload fails.

## Column handling

When a new version adds columns to an existing table, they are appended at the end. Column comments are kept up to date either way. A table that does not yet exist is created. An existing table that cannot be updated in place (for example, after an incompatible column type change) is recreated instead, with a warning.

(dump-table-list)=
## Dumped tables

```{list-table}
:header-rows: 1
:widths: 25 25 50

* - Table
  - Contents
  - Based on
* - `securables`
  - One row per catalog, schema, table, volume, and function in the config, with owner, comment, table columns, and function definition and parameters
  - `information_schema` catalogs / schemata / tables / volumes / routines
* - `function_rules`
  - One row per {ref}`RLS mapping rule or filter condition rule <functions-rls-mapping-rules>` of each function in `securables`, with its grouping (`AND` for `match_rules`, `OR` for `match_any_of_rules`), its SQL condition, and the internal IDs of any mapped principals. Joins to `securables` on `catalog_name`, `schema_name`, `function_name` = `securable_name`, and `securable_type` = `'FUNCTION'`
  - The config
* - `securable_tags`
  - Tags assigned to securables (including columns) in the config's catalogs
  - `information_schema.*_tags`
* - `securable_privileges`
  - Privileges granted on securables in the config's catalogs
  - `information_schema.*_privileges`
* - `abac_policies`
  - Row filter and column mask policies in the config's catalogs
  - `information_schema.abac_policy_definitions`
* - `pseudo_policies`
  - The config's active grant policies, in the same columns as `abac_policies` (read from the config, since grant policies are expanded into concrete privileges). `privileges` lists the concrete privileges each policy can grant, with abstractions such as `read` expanded
  - abac config
* - `governed_tags`
  - The account's governed tags and their allowed values
  - Tag Policies API
* - `governed_tag_assigners`
  - Principals permitted to assign every governed tag the config references
  - Tag policy access-control rule sets
* - `domains`
  - The workspace's Discovery domains
  - Domains API
* - `principals`
  - The account's users, groups, and service principals
  - `system.access.principals_latest`
* - `group_members`
  - Direct members of every group the config references (except `account users`)
  - `system.access.parent_groups_latest`
* - `group_assumers`
  - Principals permitted to assume every group the config references (except `account users`)
  - Group access-control rule sets
```

## Principals

Principals are written by their canonical identifier (username for users, group name for groups, or service principal application ID for service principals), matching the system tables, so the tables join directly to them.

## Config file path

Every table's first column, `config_file_path`, is the config YAML file that declares the row's object (for a privilege, the active grant policy that produces it), or NULL when the object is not in the config.

## Required permissions

The identity used to run the dump action needs:

- The {ref}`authentication` permissions required for read access to state (`workspace admin` and `metastore admin`)
- Tag Policy Manager on the governed tags whose assigners are read, and Group Manager on the groups whose assumers are read, or Account Admin. Exclude `governed_tag_assigners` and `group_assumers` respectively when these permissions are unavailable
- `USE CATALOG` and `CREATE SCHEMA` on the target catalog when the schema does not yet exist, or `USE SCHEMA` and `CREATE TABLE` (and `MODIFY` on the tables after the first run) when it does

For full context, see {ref}`github-actions`.
