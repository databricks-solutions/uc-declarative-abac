(feature-scopes)=

# Feature scopes

Every mutating feature is gated by a single `--<feature>-scopes` flag that controls which resources the feature applies to.

## Scope grammar

An empty scope (the default) disables the feature entirely. `*` covers everything. Otherwise, the value is a comma-separated list of patterns.

The grammar differs for securable scopes (catalogs, schemas, tables, volumes, columns) and flat scopes (groups by display name, governed tags by name, Discovery domains by governed-tag key).

## Securable scopes

Securable-scope patterns match a dotted `full_name` with downward inheritance:

```{list-table}
:header-rows: 1
:widths: 20 50

* - Pattern
  - Matches
* - `main`
  - The `main` catalog and its whole subtree (including `main.sales`, `main.sales.orders`, etc.), but not `maintenance` or other catalogs
* - `main.*`
  - Everything under `main` excluding the catalog node itself
* - `main.sales`
  - The `main.sales` schema and its entire subtree
* - `main.sales.*`
  - All tables and below of that schema, excluding the schema node
* - `main.salesforce*`
  - Schemas whose name starts with `salesforce` (for example `main.salesforce`, `main.salesforce_bronze`, `main.salesforce_silver`) and their subtrees
* - `main.*.orders`
  - The `orders` table in every schema of `main`, and its columns
* - `*_prod`
  - Every catalog whose name ends in `_prod` (for example `finance_prod`, `sales_prod`) and its subtree, but not `finance_prod_old`
* - `*_prod.*`
  - Everything under each `*_prod` catalog, excluding the catalog nodes
* - `finance_*`
  - Every finance environment catalog (for example `finance_dev`, `finance_prod`) and its subtree
* - `finance_*.*`
  - Everything under each finance environment catalog, excluding the catalog nodes
* - `finance_*.ledger`
  - The `ledger` schema of every finance environment catalog and its subtree
* - `*.pii`
  - The `pii` schema of every catalog and its subtree
* - `*`
  - Everything
```

**Pattern rules:**

- `*` matches any characters, including none, within one name segment; it never matches across a `.`
- `*` may appear anywhere in a pattern, any number of times (for example `*prod*`)
- `**` is not supported and is rejected
- Every entry covers the nodes it matches and everything beneath them
- Functions are always engine-managed and flow through regardless of scope

## Flat scopes

Groups, governed tags, and Discovery domains use flat scopes (no hierarchy):

- An entry with no `*` matches that one name exactly
- `*` matches any characters, including none and including `.`, anywhere in the name (for example `team_*`, `*_admins`, or `team_*_ro`)
- `**` is not supported and is rejected
- `*` matches all

## Feature scope flags

```{list-table}
:header-rows: 1
:widths: 35 50

* - Flag
  - Governs
* - `--tag-management-scopes`
  - Create, update, and remove tag assignments on securables (subsumes `--tag-assignment-scopes`)
* - `--tag-assignment-scopes`
  - Create and update tag assignments on securables, never removing tags
* - `--privilege-management-scopes`
  - Grant and revoke privileges
* - `--securable-modification-scopes`
  - Attribute updates (owner, comment, RFA destinations) on existing catalogs, schemas, tables, volumes, and columns (not functions, which are always engine-managed)
* - `--securable-creation-scopes`
  - Create catalogs, schemas, tables, volumes, and columns declared in config but absent from UC (not functions, which are always engine-managed)
* - `--policy-deletion-scopes`
  - Delete mask and filter policies absent from config
* - `--group-creation-scopes`
  - Create account groups declared under `resources.groups`
* - `--group-modification-scopes`
  - Reconcile membership and assumers of existing account groups
* - `--group-deletion-scopes`
  - Delete Databricks-managed account groups absent from config
* - `--governed-tag-deletion-scopes`
  - Delete governed tags absent from config
* - `--domain-creation-scopes`
  - Create Discovery domains declared under `resources.domains` that are missing
* - `--domain-modification-scopes`
  - Update metadata of existing Discovery domains declared under `resources.domains`
* - `--domain-deletion-scopes`
  - Delete Discovery domains absent from `resources.domains`
```

(feature-scopes-tags)=

## Tag scopes and grant matching

`--tag-management-scopes` adds, updates, and removes tags; `--tag-assignment-scopes` only adds
and updates them, so tags applied outside config are kept. A securable matched by both is fully
managed. Grant policies always match against tags: for securables whose tags the engine manages
this run, they match the tags declared in config; elsewhere they match the tags currently
deployed in Unity Catalog. Tags with a prefix in `--retain-tag-prefixes` (default `class.`) are
never removed; see {ref}`cli`.

## Important constraints

```{important}
**The universe is bounded by the catalogs in your config.** These scopes only ever narrow the set of configured catalogs. The engine only fetches and reconciles state for catalogs declared under `resources.catalogs`. So `*` means "all configured catalogs" (not every catalog in the metastore), and a scope naming a catalog absent from config matches nothing and logs a zero-match warning.

To bring a new catalog under management, add it to your config.
```

## Destructive scopes

Destructive scopes require interactive confirmation at the terminal unless you set `--force`:

- `--policy-deletion-scopes`
- `--group-deletion-scopes`
- `--governed-tag-deletion-scopes`
- `--domain-deletion-scopes`

In non-interactive CI contexts (GitHub Actions, scripted runs), you must set `--force` or the run aborts with an error asking you to set this flag.

## Zero-match warnings

A scope entry that matches no configured resource logs a warning (indicating a likely typo) but never fails the run.

## Examples

```bash
# Manage privileges on schemas and below of main, but leave catalog-level grants alone
abac deploy --config-dir ./configs --warehouse-id <id> \
  --privilege-management-scopes 'main.*'

# Manage tags across two catalogs; create only the salesforce_* schemas of main
abac deploy --config-dir ./configs --warehouse-id <id> \
  --tag-management-scopes 'main,other' \
  --securable-creation-scopes 'main.salesforce*'

# Manage tags on every finance environment's schemas and below, leaving the catalogs alone;
# create only the reporting_* schemas of prod catalogs
abac deploy --config-dir ./configs --warehouse-id <id> \
  --tag-management-scopes 'finance_*.*' \
  --securable-creation-scopes '*_prod.reporting_*'
```

## Domain-specific behaviour

For domain-specific feature behavior and interplay with other scopes, see:

- {ref}`groups`
- {ref}`governed-tags`
- {ref}`domains`
- {ref}`tables` (for securable-creation scopes and column handling)
