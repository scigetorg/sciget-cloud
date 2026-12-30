# ATLAS 3 Demo Content Seeder & Versioned Workshop Bootstrap

This guide covers seeding version-controlled teaching concept sets and cohorts
into OHDSI ATLAS 3 / WebAPI 3 (`scripts/omop/seed_atlas_demo.py`), sharing them
read-only with trainees while keeping `auth.defaultGlobalReadPermissions: false`,
verifying generated counts and deletions in PostgreSQL, and staging the versioned
workshop bootstrap and longitudinal exercises notebook.

## Demo definitions (`examples/omop-vre/atlas-demo/`)

All seeded entities are declared in
[`examples/omop-vre/atlas-demo/manifest.json`](../examples/omop-vre/atlas-demo/manifest.json)
for the synthetic Eunomia GiBleed 5.5 training dataset.

### Concept sets

Every concept set sets `includeDescendants: false`, `isExcluded: false`, and
`includeMapped: false` because 65,104 of 65,690 `concept_ancestor` rows in
GiBleed reference concepts absent from its 445-concept vocabulary.

| Slug | Name | Concept ID | Vocabulary / Domain |
| --- | --- | --- | --- |
| `cs-aspirin-81mg` | `[Demo] Aspirin 81 mg Oral Tablet [19059056]` | `19059056` | RxNorm / Drug (Clinical Drug) |
| `cs-celecoxib` | `[Demo] Celecoxib [1118084]` | `1118084` | RxNorm / Drug (Ingredient) |
| `cs-diclofenac` | `[Demo] Diclofenac [1124300]` | `1124300` | RxNorm / Drug (Ingredient) |
| `cs-gi-hemorrhage` | `[Demo] GI Hemorrhage [192671]` | `192671` | SNOMED / Condition (Clinical Finding) |

### Executable cohorts

All cohorts set `"First": true` inside the primary criterion (`DrugExposure` or
`ConditionOccurrence`) so Circe selects each person's earliest-in-history record
**before** applying `ObservationWindow.PriorDays`. For the 365-day aspirin
washout cohort, this matches
[`examples/omop-vre/workshop/study/cohort.sql`](../examples/omop-vre/workshop/study/cohort.sql)
(1,473 people, 454 excluded—rather than 1,837 if a later qualifying record were
allowed to stand in for an ineligible first exposure).

| Slug | Name | Primary event | Prior obs | Expected people (GiBleed 5.5) |
| --- | --- | --- | --- | --- |
| `cohort-first-aspirin-81mg-no-washout` | `[Demo] First recorded aspirin 81 mg tablet (no washout)` | Drug `19059056` (`First: true`) | 0 days | 1,927 |
| `cohort-first-aspirin-81mg-365d-prior` | `[Demo] First recorded aspirin 81 mg tablet (>= 365d prior obs)` | Drug `19059056` (`First: true`) | 365 days | 1,473 |
| `cohort-first-celecoxib-365d-prior` | `[Demo] First recorded celecoxib exposure (>= 365d prior obs)` | Drug `1118084` (`First: true`) | 365 days | 1,800 |
| `cohort-first-gi-hemorrhage` | `[Demo] First recorded GI hemorrhage` | Condition `192671` (`First: true`) | 0 days | 479 |

## Running `scripts/omop/seed_atlas_demo.py`

Supply an authenticated WebAPI 3 Bearer JWT (for an admin or demo-owner account)
strictly via `WEBAPI_BEARER_TOKEN` or `--token-file`. The script never prints or
logs tokens and refuses plaintext `http://` auth unless
`--allow-insecure-http-auth` is explicitly passed (for local port-forward tests).

When `--source-key` is omitted, the script queries `/WebAPI/source/sources` and
auto-discovers the CDM source if exactly one CDM-capable source exists. Pass
`--source-key` explicitly (for example `--source-key OMOP_CDM_V55`) whenever
multiple CDM sources are registered.

```bash
# 1. Plan-only by default (zero writes)
WEBAPI_BEARER_TOKEN="<jwt>" python3 scripts/omop/seed_atlas_demo.py \
  --base-url https://omop.example.org \
  --source-key OMOP_CDM_V55

# 2. Apply: create/update managed entities, grant per-entity READ access,
#    generate cohorts, poll to completion, and assert expected person counts
WEBAPI_BEARER_TOKEN="<jwt>" python3 scripts/omop/seed_atlas_demo.py \
  --base-url https://omop.example.org \
  --source-key OMOP_CDM_V55 \
  --apply

# 3. Idempotent rerun: verifies definitions, grants, and generations with 0 writes
WEBAPI_BEARER_TOKEN="<jwt>" python3 scripts/omop/seed_atlas_demo.py \
  --base-url https://omop.example.org \
  --source-key OMOP_CDM_V55 \
  --apply

# 4. Delete ONLY managed demo entities (cohorts first, then concept sets)
WEBAPI_BEARER_TOKEN="<jwt>" python3 scripts/omop/seed_atlas_demo.py \
  --base-url https://omop.example.org \
  --delete
```

### Managed identity and collision safety

Every managed concept set and cohort definition carries:
1. The reserved name prefix `[Demo] `, and
2. A deterministic marker footer in `description`:
   `[sciget-atlas-demo:id=<slug>;sha256=<16-char-hex>]`.

Before writing anything, the seeder checks for name collisions across all live
concept sets and cohort definitions. If any existing entity has a colliding name
without the matching managed marker, the script refuses to overwrite it and exits
non-zero with zero writes. `--delete` likewise removes only entities that carry
both the `[Demo] ` prefix and a matching manifest marker.

## Trainee visibility under `auth.defaultGlobalReadPermissions: false`

Do **not** set `auth.defaultGlobalReadPermissions: true` to make demo items
visible—doing so exposes trainees' own cohorts and concept sets to one another.

Instead, WebAPI 3.0.2 supports per-entity role access grants via
`PermissionController`:

- `GET /WebAPI/permission/access/suggest?roleSearch=<role>` (fallback:
  `GET /WebAPI/role?includePersonalRoles=false`) resolves system role IDs.
- `GET /WebAPI/permission/access/{entityType}/{entityId}/READ` checks existing
  `READ` grants (`CONCEPT_SET` or `COHORT_DEFINITION`) so reruns make zero
  writes when grants are already present.
- `POST /WebAPI/permission/access/{entityType}/{entityId}/role/{roleId}` with
  body `{"accessType": "READ"}` grants per-entity read-only access to the target
  role (requires entity ownership or `admin:security`).

By default, `seed_atlas_demo.py` grants per-entity `READ` access to WebAPI
3.0.2's built-in `Read-restricted` role (`--share-role "Read-restricted"`).
Pass `--share-role <role-name>` (repeatable) if your cluster assigns trainees to
another non-global-read role, or `--no-share` to manage sharing separately. If
the permission endpoint returns HTTP `403` or `404`, or the requested system
role cannot be resolved uniquely, the script fails closed with an actionable
message rather than silently leaving demo assets invisible.

### Verifying read-only trainee sharing

Sign in with a second **non-admin** trainee account belonging to the target share
role (for example `Read-restricted`):
1. Confirm all four `[Demo]` concept sets and four `[Demo]` cohorts appear in
   ATLAS with read-only access.
2. Confirm the trainee can open a `[Demo]` cohort, view its generated counts,
   and click **Copy** (`GET /WebAPI/cohortdefinition/{id}/copy`) to create an
   editable personal copy.
3. Confirm editing or deleting the original `[Demo]` entity is denied (`403`),
   and that a cohort created by trainee A remains hidden from trainee B.

## Operator `psql` verification SQL

The shared `omop_reader` role does **not** have `SELECT` access on the `results`
schema by default (`cdmPostgres.allowReaderResults: false`). Operators verifying
cohort materialization or post-delete cleanup should connect to `omop_cdm` as
`omop_webapi` or `postgres`.

### Verify generated cohort counts in `results.cohort`

Replace `<id_1>, <id_2>, ...` with the WebAPI cohort IDs reported by
`seed_atlas_demo.py --apply`:

```sql
SELECT cohort_definition_id,
       count(DISTINCT subject_id) AS people,
       count(*) AS rows
FROM results.cohort
WHERE cohort_definition_id IN (<id_1>, <id_2>, <id_3>, <id_4>)
GROUP BY cohort_definition_id
ORDER BY cohort_definition_id;
```

Compare `people` against WebAPI's reported `personCount` and the GiBleed 5.5
reference table above (`1,927`, `1,473`, `1,800`, `479`).

### Verify results cleanup after `--delete`

WebAPI 3.0.2's async `cleanupCohort` batch job can report `COMPLETED` even when
PostgreSQL rolls back deletion from `results.*` (for example, if legacy
`heracles_*` tables are missing on an un-bootstrapped PVC). After running
`--delete`, `seed_atlas_demo.py` verifies that every deleted cohort and concept
set returns `404` and is absent from WebAPI list endpoints, and prints a `psql`
query for the deleted cohort IDs:

```sql
SELECT cohort_definition_id, count(*) AS remaining_rows
FROM results.cohort
WHERE cohort_definition_id IN (<deleted_ids>)
GROUP BY cohort_definition_id;
```

Zero rows confirms both WebAPI metadata and `results.cohort` were cleaned up.

## Versioned workshop bootstrap and longitudinal exercises

The workshop directory (`examples/omop-vre/workshop/`) includes:

- `WORKSHOP_VERSION` — Single-line version marker read by desktop launchers and
  `bootstrap.py` to detect stale trainee copies.
- `bootstrap.py` — Copies the staged workshop atomically into a private (`0700`)
  temp directory inside `$HOME` with `umask 077` before renaming to
  `~/omop-workshop`. Never overwrites an existing trainee folder; if an existing
  copy lags `WORKSHOP_VERSION`, it prints both versions and leaves trainee files
  untouched. Rejects symlinks and path traversal outside `$HOME`.
- `START_HERE.md` — Generic trainee quick-start covering pathway selection
  (ATLAS 3, Ares, Shiny, D2E, Desktop), generating `CDMV5.5.csv` for
  Rabbit-in-a-Hat, and starter GiBleed 5.5 dataset limits.
- `Longitudinal exercises.ipynb` — Standalone read-only notebook for the optional
  `training_longitudinal` schema, kept separate from `Start here.ipynb` so
  `Start here.ipynb` Run All remains green on clusters without
  `training_longitudinal`. Connects as `omop_reader` via `PG*`/`PGPASSFILE`,
  executes queries aligned with `scripts/omop/training_longitudinal_exercises.sql`,
  suppresses small cells (`< 5`), and highlights the 215,791 retained clinical
  events, 1,160 verified visit links, and 17 remaining blocking integrity findings.

When staging `examples/omop-vre/workshop/` to the shared ETL source volume as
`workshop-cdm55`, include `WORKSHOP_VERSION`, `bootstrap.py`, `START_HERE.md`,
and `Longitudinal exercises.ipynb` alongside the existing workshop files.
