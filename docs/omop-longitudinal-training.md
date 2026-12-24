# Longitudinal training data beside the GiBleed fixture

`scripts/omop/training_longitudinal.sql` builds a separate schema,
`training_longitudinal`, from a synthetic CDM. It supports exercises over a
person's observed time and a small set of visit-linked exercises. The original
`cdm`, `vocab`, results, reports, cohorts and `training_analysis` views are not
changed.

**It does not complete the fixture.** Most visits are missing upstream and
cannot be recovered. The integrity audit still blocks, and trainees should see
why. Use a complete synthetic CDM for studies that depend on visits.

## What is kept

Row counts from the bundled GiBleed 5.5 fixture:

| Table | Source | Kept | Excluded | Verified visit link | Visit unknown | Link rejected |
| --- | --- | --- | --- | --- | --- | --- |
| Person | 2,694 | 2,694 | 0 | | | |
| Observation period | 5,343 | 2,694 | 2,649 | | | |
| Visit | 1,037 | 1,037 | 0 | | | |
| Condition | 65,332 | 65,247 | 85 | 439 | 64,696 | 112 |
| Drug exposure | 67,707 | 67,627 | 80 | 165 | 67,410 | 52 |
| Procedure | 37,409 | 37,394 | 15 | 416 | 36,877 | 101 |
| Measurement | 44,053 | 44,049 | 4 | 6 | 44,043 | 0 |
| Observation | 1,477 | 1,474 | 3 | 134 | 1,317 | 23 |

- **Excluded.** The 2,649 periods name a person who is not in the fixture. The
  187 events start outside the person's own observation period. The script also
  excludes missing people, missing or reversed dates, and concepts that are
  unmapped, absent, non-standard or invalid. GiBleed has none of those.
- **Verified.** The event's own visit key matches a visit of the same person,
  and the event starts within the visit dates. 1,160 events qualify.
- **Unknown.** The event has no visit key, or names a visit that was not
  supplied. The key is NULL here and `visit_link_status` gives the reason.
- **Rejected.** The visit exists but the event date falls outside it, so the
  link is withheld. The original key remains in `cdm`.

Links are never inferred from dates. Of the 1,037 preceding-visit references,
1,036 could not be verified and are NULL.

`source_reconciliation` holds all of these counts, plus problems that remain in
the kept rows: 8,567 conditions have no end date, and 365 conditions and 171
drug exposures end after the observation period. Those dates are unchanged.

## What still fails

The build runs the standard `cdm_integrity.sql`, with its 90% visit-link
threshold, and stores the result in `integrity_audit`. GiBleed has 23 blocking
findings in `cdm` and 17 here:

- Five event tables remain far below the visit-link threshold.
- Eleven fields use concepts that are missing from the 445-concept vocabulary,
  including every record type. The original codes are kept.
- 65,104 of 65,690 ancestor rows name a missing concept. This is a finding about
  the shared vocabulary, which the new schema does not copy or change.

The 60 published DQD findings describe `cdm` and still stand. DQD has not been run
on this schema.

## Install

Run from a repository checkout, because the script includes
`charts/omop/files/cdm_integrity.sql` by relative path. Connect as `omop_etl`,
the owner of the CDM tables. Take the usual backup first.

```bash
# Build, show the counts, then roll back.
psql -v expect_people=2694 -f scripts/omop/training_longitudinal.sql
# Commit.
psql -v expect_people=2694 -v action=apply -f scripts/omop/training_longitudinal.sql
# Then, as omop_reader:
psql -f scripts/omop/check_training_longitudinal.sql
psql -f scripts/omop/training_longitudinal_exercises.sql
```

If `omop_etl` may not create schemas, an administrator first runs
`CREATE SCHEMA training_longitudinal AUTHORIZATION omop_etl;`.

The script refuses to run if the database is not marked
`synthetic-and-open-only`, the person count differs, the caller does not own the
CDM, or the target holds objects it did not create. It runs in one transaction,
so a failure leaves any earlier build in place. Readers of an existing build
wait while it is rebuilt, including for a plan. Allow about a minute and 50 MB.

The data is a snapshot. Rebuild after any CDM or vocabulary change. The checker
recomputes the kept rows and links from the source, and fails on a mismatch, a
stale build or excess privileges. A passing check means the build follows these
rules. It does not mean that the data passed the integrity audit.

`omop_reader` gets `SELECT` only, and `PUBLIC` gets nothing. The schema is not
registered in ATLAS, Data2Evidence or Ares.

To remove it, check that nothing else depends on it, then run
`DROP SCHEMA training_longitudinal CASCADE;` as `omop_etl`.

## Teach with it

- `event_timeline` has one row per event, with days since the start and until
  the end of the observation period, and the visit link status.
- `visit_linked_event` has only the 1,160 verified events. They are not a random
  sample, so do not use them for rates or prevalence.
- The CDM-named tables have selected columns only. Source text, providers, visit
  details and deaths are left out.

| Exercise | Expected on GiBleed |
| --- | --- |
| First aspirin tablet and follow-up | 1,927 people, median follow-up 20,566 days |
| New celecoxib users, hemorrhage within 365 days | 1,745 eligible, 333 with an event |
| New diclofenac users, hemorrhage within 365 days | 806 eligible, 119 with an event |
| Visit-linked share of conditions | 439 of 65,247 |

The people are synthetic. These results teach cohort logic, not drug safety.
Do not read an absent record as proof that nothing happened.
