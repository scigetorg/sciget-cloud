-- Audit visit linkage and vocabulary coverage of an existing CDM. Read only.
-- Run from a repository checkout with psql, as any role that can read cdm and
-- vocab (for example omop_reader). Returns aggregates only:
--   psql -f scripts/omop/check_cdm_integrity.sql
-- Add -v integrity_policy=enforce to exit non-zero on blocking findings.
\set ON_ERROR_STOP on
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
\ir ../../charts/omop/files/cdm_integrity.sql
COMMIT;
