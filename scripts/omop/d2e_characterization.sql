-- Optional, after Achilles and d2e_training.sql. Publishes the Achilles
-- aggregates read by the portal's characterization queries to the restricted
-- d2e_training_reader role. The tab itself also needs Prefect (see
-- charts/data2evidence/README.md). Run as the CDM database administrator. Rerun after
-- every Achilles run, then restart Trex so it sees the new tables.
--
-- These are copies. Views would stop Achilles from replacing its own tables.
-- The allowlist holds only the analyses read by the v0.19 charts. It leaves out
-- others such as 1900, which lists unmapped source values.
-- Counts describe the full synthetic CDM, not the training subset. Achilles
-- small-cell suppression is preserved.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL lock_timeout = '3s';
SET LOCAL search_path = pg_catalog;
CREATE TEMP TABLE chart_analysis ON COMMIT DROP AS
SELECT unnest(ARRAY[
  0,1,2,3,4,5,101,104,106,107,108,109,110,111,113,116,117,
  200,201,202,204,206,211,220,400,401,402,403,404,405,406,420,502,504,505,506,
  600,601,602,603,604,605,606,620,691,700,701,702,703,704,705,706,715,716,717,720,791,
  800,801,802,803,804,805,806,820,822,823,891,900,902,903,904,906,907,920,
  1000,1002,1003,1004,1006,1007,1020,
  1800,1801,1802,1803,1804,1805,1806,1807,1815,1816,1817,1818,1820,1822,1823,1891
]) AS analysis_id;

DROP TABLE IF EXISTS d2e_results.achilles_results, d2e_results.achilles_results_dist,
  d2e_results.achilles_analysis;
CREATE TABLE d2e_results.achilles_results AS
SELECT r.* FROM results.achilles_results r JOIN pg_temp.chart_analysis USING (analysis_id);
CREATE TABLE d2e_results.achilles_results_dist AS
SELECT r.* FROM results.achilles_results_dist r JOIN pg_temp.chart_analysis USING (analysis_id);
CREATE TABLE d2e_results.achilles_analysis AS
SELECT a.analysis_id, a.analysis_name
FROM results.achilles_analysis a JOIN pg_temp.chart_analysis USING (analysis_id);
CREATE INDEX ON d2e_results.achilles_results (analysis_id);
CREATE INDEX ON d2e_results.achilles_results_dist (analysis_id);

-- The treemaps join this table. Achilles does not create it and the starter
-- vocabulary has few ancestors, so concepts are listed without parent levels.
CREATE OR REPLACE VIEW d2e_results.concept_hierarchy AS
SELECT c.concept_id, c.concept_name::text AS concept_name, m.treemap,
       NULL::text AS level1_concept_name, NULL::text AS level2_concept_name,
       NULL::text AS level3_concept_name, NULL::text AS level4_concept_name
FROM d2e_training.concept c
JOIN (VALUES ('Condition','Condition'), ('Drug','Drug'), ('Drug','Drug Era'),
             ('Measurement','Measurement'), ('Observation','Observation'),
             ('Procedure','Procedure')) m(domain_id, treemap)
  ON m.domain_id = c.domain_id;

GRANT SELECT ON d2e_results.achilles_results, d2e_results.achilles_results_dist,
  d2e_results.achilles_analysis, d2e_results.concept_hierarchy TO d2e_training_reader;

SET LOCAL ROLE d2e_training_reader;
DO $$
BEGIN
  IF has_schema_privilege('results','USAGE') THEN
    RAISE EXCEPTION 'd2e_training_reader must not read the full results schema';
  END IF;
  IF NOT EXISTS (SELECT FROM d2e_results.achilles_results WHERE analysis_id = 1 AND count_value > 0)
     OR NOT EXISTS (SELECT FROM d2e_results.achilles_analysis WHERE analysis_id = 1)
     OR NOT EXISTS (SELECT FROM d2e_results.achilles_results_dist) THEN
    RAISE EXCEPTION 'Achilles results are missing or incomplete. Run Achilles first';
  END IF;
END $$;
COMMIT;
