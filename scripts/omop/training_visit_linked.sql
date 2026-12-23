-- Optional view for visit-linked exercises on a sparsely linked fixture.
-- Install as omop_etl after training_analysis.sql (default schema names).
-- It holds only events whose key matches a loaded visit of the same person.
-- It is a small, non-random subset: do not use it for rates or prevalence.
-- within_visit_dates shows whether the event date falls inside the visit.
BEGIN;
SET LOCAL lock_timeout = '3s';
SET LOCAL search_path = pg_catalog;
CREATE OR REPLACE VIEW training_analysis.visit_linked_event AS
SELECT e.domain, e.event_id, e.person_id, e.concept_id, e.event_date,
       v.visit_occurrence_id, v.visit_concept_id, v.visit_start_date, v.visit_end_date,
       e.event_date BETWEEN v.visit_start_date AND v.visit_end_date AS within_visit_dates
FROM (
  SELECT 'condition' AS domain, t.condition_occurrence_id AS event_id, t.person_id,
         t.condition_concept_id AS concept_id, t.condition_start_date AS event_date, r.visit_occurrence_id
  FROM training_analysis.condition_occurrence t JOIN cdm.condition_occurrence r USING (condition_occurrence_id)
  UNION ALL
  SELECT 'drug', t.drug_exposure_id, t.person_id, t.drug_concept_id, t.drug_exposure_start_date, r.visit_occurrence_id
  FROM training_analysis.drug_exposure t JOIN cdm.drug_exposure r USING (drug_exposure_id)
  UNION ALL
  SELECT 'procedure', t.procedure_occurrence_id, t.person_id, t.procedure_concept_id, t.procedure_date, r.visit_occurrence_id
  FROM training_analysis.procedure_occurrence t JOIN cdm.procedure_occurrence r USING (procedure_occurrence_id)
  UNION ALL
  SELECT 'measurement', t.measurement_id, t.person_id, t.measurement_concept_id, t.measurement_date, r.visit_occurrence_id
  FROM training_analysis.measurement t JOIN cdm.measurement r USING (measurement_id)
  UNION ALL
  SELECT 'observation', t.observation_id, t.person_id, t.observation_concept_id, t.observation_date, r.visit_occurrence_id
  FROM training_analysis.observation t JOIN cdm.observation r USING (observation_id)
) e
JOIN training_analysis.visit_occurrence v
  ON v.visit_occurrence_id = e.visit_occurrence_id AND v.person_id = e.person_id;
GRANT SELECT ON training_analysis.visit_linked_event TO omop_reader;
COMMIT;
