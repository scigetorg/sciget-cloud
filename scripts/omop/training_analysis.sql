-- Install as omop_etl in the synthetic training database (default schemas).
-- This is a narrow analysis interface, not a second full CDM or an access boundary.
-- Leave raw tables and their quality reports available for ETL exercises.
BEGIN;
SET LOCAL lock_timeout = '3s';
SET LOCAL search_path = pg_catalog;

CREATE SCHEMA IF NOT EXISTS training_analysis AUTHORIZATION omop_etl;
REVOKE ALL ON SCHEMA training_analysis FROM PUBLIC;
CREATE OR REPLACE VIEW training_analysis.concept AS
SELECT concept_id, concept_name, domain_id, vocabulary_id, concept_class_id, standard_concept
FROM vocab.concept
WHERE standard_concept = 'S' AND invalid_reason IS NULL AND concept_id <> 0;

CREATE OR REPLACE VIEW training_analysis.person AS
SELECT p.person_id, p.year_of_birth, g.concept_id AS gender_concept_id,
       r.concept_id AS race_concept_id, e.concept_id AS ethnicity_concept_id
FROM cdm.person p
LEFT JOIN training_analysis.concept g ON g.concept_id = p.gender_concept_id
LEFT JOIN training_analysis.concept r ON r.concept_id = p.race_concept_id
LEFT JOIN training_analysis.concept e ON e.concept_id = p.ethnicity_concept_id;

CREATE OR REPLACE VIEW training_analysis.observation_period AS
SELECT o.observation_period_id, o.person_id, o.observation_period_start_date,
       o.observation_period_end_date
FROM cdm.observation_period o
JOIN training_analysis.person p USING (person_id)
WHERE o.observation_period_start_date <= o.observation_period_end_date;

CREATE OR REPLACE VIEW training_analysis.condition_occurrence AS
SELECT e.condition_occurrence_id, e.person_id, e.condition_concept_id,
       e.condition_start_date, e.condition_end_date
FROM cdm.condition_occurrence e
JOIN training_analysis.person p USING (person_id)
JOIN training_analysis.concept c ON c.concept_id = e.condition_concept_id;

CREATE OR REPLACE VIEW training_analysis.drug_exposure AS
SELECT e.drug_exposure_id, e.person_id, e.drug_concept_id,
       e.drug_exposure_start_date, e.drug_exposure_end_date
FROM cdm.drug_exposure e
JOIN training_analysis.person p USING (person_id)
JOIN training_analysis.concept c ON c.concept_id = e.drug_concept_id;

CREATE OR REPLACE VIEW training_analysis.measurement AS
SELECT e.measurement_id, e.person_id, e.measurement_concept_id,
       e.measurement_date, e.value_as_number, u.concept_id AS unit_concept_id,
       v.concept_id AS value_as_concept_id
FROM cdm.measurement e
JOIN training_analysis.person p USING (person_id)
JOIN training_analysis.concept c ON c.concept_id = e.measurement_concept_id
LEFT JOIN training_analysis.concept u ON u.concept_id = e.unit_concept_id
LEFT JOIN training_analysis.concept v ON v.concept_id = e.value_as_concept_id;

CREATE OR REPLACE VIEW training_analysis.observation AS
SELECT e.observation_id, e.person_id, e.observation_concept_id,
       e.observation_date, e.value_as_number, u.concept_id AS unit_concept_id,
       v.concept_id AS value_as_concept_id
FROM cdm.observation e
JOIN training_analysis.person p USING (person_id)
JOIN training_analysis.concept c ON c.concept_id = e.observation_concept_id
LEFT JOIN training_analysis.concept u ON u.concept_id = e.unit_concept_id
LEFT JOIN training_analysis.concept v ON v.concept_id = e.value_as_concept_id;

CREATE OR REPLACE VIEW training_analysis.procedure_occurrence AS
SELECT e.procedure_occurrence_id, e.person_id, e.procedure_concept_id, e.procedure_date
FROM cdm.procedure_occurrence e
JOIN training_analysis.person p USING (person_id)
JOIN training_analysis.concept c ON c.concept_id = e.procedure_concept_id;

CREATE OR REPLACE VIEW training_analysis.visit_occurrence AS
SELECT e.visit_occurrence_id, e.person_id, e.visit_concept_id, e.visit_start_date, e.visit_end_date
FROM cdm.visit_occurrence e
JOIN training_analysis.person p USING (person_id)
JOIN training_analysis.concept c ON c.concept_id = e.visit_concept_id;

GRANT USAGE ON SCHEMA training_analysis TO omop_reader;
GRANT SELECT ON training_analysis.concept, training_analysis.person,
    training_analysis.observation_period, training_analysis.condition_occurrence,
    training_analysis.drug_exposure, training_analysis.measurement,
    training_analysis.observation, training_analysis.procedure_occurrence,
    training_analysis.visit_occurrence TO omop_reader;
COMMIT;
