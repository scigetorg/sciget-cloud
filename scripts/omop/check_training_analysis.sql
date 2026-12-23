-- Run as the notebook reader against the synthetic fixture. Return aggregates only.
BEGIN READ ONLY;
SET LOCAL search_path = training_analysis, pg_catalog;
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM person) OR NOT EXISTS (SELECT FROM observation_period)
     OR NOT EXISTS (SELECT FROM condition_occurrence) OR NOT EXISTS (SELECT FROM drug_exposure)
     OR EXISTS (SELECT FROM observation_period o LEFT JOIN person p USING (person_id)
                WHERE p.person_id IS NULL)
     OR EXISTS (SELECT FROM concept WHERE standard_concept IS DISTINCT FROM 'S')
     OR EXISTS (SELECT FROM information_schema.columns WHERE table_schema = 'training_analysis'
                AND column_name LIKE '%source%')
     OR EXISTS (SELECT FROM information_schema.views WHERE table_schema = 'training_analysis'
                AND has_table_privilege(current_user, format('%I.%I', table_schema, table_name), 'INSERT,UPDATE,DELETE'))
  THEN RAISE EXCEPTION 'Training analysis checks failed';
  END IF;
END $$;
SELECT (SELECT count(*) FROM person) AS people,
       (SELECT count(*) FROM observation_period) AS periods,
       (SELECT count(*) FROM cdm.observation_period) AS raw_periods,
       (SELECT count(*) FROM condition_occurrence) AS conditions,
       (SELECT count(*) FROM concept) AS standard_concepts;
SELECT count(DISTINCT person_id) AS people, count(*) AS exposures
FROM drug_exposure WHERE drug_concept_id IN (1112807, 19059056);
COMMIT;
