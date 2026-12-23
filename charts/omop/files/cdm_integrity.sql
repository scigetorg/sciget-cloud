-- Aggregate-only OMOP CDM and vocabulary integrity audit (psql script).
--
-- Changes nothing, so it can run inside BEGIN READ ONLY or as the last step of
-- a seed transaction. Reports what the data supports. It never repairs, guesses
-- or adds clinical links or vocabulary content.
--
-- psql variables (all optional):
--   cdm_schema, vocab_schema       default cdm / vocab
--   integrity_policy               report (default) | enforce
--   min_visit_link_percent         default 90, used for the "blocks" column
-- Sets :integrity_report (JSON text) and :integrity_blockers for the caller.
-- With integrity_policy=enforce, any row with blocks=true raises an exception,
-- which rolls back the surrounding transaction.
\set ON_ERROR_STOP on
\if :{?cdm_schema} \else \set cdm_schema cdm
\endif
\if :{?vocab_schema} \else \set vocab_schema vocab
\endif
\if :{?integrity_policy} \else \set integrity_policy report
\endif
\if :{?min_visit_link_percent} \else \set min_visit_link_percent 90
\endif

WITH
events AS MATERIALIZED (
  SELECT 'condition_occurrence' AS scope, person_id, visit_occurrence_id, condition_start_date AS event_date FROM :"cdm_schema".condition_occurrence
  UNION ALL SELECT 'drug_exposure', person_id, visit_occurrence_id, drug_exposure_start_date FROM :"cdm_schema".drug_exposure
  UNION ALL SELECT 'procedure_occurrence', person_id, visit_occurrence_id, procedure_date FROM :"cdm_schema".procedure_occurrence
  UNION ALL SELECT 'measurement', person_id, visit_occurrence_id, measurement_date FROM :"cdm_schema".measurement
  UNION ALL SELECT 'observation', person_id, visit_occurrence_id, observation_date FROM :"cdm_schema".observation
  UNION ALL SELECT 'device_exposure', person_id, visit_occurrence_id, device_exposure_start_date FROM :"cdm_schema".device_exposure
),
links AS (
  SELECT e.scope,
         count(*) AS total,
         count(*) FILTER (WHERE e.visit_occurrence_id IS NULL) AS no_key,
         count(*) FILTER (WHERE e.visit_occurrence_id IS NOT NULL AND v.visit_occurrence_id IS NULL) AS dangling,
         count(*) FILTER (WHERE v.person_id <> e.person_id) AS other_person,
         count(*) FILTER (WHERE v.person_id = e.person_id) AS linked,
         count(*) FILTER (WHERE v.person_id = e.person_id
                          AND e.event_date NOT BETWEEN v.visit_start_date AND v.visit_end_date) AS outside_dates
  FROM events e
  LEFT JOIN :"cdm_schema".visit_occurrence v ON v.visit_occurrence_id = e.visit_occurrence_id
  GROUP BY e.scope
),
person_rows AS (
  SELECT scope, person_id FROM events
  UNION ALL SELECT 'visit_occurrence', person_id FROM :"cdm_schema".visit_occurrence
  UNION ALL SELECT 'observation_period', person_id FROM :"cdm_schema".observation_period
),
-- is_primary marks the fields that must hold a standard concept.
concept_refs AS (
  SELECT 'person.gender_concept_id' AS scope, false AS is_primary, gender_concept_id AS concept_id, count(*) AS n FROM :"cdm_schema".person GROUP BY 3
  UNION ALL SELECT 'person.race_concept_id', false, race_concept_id, count(*) FROM :"cdm_schema".person GROUP BY 3
  UNION ALL SELECT 'person.ethnicity_concept_id', false, ethnicity_concept_id, count(*) FROM :"cdm_schema".person GROUP BY 3
  UNION ALL SELECT 'observation_period.period_type_concept_id', false, period_type_concept_id, count(*) FROM :"cdm_schema".observation_period GROUP BY 3
  UNION ALL SELECT 'visit_occurrence.visit_concept_id', true, visit_concept_id, count(*) FROM :"cdm_schema".visit_occurrence GROUP BY 3
  UNION ALL SELECT 'visit_occurrence.visit_type_concept_id', false, visit_type_concept_id, count(*) FROM :"cdm_schema".visit_occurrence GROUP BY 3
  UNION ALL SELECT 'condition_occurrence.condition_concept_id', true, condition_concept_id, count(*) FROM :"cdm_schema".condition_occurrence GROUP BY 3
  UNION ALL SELECT 'condition_occurrence.condition_type_concept_id', false, condition_type_concept_id, count(*) FROM :"cdm_schema".condition_occurrence GROUP BY 3
  UNION ALL SELECT 'condition_occurrence.condition_source_concept_id', false, condition_source_concept_id, count(*) FROM :"cdm_schema".condition_occurrence GROUP BY 3
  UNION ALL SELECT 'drug_exposure.drug_concept_id', true, drug_concept_id, count(*) FROM :"cdm_schema".drug_exposure GROUP BY 3
  UNION ALL SELECT 'drug_exposure.drug_type_concept_id', false, drug_type_concept_id, count(*) FROM :"cdm_schema".drug_exposure GROUP BY 3
  UNION ALL SELECT 'drug_exposure.route_concept_id', false, route_concept_id, count(*) FROM :"cdm_schema".drug_exposure GROUP BY 3
  UNION ALL SELECT 'drug_exposure.drug_source_concept_id', false, drug_source_concept_id, count(*) FROM :"cdm_schema".drug_exposure GROUP BY 3
  UNION ALL SELECT 'procedure_occurrence.procedure_concept_id', true, procedure_concept_id, count(*) FROM :"cdm_schema".procedure_occurrence GROUP BY 3
  UNION ALL SELECT 'procedure_occurrence.procedure_type_concept_id', false, procedure_type_concept_id, count(*) FROM :"cdm_schema".procedure_occurrence GROUP BY 3
  UNION ALL SELECT 'procedure_occurrence.procedure_source_concept_id', false, procedure_source_concept_id, count(*) FROM :"cdm_schema".procedure_occurrence GROUP BY 3
  UNION ALL SELECT 'measurement.measurement_concept_id', true, measurement_concept_id, count(*) FROM :"cdm_schema".measurement GROUP BY 3
  UNION ALL SELECT 'measurement.measurement_type_concept_id', false, measurement_type_concept_id, count(*) FROM :"cdm_schema".measurement GROUP BY 3
  UNION ALL SELECT 'measurement.unit_concept_id', false, unit_concept_id, count(*) FROM :"cdm_schema".measurement GROUP BY 3
  UNION ALL SELECT 'measurement.value_as_concept_id', false, value_as_concept_id, count(*) FROM :"cdm_schema".measurement GROUP BY 3
  UNION ALL SELECT 'measurement.measurement_source_concept_id', false, measurement_source_concept_id, count(*) FROM :"cdm_schema".measurement GROUP BY 3
  UNION ALL SELECT 'observation.observation_concept_id', true, observation_concept_id, count(*) FROM :"cdm_schema".observation GROUP BY 3
  UNION ALL SELECT 'observation.observation_type_concept_id', false, observation_type_concept_id, count(*) FROM :"cdm_schema".observation GROUP BY 3
  UNION ALL SELECT 'observation.unit_concept_id', false, unit_concept_id, count(*) FROM :"cdm_schema".observation GROUP BY 3
  UNION ALL SELECT 'observation.value_as_concept_id', false, value_as_concept_id, count(*) FROM :"cdm_schema".observation GROUP BY 3
  UNION ALL SELECT 'observation.observation_source_concept_id', false, observation_source_concept_id, count(*) FROM :"cdm_schema".observation GROUP BY 3
  UNION ALL SELECT 'device_exposure.device_concept_id', true, device_concept_id, count(*) FROM :"cdm_schema".device_exposure GROUP BY 3
  UNION ALL SELECT 'device_exposure.device_type_concept_id', false, device_type_concept_id, count(*) FROM :"cdm_schema".device_exposure GROUP BY 3
),
resolved AS (
  SELECT r.*, c.concept_id IS NOT NULL AS known, c.standard_concept,
         row_number() OVER (PARTITION BY r.scope, c.concept_id IS NULL ORDER BY r.n DESC, r.concept_id) AS rn
  FROM concept_refs r
  LEFT JOIN :"vocab_schema".concept c ON c.concept_id = r.concept_id
  WHERE r.concept_id IS NOT NULL AND r.concept_id <> 0
),
maps_to AS (
  SELECT count(*) AS total,
         count(*) FILTER (WHERE s.concept_id IS NULL OR t.concept_id IS NULL) AS missing_endpoint,
         count(*) FILTER (WHERE t.standard_concept IS DISTINCT FROM 'S') AS not_standard
  FROM :"vocab_schema".concept_relationship cr
  LEFT JOIN :"vocab_schema".concept s ON s.concept_id = cr.concept_id_1
  LEFT JOIN :"vocab_schema".concept t ON t.concept_id = cr.concept_id_2
  WHERE cr.relationship_id = 'Maps to' AND cr.invalid_reason IS NULL
),
report(ord, check_name, scope, total, affected, blocks, detail) AS (
  SELECT 1, 'event_not_linked_to_own_visit', scope, total, total - linked,
         linked * 100.0 < total * :min_visit_link_percent::numeric,
         format('linked %s (%s%%), no key %s, linked outside visit dates %s',
                linked, round(linked * 100.0 / total, 1), no_key, outside_dates)
  FROM links
  UNION ALL
  SELECT 2, 'visit_key_has_no_visit', scope, total, dangling, dangling > 0, NULL FROM links
  UNION ALL
  SELECT 3, 'visit_belongs_to_other_person', scope, total, other_person, other_person > 0, NULL FROM links
  UNION ALL
  SELECT 4, 'person_missing', r.scope, count(*), count(*) FILTER (WHERE p.person_id IS NULL),
         bool_or(p.person_id IS NULL), NULL
  FROM person_rows r LEFT JOIN :"cdm_schema".person p ON p.person_id = r.person_id
  GROUP BY r.scope
  UNION ALL
  SELECT 5, 'concept_missing_from_vocabulary', scope, sum(n)::bigint,
         (coalesce(sum(n) FILTER (WHERE NOT known), 0))::bigint, bool_or(NOT known),
         string_agg(format('%s (%s rows)', concept_id, n), ', ' ORDER BY n DESC, concept_id)
           FILTER (WHERE NOT known AND rn <= 5)
  FROM resolved GROUP BY scope
  UNION ALL
  SELECT 6, 'primary_concept_not_standard', scope, sum(n)::bigint,
         (coalesce(sum(n) FILTER (WHERE known AND standard_concept IS DISTINCT FROM 'S'), 0))::bigint,
         bool_or(known AND standard_concept IS DISTINCT FROM 'S'), NULL
  FROM resolved WHERE is_primary GROUP BY scope
  UNION ALL
  SELECT 7, 'maps_to_endpoint_missing', 'concept_relationship', total, missing_endpoint, missing_endpoint > 0, NULL FROM maps_to
  UNION ALL
  SELECT 8, 'maps_to_target_not_standard', 'concept_relationship', total, not_standard, not_standard > 0, NULL FROM maps_to
  UNION ALL
  SELECT 9, 'source_concept_without_maps_to', 'concept', count(*),
         count(*) FILTER (WHERE m.concept_id_1 IS NULL), false,
         'valid concepts that are neither standard nor classification'
  FROM :"vocab_schema".concept c
  LEFT JOIN (SELECT DISTINCT concept_id_1 FROM :"vocab_schema".concept_relationship
             WHERE relationship_id = 'Maps to' AND invalid_reason IS NULL) m ON m.concept_id_1 = c.concept_id
  WHERE c.standard_concept IS NULL AND c.invalid_reason IS NULL AND c.concept_id <> 0
  UNION ALL
  SELECT 10, 'ancestor_endpoint_missing', 'concept_ancestor', count(*),
         count(*) FILTER (WHERE a.concept_id IS NULL OR d.concept_id IS NULL),
         coalesce(bool_or(a.concept_id IS NULL OR d.concept_id IS NULL), false), NULL
  FROM :"vocab_schema".concept_ancestor ca
  LEFT JOIN :"vocab_schema".concept a ON a.concept_id = ca.ancestor_concept_id
  LEFT JOIN :"vocab_schema".concept d ON d.concept_id = ca.descendant_concept_id
  UNION ALL
  SELECT 11, 'vocabulary_size', 'concept', count(*), 0, false,
         format('%s standard concepts, %s valid Maps to rows',
                count(*) FILTER (WHERE standard_concept = 'S'), (SELECT total FROM maps_to))
  FROM :"vocab_schema".concept
)
SELECT coalesce(jsonb_agg(jsonb_build_object(
           'check', check_name, 'scope', scope, 'total', total,
           'affected', affected, 'blocks', blocks, 'detail', detail)
         ORDER BY ord, scope), '[]'::jsonb)::text AS integrity_report,
       count(*) FILTER (WHERE blocks) AS integrity_blockers
FROM report
\gset

SELECT r."check", r.scope, r.total, r.affected, r.blocks, r.detail
FROM jsonb_to_recordset(:'integrity_report'::jsonb)
  AS r("check" text, scope text, total bigint, affected bigint, blocks boolean, detail text);

SELECT set_config('sciget.integrity_policy', :'integrity_policy', false) AS integrity_policy,
       set_config('sciget.integrity_blockers', :'integrity_blockers', false) AS blocking_findings;
DO $$
BEGIN
  IF current_setting('sciget.integrity_policy') NOT IN ('report', 'enforce') THEN
    RAISE EXCEPTION 'integrity_policy must be report or enforce';
  END IF;
  IF current_setting('sciget.integrity_policy') = 'enforce'
     AND current_setting('sciget.integrity_blockers')::int > 0 THEN
    RAISE EXCEPTION 'CDM integrity policy is enforce and % findings block this dataset',
      current_setting('sciget.integrity_blockers');
  END IF;
END $$;
