-- Teaching queries for the synthetic GiBleed fixture. Aggregates only, read only.
-- Run as omop_reader after check_training_longitudinal.sql passes.
-- The people are synthetic: results teach method, not drug safety.
\set ON_ERROR_STOP on
\if :{?target_schema} \else \set target_schema training_longitudinal
\endif
BEGIN READ ONLY;
SET LOCAL search_path = :"target_schema", pg_catalog;

\echo '1. First exposure to the aspirin 81 MG tablet (19059056) and follow-up'
WITH first_use AS (
  SELECT DISTINCT ON (person_id) person_id, days_to_period_end
  FROM event_timeline WHERE domain = 'drug' AND concept_id = 19059056
  ORDER BY person_id, event_date, event_id
)
SELECT count(*) AS people, min(days_to_period_end) AS min_follow_up_days,
       percentile_disc(0.5) WITHIN GROUP (ORDER BY days_to_period_end) AS median_follow_up_days
FROM first_use;

\echo '2. New celecoxib (1118084) or diclofenac (1124300) users: GI hemorrhage (192671) in days 1 to 365'
-- Requires 365 days of observation before and after the first use and no
-- hemorrhage recorded up to and including the day of first use.
WITH first_use AS (
  SELECT DISTINCT ON (person_id) person_id, concept_id, event_date, days_since_period_start, days_to_period_end
  FROM event_timeline WHERE domain = 'drug' AND concept_id IN (1118084, 1124300)
  ORDER BY person_id, event_date, event_id
), bleeds AS (
  SELECT f.person_id, bool_or(t.event_date <= f.event_date) AS prior,
         bool_or(t.event_date BETWEEN f.event_date + 1 AND f.event_date + 365) AS within_year
  FROM first_use f JOIN event_timeline t USING (person_id)
  WHERE t.domain = 'condition' AND t.concept_id = 192671 GROUP BY f.person_id
), flags AS (
  SELECT f.*, coalesce(b.prior, false) AS prior, coalesce(b.within_year, false) AS within_year,
         f.days_since_period_start >= 365 AND f.days_to_period_end >= 365 AS observed
  FROM first_use f LEFT JOIN bleeds b USING (person_id)
)
SELECT concept_id AS first_drug, count(*) AS new_users,
       count(*) FILTER (WHERE NOT observed) AS insufficient_observation,
       count(*) FILTER (WHERE observed AND prior) AS prior_hemorrhage,
       count(*) FILTER (WHERE observed AND NOT prior) AS eligible,
       count(*) FILTER (WHERE observed AND NOT prior AND within_year) AS hemorrhage_within_year
FROM flags GROUP BY concept_id ORDER BY concept_id;

\echo '3. How much would a visit-linked analysis see? Compare before trusting it.'
SELECT t.domain, count(*) AS usable_events,
       count(*) FILTER (WHERE visit_link_status = 'linked') AS verified_visit_link,
       count(*) FILTER (WHERE visit_link_status IN ('no_key', 'visit_not_supplied')) AS visit_unknown,
       count(*) FILTER (WHERE visit_link_status IN ('visit_of_other_person', 'visit_excluded', 'outside_visit_dates')) AS link_rejected
FROM event_timeline t GROUP BY t.domain ORDER BY t.domain;

\echo '4. Day of visit on which verified events were recorded'
SELECT domain, days_since_visit_start, count(*) AS events, count(DISTINCT visit_occurrence_id) AS visits
FROM visit_linked_event GROUP BY 1, 2 ORDER BY 1, 2;
COMMIT;
