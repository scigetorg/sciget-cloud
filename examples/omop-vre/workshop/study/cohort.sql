-- Cohort: people at their first recorded exposure to one standard drug concept.
-- run_study.R replaces the @parameters with values from the definition file.
-- The rendered copy is published with the results.
--
-- Exact concept only. Descendants, ingredients and combination products are not
-- included. No visit link is used, because most events in this fixture have none.

-- 1. Index date: the earliest record. It is chosen before any eligibility rule,
--    so a later record can never stand in for an ineligible first one.
CREATE TEMP TABLE study_index AS
SELECT person_id, min(drug_exposure_start_date) AS index_date
FROM drug_exposure
WHERE drug_concept_id = @index_drug_concept_id
GROUP BY person_id;

-- 2. Demographics, and the observation period that contains the index date.
--    Starting from person drops observation periods that belong to nobody.
CREATE TEMP TABLE study_candidate AS
SELECT i.person_id,
       i.index_date,
       CASE p.gender_concept_id WHEN 8532 THEN 'Female' WHEN 8507 THEN 'Male' ELSE 'Other or unknown' END AS sex,
       date_part('year', i.index_date) - p.year_of_birth
         - CASE WHEN date_part('month', i.index_date) * 100 + date_part('day', i.index_date)
                   < p.month_of_birth * 100 + p.day_of_birth THEN 1 ELSE 0 END AS age,
       date_diff('day', o.observation_period_start_date, i.index_date) AS prior_days,
       date_diff('day', i.index_date, o.observation_period_end_date) AS future_days
FROM study_index i
JOIN person p ON p.person_id = i.person_id
LEFT JOIN observation_period o
  ON o.person_id = i.person_id
 AND i.index_date BETWEEN o.observation_period_start_date AND o.observation_period_end_date;

-- 3. Final cohort. Both limits are inclusive.
CREATE TEMP TABLE study_cohort AS
SELECT *
FROM study_candidate
WHERE prior_days >= @prior_observation_days
  AND future_days >= @follow_up_days;

-- 4. Descriptive outcome: another record of the same concept on days 1 to
--    @follow_up_days after the index date. Day 0 is not counted.
CREATE TEMP TABLE study_repeat AS
SELECT DISTINCT c.person_id
FROM study_cohort c
JOIN drug_exposure d ON d.person_id = c.person_id
WHERE d.drug_concept_id = @index_drug_concept_id
  AND date_diff('day', c.index_date, d.drug_exposure_start_date) BETWEEN 1 AND @follow_up_days;

-- 5. Listed conditions that start on the index date. One person can have several.
CREATE TEMP TABLE study_condition AS
SELECT DISTINCT c.person_id, o.condition_concept_id
FROM study_cohort c
JOIN condition_occurrence o
  ON o.person_id = c.person_id AND o.condition_start_date = c.index_date
WHERE o.condition_concept_id IN (@index_day_condition_concept_ids);
