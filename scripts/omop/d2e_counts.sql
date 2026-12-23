-- Optional, after Achilles and d2e_training.sql. Use the source's published
-- aggregate counts, respecting Achilles suppression and the vocabulary filter.
BEGIN;
SET LOCAL lock_timeout = '3s';
CREATE VIEW d2e_results.achilles_result_concept_count AS
SELECT r.concept_id, r.record_count, r.descendant_record_count,
       r.person_count, r.descendant_person_count
FROM results.achilles_result_concept_count r
JOIN d2e_training.concept c USING (concept_id);
GRANT SELECT ON d2e_results.achilles_result_concept_count TO d2e_training_reader;
COMMIT;
