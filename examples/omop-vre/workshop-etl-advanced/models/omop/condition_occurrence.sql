-- Uses LEFT JOIN against vocab.duckdb so unmapped source codes remain visible
-- as condition_concept_id = 0 instead of being silently dropped.
select
    cast(
        row_number() over (
            order by p.person_id, c.condition_start_date, c.condition_code, v.visit_occurrence_id
        ) as bigint
    ) as condition_occurrence_id,
    p.person_id,
    cast(coalesce(std.target_concept_id, 0) as integer) as condition_concept_id,
    c.condition_start_date,
    cast(c.condition_start_date as timestamp) as condition_start_datetime,
    c.condition_stop_date as condition_end_date,
    cast(c.condition_stop_date as timestamp) as condition_end_datetime,
    cast(32827 as integer) as condition_type_concept_id,
    cast(0 as integer) as condition_status_concept_id,
    cast(null as varchar) as stop_reason,
    cast(null as bigint) as provider_id,
    v.visit_occurrence_id,
    cast(null as bigint) as visit_detail_id,
    left(c.condition_code, 50) as condition_source_value,
    cast(coalesce(src.source_concept_id, 0) as integer) as condition_source_concept_id,
    cast(null as varchar) as condition_status_source_value
from {{ ref('stg_conditions') }} as c
inner join {{ ref('int_person_map') }} as p
    on c.patient_uuid = p.patient_uuid
left join {{ ref('int_visit_map') }} as v
    on c.encounter_uuid = v.encounter_uuid
    and p.person_id = v.person_id
left join {{ ref('int_source_to_standard_vocab_map') }} as std
    on c.condition_code = std.source_code
    and std.source_vocabulary_id = 'SNOMED'
    and std.target_domain_id = 'Condition'
left join {{ ref('int_source_to_source_vocab_map') }} as src
    on c.condition_code = src.source_code
    and src.source_vocabulary_id = 'SNOMED'
