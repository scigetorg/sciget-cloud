-- Unmapped clinical source codes ranked by record frequency (input for Usagi
-- mapping or confirming full Athena vocabulary coverage).
with unmapped_conditions as (
    select
        'condition_occurrence' as table_name,
        'SNOMED' as expected_vocabulary_id,
        c.condition_code as source_code,
        max(c.condition_description) as source_description,
        count(*) as record_count,
        count(distinct c.patient_uuid) as person_count
    from {{ ref('stg_conditions') }} as c
    left join {{ ref('int_source_to_standard_vocab_map') }} as std
        on c.condition_code = std.source_code
        and std.source_vocabulary_id = 'SNOMED'
        and std.target_domain_id = 'Condition'
    where std.target_concept_id is null
    group by c.condition_code
),
unmapped_drugs as (
    select
        'drug_exposure' as table_name,
        'RxNorm' as expected_vocabulary_id,
        m.medication_code as source_code,
        max(m.medication_description) as source_description,
        count(*) as record_count,
        count(distinct m.patient_uuid) as person_count
    from {{ ref('stg_medications') }} as m
    left join {{ ref('int_source_to_standard_vocab_map') }} as std
        on m.medication_code = std.source_code
        and std.source_vocabulary_id = 'RxNorm'
        and std.target_domain_id = 'Drug'
    where std.target_concept_id is null
    group by m.medication_code
)
select * from unmapped_conditions
union all
select * from unmapped_drugs
order by record_count desc, table_name, source_code
