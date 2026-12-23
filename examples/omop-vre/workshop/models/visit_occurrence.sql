with encounters as (
    select
        hash(id) % 9223372036854775807 as visit_occurrence_id,
        hash(patient) % 9223372036854775807 as person_id,
        case lower(encounterclass)
            when 'inpatient' then 9201
            when 'ambulatory' then 9202
            when 'outpatient' then 9202
            when 'emergency' then 9203
            else 0
        end as visit_concept_id,
        cast(left("START", 10) as date) as visit_start_date,
        cast(left("STOP", 10) as date) as visit_end_date,
        32817 as visit_type_concept_id
    from read_csv('{{ env_var("SYNTHEA_CSV", "/data/omop/etl-source/synthea-100/csv") | replace("'", "''") }}/encounters.csv',
                  header = true, all_varchar = true)
)
select * from encounters
