select
    cast(row_number() over (order by e.encounter_uuid) as bigint) as visit_occurrence_id,
    e.encounter_uuid,
    p.person_id,
    case e.encounter_class
        when 'inpatient' then 9201
        when 'ambulatory' then 9202
        when 'outpatient' then 9202
        when 'wellness' then 9202
        when 'home' then 9202
        when 'virtual' then 9202
        when 'emergency' then 9203
        when 'urgentcare' then 9203
        else 0
    end as visit_concept_id,
    e.encounter_start_date as visit_start_date,
    e.encounter_start_datetime as visit_start_datetime,
    e.encounter_stop_date as visit_end_date,
    e.encounter_stop_datetime as visit_end_datetime,
    e.encounter_class as visit_source_value
from {{ ref('stg_encounters') }} as e
inner join {{ ref('int_person_map') }} as p
    on e.patient_uuid = p.patient_uuid
