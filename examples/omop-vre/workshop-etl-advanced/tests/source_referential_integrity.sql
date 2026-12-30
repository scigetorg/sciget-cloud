-- Fail closed on source-level referential integrity defects BEFORE
-- transformation joins can drop rows or nullify cross-patient visit links.
select
    'stg_encounters' as source_table,
    'unknown_patient' as defect_type,
    e.patient_uuid,
    e.encounter_uuid
from {{ ref('stg_encounters') }} as e
left join {{ ref('stg_patients') }} as p
    on e.patient_uuid = p.patient_uuid
where p.patient_uuid is null

union all

select
    'stg_conditions' as source_table,
    'unknown_patient' as defect_type,
    c.patient_uuid,
    c.encounter_uuid
from {{ ref('stg_conditions') }} as c
left join {{ ref('stg_patients') }} as p
    on c.patient_uuid = p.patient_uuid
where p.patient_uuid is null

union all

select
    'stg_conditions' as source_table,
    case
        when e.encounter_uuid is null then 'dangling_encounter'
        else 'cross_patient_encounter'
    end as defect_type,
    c.patient_uuid,
    c.encounter_uuid
from {{ ref('stg_conditions') }} as c
left join {{ ref('stg_encounters') }} as e
    on c.encounter_uuid = e.encounter_uuid
where c.encounter_uuid is not null
  and (e.encounter_uuid is null or e.patient_uuid <> c.patient_uuid)

union all

select
    'stg_medications' as source_table,
    'unknown_patient' as defect_type,
    m.patient_uuid,
    m.encounter_uuid
from {{ ref('stg_medications') }} as m
left join {{ ref('stg_patients') }} as p
    on m.patient_uuid = p.patient_uuid
where p.patient_uuid is null

union all

select
    'stg_medications' as source_table,
    case
        when e.encounter_uuid is null then 'dangling_encounter'
        else 'cross_patient_encounter'
    end as defect_type,
    m.patient_uuid,
    m.encounter_uuid
from {{ ref('stg_medications') }} as m
left join {{ ref('stg_encounters') }} as e
    on m.encounter_uuid = e.encounter_uuid
where m.encounter_uuid is not null
  and (e.encounter_uuid is null or e.patient_uuid <> m.patient_uuid)
