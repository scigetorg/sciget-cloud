select
    'condition_occurrence' as domain_table,
    c.condition_occurrence_id as event_id,
    c.person_id as event_person_id,
    v.person_id as visit_person_id
from {{ ref('condition_occurrence') }} as c
inner join {{ ref('visit_occurrence') }} as v
    on c.visit_occurrence_id = v.visit_occurrence_id
where c.person_id <> v.person_id

union all

select
    'drug_exposure' as domain_table,
    d.drug_exposure_id as event_id,
    d.person_id as event_person_id,
    v.person_id as visit_person_id
from {{ ref('drug_exposure') }} as d
inner join {{ ref('visit_occurrence') }} as v
    on d.visit_occurrence_id = v.visit_occurrence_id
where d.person_id <> v.person_id
