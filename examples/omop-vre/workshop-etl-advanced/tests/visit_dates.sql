select
    v.visit_occurrence_id,
    v.person_id,
    v.visit_start_date,
    v.visit_end_date,
    v.visit_start_datetime,
    v.visit_end_datetime
from {{ ref('visit_occurrence') }} as v
inner join {{ ref('person') }} as p
    on v.person_id = p.person_id
left join {{ ref('observation_period') }} as op
    on v.person_id = op.person_id
where v.visit_end_date < v.visit_start_date
   or (
       v.visit_start_datetime is not null
       and v.visit_end_datetime is not null
       and v.visit_end_datetime < v.visit_start_datetime
   )
   or year(v.visit_start_date) < p.year_of_birth
   or op.observation_period_id is null
   or v.visit_start_date < op.observation_period_start_date
   or v.visit_start_date > op.observation_period_end_date
