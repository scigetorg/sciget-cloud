select
    c.condition_occurrence_id,
    c.person_id,
    c.condition_start_date,
    c.condition_end_date
from {{ ref('condition_occurrence') }} as c
inner join {{ ref('person') }} as p
    on c.person_id = p.person_id
left join {{ ref('observation_period') }} as op
    on c.person_id = op.person_id
where (c.condition_end_date is not null and c.condition_end_date < c.condition_start_date)
   or year(c.condition_start_date) < p.year_of_birth
   or op.observation_period_id is null
   or c.condition_start_date < op.observation_period_start_date
   or c.condition_start_date > op.observation_period_end_date
