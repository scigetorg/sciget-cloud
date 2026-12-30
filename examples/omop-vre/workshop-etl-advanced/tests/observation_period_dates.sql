select
    op.observation_period_id,
    op.person_id,
    op.observation_period_start_date,
    op.observation_period_end_date
from {{ ref('observation_period') }} as op
inner join {{ ref('person') }} as p
    on op.person_id = p.person_id
where op.observation_period_end_date < op.observation_period_start_date
   or year(op.observation_period_start_date) < p.year_of_birth
