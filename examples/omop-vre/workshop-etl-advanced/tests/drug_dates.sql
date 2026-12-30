select
    d.drug_exposure_id,
    d.person_id,
    d.drug_exposure_start_date,
    d.drug_exposure_end_date,
    d.drug_exposure_start_datetime,
    d.drug_exposure_end_datetime
from {{ ref('drug_exposure') }} as d
inner join {{ ref('person') }} as p
    on d.person_id = p.person_id
left join {{ ref('observation_period') }} as op
    on d.person_id = op.person_id
where d.drug_exposure_end_date < d.drug_exposure_start_date
   or (
       d.drug_exposure_start_datetime is not null
       and d.drug_exposure_end_datetime is not null
       and d.drug_exposure_end_datetime < d.drug_exposure_start_datetime
   )
   or year(d.drug_exposure_start_date) < p.year_of_birth
   or op.observation_period_id is null
   or d.drug_exposure_start_date < op.observation_period_start_date
   or d.drug_exposure_start_date > op.observation_period_end_date
