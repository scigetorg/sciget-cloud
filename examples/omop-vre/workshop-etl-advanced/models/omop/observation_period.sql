with event_bounds as (
    select
        person_id,
        visit_start_date as start_date,
        visit_end_date as end_date
    from {{ ref('visit_occurrence') }}

    union all

    select
        person_id,
        condition_start_date as start_date,
        coalesce(condition_end_date, condition_start_date) as end_date
    from {{ ref('condition_occurrence') }}

    union all

    select
        person_id,
        drug_exposure_start_date as start_date,
        drug_exposure_end_date as end_date
    from {{ ref('drug_exposure') }}
),
per_person as (
    select
        person_id,
        min(start_date) as observation_period_start_date,
        max(greatest(start_date, end_date)) as observation_period_end_date
    from event_bounds
    group by person_id
)
select
    cast(row_number() over (order by person_id) as bigint) as observation_period_id,
    person_id,
    observation_period_start_date,
    observation_period_end_date,
    cast(32882 as integer) as period_type_concept_id
from per_person
