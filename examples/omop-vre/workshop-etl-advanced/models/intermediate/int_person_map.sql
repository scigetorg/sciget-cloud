-- Deterministic, collision-free positive integer person_id ordered by UUID.
select
    cast(row_number() over (order by patient_uuid) as bigint) as person_id,
    patient_uuid,
    birth_date,
    death_date,
    gender,
    race,
    ethnicity
from {{ ref('stg_patients') }}
