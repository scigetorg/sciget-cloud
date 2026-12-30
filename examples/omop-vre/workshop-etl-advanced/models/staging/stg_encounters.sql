select
    trim("Id") as encounter_uuid,
    trim("PATIENT") as patient_uuid,
    cast(left(trim("START"), 10) as date) as encounter_start_date,
    coalesce(
        cast(left(nullif(trim("STOP"), ''), 10) as date),
        cast(left(trim("START"), 10) as date)
    ) as encounter_stop_date,
    try_cast(replace(nullif(trim("START"), ''), 'Z', '') as timestamp) as encounter_start_datetime,
    try_cast(
        replace(coalesce(nullif(trim("STOP"), ''), nullif(trim("START"), '')), 'Z', '')
        as timestamp
    ) as encounter_stop_datetime,
    lower(coalesce(nullif(trim("ENCOUNTERCLASS"), ''), 'unknown')) as encounter_class,
    trim("CODE") as encounter_code,
    trim("DESCRIPTION") as encounter_description
from read_csv('{{ synthea_csv("encounters.csv") }}', header = true, all_varchar = true)
