-- Reads only columns shared by both Synthea 3.x (CSIRO) and Synthea 4.0 exports.
select
    trim("PATIENT") as patient_uuid,
    nullif(trim("ENCOUNTER"), '') as encounter_uuid,
    cast(left(trim("START"), 10) as date) as condition_start_date,
    cast(left(nullif(trim("STOP"), ''), 10) as date) as condition_stop_date,
    trim("CODE") as condition_code,
    trim("DESCRIPTION") as condition_description
from read_csv('{{ synthea_csv("conditions.csv") }}', header = true, all_varchar = true)
