select
    trim("PATIENT") as patient_uuid,
    nullif(trim("ENCOUNTER"), '') as encounter_uuid,
    cast(left(trim("START"), 10) as date) as medication_start_date,
    cast(left(nullif(trim("STOP"), ''), 10) as date) as medication_stop_date,
    try_cast(replace(nullif(trim("START"), ''), 'Z', '') as timestamp) as medication_start_datetime,
    try_cast(replace(nullif(trim("STOP"), ''), 'Z', '') as timestamp) as medication_stop_datetime,
    trim("CODE") as medication_code,
    trim("DESCRIPTION") as medication_description,
    try_cast(nullif(trim("DISPENSES"), '') as double) as dispenses
from read_csv('{{ synthea_csv("medications.csv") }}', header = true, all_varchar = true)
