select
    trim("Id") as patient_uuid,
    cast(left(trim("BIRTHDATE"), 10) as date) as birth_date,
    cast(left(nullif(trim("DEATHDATE"), ''), 10) as date) as death_date,
    upper(trim("GENDER")) as gender,
    lower(coalesce(nullif(trim("RACE"), ''), 'unknown')) as race,
    lower(coalesce(nullif(trim("ETHNICITY"), ''), 'unknown')) as ethnicity
from read_csv('{{ synthea_csv("patients.csv") }}', header = true, all_varchar = true)
