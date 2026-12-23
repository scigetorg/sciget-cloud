-- Keep the synthetic UUID only in the join expression. No names or source values.
select
    hash(id) % 9223372036854775807 as person_id,
    case gender when 'F' then 8532 when 'M' then 8507 else 0 end as gender_concept_id,
    year(cast(birthdate as date)) as year_of_birth,
    0 as race_concept_id,
    0 as ethnicity_concept_id
from read_csv('{{ env_var("SYNTHEA_CSV", "/data/omop/etl-source/synthea-100/csv") | replace("'", "''") }}/patients.csv',
              header = true, all_varchar = true)
