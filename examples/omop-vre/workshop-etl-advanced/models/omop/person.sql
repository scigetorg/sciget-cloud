-- Keep synthetic patient UUIDs out of the CDM table; use deterministic integer person_id.
select
    person_id,
    cast(case gender when 'F' then 8532 when 'M' then 8507 else 0 end as integer) as gender_concept_id,
    cast(year(birth_date) as integer) as year_of_birth,
    cast(month(birth_date) as integer) as month_of_birth,
    cast(day(birth_date) as integer) as day_of_birth,
    cast(birth_date as timestamp) as birth_datetime,
    cast(case race
        when 'white' then 8527
        when 'black' then 8516
        when 'asian' then 8515
        when 'native' then 8657
        when 'hawaiian' then 8557
        else 0
    end as integer) as race_concept_id,
    cast(case ethnicity
        when 'hispanic' then 38003563
        when 'nonhispanic' then 38003564
        else 0
    end as integer) as ethnicity_concept_id,
    cast(null as bigint) as location_id,
    cast(null as bigint) as provider_id,
    cast(null as bigint) as care_site_id,
    cast(null as varchar) as person_source_value,
    left(gender, 50) as gender_source_value,
    cast(0 as integer) as gender_source_concept_id,
    left(race, 50) as race_source_value,
    cast(0 as integer) as race_source_concept_id,
    left(ethnicity, 50) as ethnicity_source_value,
    cast(0 as integer) as ethnicity_source_concept_id
from {{ ref('int_person_map') }}
