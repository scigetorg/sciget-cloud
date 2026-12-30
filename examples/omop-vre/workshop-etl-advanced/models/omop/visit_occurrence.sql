select
    visit_occurrence_id,
    person_id,
    cast(visit_concept_id as integer) as visit_concept_id,
    visit_start_date,
    visit_start_datetime,
    visit_end_date,
    visit_end_datetime,
    cast(32827 as integer) as visit_type_concept_id,
    cast(null as bigint) as provider_id,
    cast(null as bigint) as care_site_id,
    left(visit_source_value, 50) as visit_source_value,
    cast(0 as integer) as visit_source_concept_id,
    cast(0 as integer) as admitted_from_concept_id,
    cast(null as varchar) as admitted_from_source_value,
    cast(0 as integer) as discharged_to_concept_id,
    cast(null as varchar) as discharged_to_source_value,
    cast(
        lag(visit_occurrence_id) over (
            partition by person_id
            order by visit_start_date, visit_start_datetime, visit_occurrence_id
        ) as bigint
    ) as preceding_visit_occurrence_id
from {{ ref('int_visit_map') }}
