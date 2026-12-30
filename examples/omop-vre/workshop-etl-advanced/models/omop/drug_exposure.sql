-- Uses LEFT JOIN against vocab.duckdb so unmapped RxNorm codes remain visible
-- as drug_concept_id = 0 instead of being silently dropped.
select
    cast(
        row_number() over (
            order by p.person_id, m.medication_start_date, m.medication_code, v.visit_occurrence_id
        ) as bigint
    ) as drug_exposure_id,
    p.person_id,
    cast(coalesce(std.target_concept_id, 0) as integer) as drug_concept_id,
    m.medication_start_date as drug_exposure_start_date,
    coalesce(m.medication_start_datetime, cast(m.medication_start_date as timestamp)) as drug_exposure_start_datetime,
    coalesce(m.medication_stop_date, m.medication_start_date) as drug_exposure_end_date,
    coalesce(
        m.medication_stop_datetime,
        cast(coalesce(m.medication_stop_date, m.medication_start_date) as timestamp)
    ) as drug_exposure_end_datetime,
    m.medication_stop_date as verbatim_end_date,
    cast(32838 as integer) as drug_type_concept_id,
    cast(null as varchar) as stop_reason,
    cast(null as integer) as refills,
    cast(m.dispenses as double) as quantity,
    cast(
        case
            when m.medication_stop_date is not null
             and m.medication_stop_date >= m.medication_start_date
            then datediff('day', m.medication_start_date, m.medication_stop_date)
            else null
        end as integer
    ) as days_supply,
    cast(null as varchar) as sig,
    cast(0 as integer) as route_concept_id,
    cast(null as varchar) as lot_number,
    cast(null as bigint) as provider_id,
    v.visit_occurrence_id,
    cast(null as bigint) as visit_detail_id,
    left(m.medication_code, 50) as drug_source_value,
    cast(coalesce(src.source_concept_id, 0) as integer) as drug_source_concept_id,
    cast(null as varchar) as route_source_value,
    cast(null as varchar) as dose_unit_source_value
from {{ ref('stg_medications') }} as m
inner join {{ ref('int_person_map') }} as p
    on m.patient_uuid = p.patient_uuid
left join {{ ref('int_visit_map') }} as v
    on m.encounter_uuid = v.encounter_uuid
    and p.person_id = v.person_id
left join {{ ref('int_source_to_standard_vocab_map') }} as std
    on m.medication_code = std.source_code
    and std.source_vocabulary_id = 'RxNorm'
    and std.target_domain_id = 'Drug'
left join {{ ref('int_source_to_source_vocab_map') }} as src
    on m.medication_code = src.source_code
    and src.source_vocabulary_id = 'RxNorm'
