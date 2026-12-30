-- Reports standard concept mapping coverage per OMOP domain table.
-- On the 445-concept starter vocab.duckdb, condition_occurrence and
-- drug_exposure intentionally exhibit high unmapped rates until full
-- Athena vocabularies (SNOMED + RxNorm) are staged and rebuilt.
with domain_records as (
    select
        'person' as table_name,
        'gender_concept_id' as concept_column,
        gender_concept_id as concept_id,
        gender_source_value as source_code
    from {{ ref('person') }}

    union all

    select
        'visit_occurrence' as table_name,
        'visit_concept_id' as concept_column,
        visit_concept_id as concept_id,
        visit_source_value as source_code
    from {{ ref('visit_occurrence') }}

    union all

    select
        'condition_occurrence' as table_name,
        'condition_concept_id' as concept_column,
        condition_concept_id as concept_id,
        condition_source_value as source_code
    from {{ ref('condition_occurrence') }}

    union all

    select
        'drug_exposure' as table_name,
        'drug_concept_id' as concept_column,
        drug_concept_id as concept_id,
        drug_source_value as source_code
    from {{ ref('drug_exposure') }}
)
select
    table_name,
    concept_column,
    count(*) as total_records,
    sum(case when concept_id <> 0 then 1 else 0 end) as mapped_records,
    sum(case when concept_id = 0 then 1 else 0 end) as unmapped_records,
    round(
        100.0 * sum(case when concept_id <> 0 then 1 else 0 end) / nullif(count(*), 0),
        2
    ) as mapped_pct,
    round(
        100.0 * sum(case when concept_id = 0 then 1 else 0 end) / nullif(count(*), 0),
        2
    ) as unmapped_pct,
    count(distinct source_code) as distinct_source_codes,
    count(distinct case when concept_id = 0 then source_code end) as distinct_unmapped_source_codes
from domain_records
group by table_name, concept_column
order by table_name, concept_column
