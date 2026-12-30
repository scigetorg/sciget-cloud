-- Reconcile staging and OMOP target row counts so joins never silently drop
-- or fan out clinical records.
with checks as (
    select
        'person' as target_table,
        (select count(*) from {{ ref('stg_patients') }}) as source_rows,
        (select count(*) from {{ ref('person') }}) as target_rows

    union all

    select
        'visit_occurrence' as target_table,
        (select count(*) from {{ ref('stg_encounters') }}) as source_rows,
        (select count(*) from {{ ref('visit_occurrence') }}) as target_rows

    union all

    select
        'condition_occurrence' as target_table,
        (select count(*) from {{ ref('stg_conditions') }}) as source_rows,
        (select count(*) from {{ ref('condition_occurrence') }}) as target_rows

    union all

    select
        'drug_exposure' as target_table,
        (select count(*) from {{ ref('stg_medications') }}) as source_rows,
        (select count(*) from {{ ref('drug_exposure') }}) as target_rows
)
select
    target_table,
    source_rows,
    target_rows
from checks
where source_rows <> target_rows
