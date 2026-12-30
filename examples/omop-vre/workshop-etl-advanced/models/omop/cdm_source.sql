with vocab_meta as (
    select
        max(case when vocabulary_id = 'None' then vocabulary_version end) as vocabulary_version
    from {{ ref('stg_vocab_vocabulary') }}
),
cdm_ver as (
    select
        max(concept_id) as cdm_version_concept_id
    from {{ ref('stg_vocab_concept') }}
    where vocabulary_id = 'CDM'
      and concept_code = 'CDM v5.5'
)
select
    'SciGet OMOP Advanced Synthea ETL' as cdm_source_name,
    'SYNTHEA_ADV' as cdm_source_abbreviation,
    'SciGet Cloud Workshop' as cdm_holder,
    'Offline multi-table Synthea-to-OMOP CDM v5.5 dbt ETL with dqdbt-style quality checks.' as source_description,
    'https://synthetichealth.github.io/synthea/' as source_documentation_reference,
    'examples/omop-vre/workshop-etl-advanced' as cdm_etl_reference,
    current_date as source_release_date,
    current_date as cdm_release_date,
    'v5.5' as cdm_version,
    cast(coalesce(cdm_ver.cdm_version_concept_id, 798878) as integer) as cdm_version_concept_id,
    coalesce(nullif(trim(vocab_meta.vocabulary_version), ''), 'unknown') as vocabulary_version,
    cast(null as varchar) as cdm_release_identifier
from vocab_meta
cross join cdm_ver
