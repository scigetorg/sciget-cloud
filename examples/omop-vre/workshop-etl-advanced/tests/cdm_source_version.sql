select
    count(*) as row_count,
    min(cdm_version) as cdm_version,
    min(cdm_version_concept_id) as cdm_version_concept_id
from {{ ref('cdm_source') }}
having count(*) <> 1
    or min(cdm_version) <> 'v5.5'
    or min(cdm_version_concept_id) <> 798878
