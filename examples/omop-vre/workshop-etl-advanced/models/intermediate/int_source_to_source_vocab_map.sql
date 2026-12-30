select
    concept_code as source_code,
    vocabulary_id as source_vocabulary_id,
    concept_id as source_concept_id,
    domain_id as source_domain_id
from {{ ref('stg_vocab_concept') }}
qualify row_number() over (
    partition by vocabulary_id, concept_code
    order by case when invalid_reason is null then 0 else 1 end, concept_id
) = 1
