-- Resolves source codes to active standard OMOP concepts using the attached
-- read-only vocab.duckdb. Prefers explicit 'Maps to' relationships and falls
-- back to direct standard concepts (helpful on minimal starter vocabularies
-- that omit self-'Maps to' rows). Deduplicates deterministically per
-- (source_vocabulary_id, source_code, target_domain_id).
with via_maps_to as (
    select
        c1.concept_code as source_code,
        c1.concept_id as source_concept_id,
        c1.vocabulary_id as source_vocabulary_id,
        c2.concept_id as target_concept_id,
        c2.concept_name as target_concept_name,
        c2.vocabulary_id as target_vocabulary_id,
        c2.domain_id as target_domain_id,
        1 as mapping_priority
    from {{ ref('stg_vocab_concept') }} as c1
    inner join {{ ref('stg_vocab_concept_relationship') }} as cr
        on c1.concept_id = cr.concept_id_1
        and lower(cr.relationship_id) = 'maps to'
        and cr.invalid_reason is null
    inner join {{ ref('stg_vocab_concept') }} as c2
        on cr.concept_id_2 = c2.concept_id
        and c2.standard_concept = 'S'
        and c2.invalid_reason is null
),
direct_standard as (
    select
        c.concept_code as source_code,
        c.concept_id as source_concept_id,
        c.vocabulary_id as source_vocabulary_id,
        c.concept_id as target_concept_id,
        c.concept_name as target_concept_name,
        c.vocabulary_id as target_vocabulary_id,
        c.domain_id as target_domain_id,
        2 as mapping_priority
    from {{ ref('stg_vocab_concept') }} as c
    where c.standard_concept = 'S'
      and c.invalid_reason is null
),
combined as (
    select * from via_maps_to
    union all
    select * from direct_standard
)
select
    source_code,
    source_concept_id,
    source_vocabulary_id,
    target_concept_id,
    target_concept_name,
    target_vocabulary_id,
    target_domain_id
from combined
qualify row_number() over (
    partition by source_vocabulary_id, source_code, target_domain_id
    order by mapping_priority, target_concept_id
) = 1
