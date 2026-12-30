select 'person' as empty_table where not exists (select 1 from {{ ref('person') }})
union all
select 'observation_period' where not exists (select 1 from {{ ref('observation_period') }})
union all
select 'visit_occurrence' where not exists (select 1 from {{ ref('visit_occurrence') }})
union all
select 'condition_occurrence' where not exists (select 1 from {{ ref('condition_occurrence') }})
union all
select 'drug_exposure' where not exists (select 1 from {{ ref('drug_exposure') }})
union all
select 'cdm_source' where not exists (select 1 from {{ ref('cdm_source') }})
