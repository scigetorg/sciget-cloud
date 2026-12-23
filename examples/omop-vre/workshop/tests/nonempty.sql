select 1 as missing_data
where not exists (select 1 from {{ ref('person') }})
   or not exists (select 1 from {{ ref('visit_occurrence') }})
