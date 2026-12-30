{% test standard_valid_concept(model, column_name, domain_id) %}
select
    m.{{ column_name }} as invalid_concept_id
from {{ model }} as m
left join {{ ref('stg_vocab_concept') }} as c
    on m.{{ column_name }} = c.concept_id
    and c.standard_concept = 'S'
    and c.invalid_reason is null
    and c.domain_id = '{{ domain_id }}'
where m.{{ column_name }} is not null
  and m.{{ column_name }} <> 0
  and c.concept_id is null
{% endtest %}
