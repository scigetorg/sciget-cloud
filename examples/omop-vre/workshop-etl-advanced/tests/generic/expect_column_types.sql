{% test expect_column_types(model, column_name, allowed_types) %}
with col_info as (
    select
        column_name,
        upper(data_type) as data_type
    from information_schema.columns
    where table_catalog = '{{ model.database }}'
      and table_schema = '{{ model.schema }}'
      and table_name = '{{ model.identifier }}'
      and lower(column_name) = lower('{{ column_name }}')
)
select
    '{{ column_name }}' as column_name,
    'MISSING' as data_type
where not exists (select 1 from col_info)
union all
select
    column_name,
    data_type
from col_info
where data_type not in (
    {% for t in allowed_types %}'{{ t | upper }}'{% if not loop.last %}, {% endif %}{% endfor %}
)
{% endtest %}
