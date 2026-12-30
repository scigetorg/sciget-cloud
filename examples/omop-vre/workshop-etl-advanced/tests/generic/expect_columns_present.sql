{% test expect_columns_present(model, required_columns) %}
with expected(column_name) as (
    {% for col in required_columns %}
    select '{{ col }}' as column_name{% if not loop.last %} union all {% endif %}
    {% endfor %}
),
actual as (
    select lower(column_name) as column_name
    from information_schema.columns
    where table_catalog = '{{ model.database }}'
      and table_schema = '{{ model.schema }}'
      and table_name = '{{ model.identifier }}'
)
select e.column_name as missing_column
from expected as e
left join actual as a
    on lower(e.column_name) = a.column_name
where a.column_name is null
{% endtest %}
