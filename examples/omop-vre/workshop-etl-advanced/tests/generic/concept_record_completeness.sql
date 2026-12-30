{% test concept_record_completeness(model, column_name, threshold=5) %}
with stats as (
    select
        count(*) as total_rows,
        sum(case when {{ column_name }} = 0 or {{ column_name }} is null then 1 else 0 end) as unmapped_rows
    from {{ model }}
)
select
    total_rows,
    unmapped_rows,
    round(100.0 * unmapped_rows / nullif(total_rows, 0), 2) as unmapped_pct
from stats
where total_rows > 0
  and 100.0 * unmapped_rows / total_rows > {{ threshold }}
{% endtest %}
