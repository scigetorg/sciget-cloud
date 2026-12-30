{% test person_completeness(model, threshold=5) %}
with missing_persons as (
    select distinct p.person_id
    from {{ ref('person') }} as p
    left join {{ model }} as m
        on p.person_id = m.person_id
    where m.person_id is null
),
denom as (
    select greatest(count(distinct person_id), 1) as n_persons
    from {{ ref('person') }}
)
select
    count(mp.person_id) as missing_person_count,
    d.n_persons as total_person_count,
    round(100.0 * count(mp.person_id) / d.n_persons, 2) as missing_pct
from denom as d
left join missing_persons as mp
    on true
group by d.n_persons
having 100.0 * count(mp.person_id) / d.n_persons > {{ threshold }}
{% endtest %}
