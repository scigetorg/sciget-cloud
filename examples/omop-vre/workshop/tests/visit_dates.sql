select v.visit_occurrence_id
from {{ ref('visit_occurrence') }} v
join {{ ref('person') }} p using (person_id)
where v.visit_end_date < v.visit_start_date or year(v.visit_start_date) < p.year_of_birth
