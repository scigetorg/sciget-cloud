{# Stop instead of falling back to the shared CSVs. sciget starts containers with
   a clean environment, so a plain `export SYNTHEA_CSV=...` never reaches dbt. #}
{% macro synthea_csv(filename) -%}
  {%- set directory = env_var("SYNTHEA_CSV", "") -%}
  {%- if not directory -%}
    {{ exceptions.raise_compiler_error(
        "SYNTHEA_CSV did not reach dbt, so the input is unknown. "
        ~ "Run `python3 workshop.py dbt build` instead of calling dbt directly.") }}
  {%- endif -%}
  {{- (directory ~ "/" ~ filename) | replace("'", "''") -}}
{%- endmacro %}
