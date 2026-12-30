{# Resolve an Athena vocabulary table from either lock-free Parquet files
   (OMOP_VOCAB_PARQUET_DIR, preferred on read-only NFSv4.2 / S3 CSI mounts)
   or an attached read-only DuckDB catalog (OMOP_VOCAB_DUCKDB). #}
{% macro vocab_source(table_name) -%}
  {%- set allowed_tables = ["concept", "concept_relationship", "vocabulary"] -%}
  {%- if table_name not in allowed_tables -%}
    {{ exceptions.raise_compiler_error("Unsupported vocabulary table: " ~ table_name) }}
  {%- endif -%}
  {%- set parquet_dir = env_var("OMOP_VOCAB_PARQUET_DIR", "") -%}
  {%- if parquet_dir -%}
    {%- set forbidden = ["'", '"', ";", ",", ":", "\\", "*", "?", "[", "]", "\n", "\r", "\t"] -%}
    {%- for ch in forbidden -%}
      {%- if ch in parquet_dir -%}
        {{ exceptions.raise_compiler_error(
            "OMOP_VOCAB_PARQUET_DIR contains forbidden character or DuckDB glob metacharacter.") }}
      {%- endif -%}
    {%- endfor -%}
    {%- if ".." in parquet_dir.split("/") -%}
      {{ exceptions.raise_compiler_error(
          "OMOP_VOCAB_PARQUET_DIR must not contain parent '..' traversal.") }}
    {%- endif -%}
    read_parquet('{{ (parquet_dir ~ "/" ~ table_name ~ ".parquet") | replace("'", "''") }}')
  {%- else -%}
    {%- set vocab_db = env_var("OMOP_VOCAB_DUCKDB", "") -%}
    {%- if not vocab_db -%}
      {{ exceptions.raise_compiler_error(
          "Neither OMOP_VOCAB_PARQUET_DIR nor OMOP_VOCAB_DUCKDB reached dbt. "
          ~ "Run `python3 workshop.py dbt build` instead of calling dbt directly.") }}
    {%- endif -%}
    vocab.main.{{ table_name }}
  {%- endif -%}
{%- endmacro %}
