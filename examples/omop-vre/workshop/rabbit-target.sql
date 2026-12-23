-- psql -Xq -v ON_ERROR_STOP=1 -f rabbit-target.sql > CDMV5.5.csv
-- Export field definitions only. Rabbit-in-a-Hat accepts the six named columns below.
COPY (
    SELECT upper(table_name) AS "table", column_name AS field,
           CASE WHEN is_nullable = 'NO' THEN 'Yes' ELSE 'No' END AS required,
           upper(CASE data_type WHEN 'character varying' THEN 'varchar(' || character_maximum_length || ')'
                                WHEN 'timestamp without time zone' THEN 'datetime'
                                ELSE data_type END) AS type,
           '' AS description, table_schema AS schema
    FROM information_schema.columns
    WHERE table_schema IN ('cdm', 'vocab') AND table_name NOT LIKE 'sciget_%'
      AND (table_schema = 'vocab' OR table_name NOT IN
           (SELECT table_name FROM information_schema.views WHERE table_schema = 'cdm'))
    ORDER BY table_schema, table_name, ordinal_position
) TO STDOUT WITH CSV HEADER;
