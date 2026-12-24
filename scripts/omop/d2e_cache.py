"""Build the first Trex cache for the restricted synthetic OMOP dataset.

Run against the private Trex pgwire listener using a local port forward.
psycopg reads connection settings from libpq (PGHOST, PGPORT, PGUSER,
PGDATABASE and PGPASSFILE). Never connect this script to a CDM directly.
"""
import argparse
import re
import uuid


def cache_name(dataset_id):
    """Match sanitizeIdForCacheId in D2E v0.19.0-beta, which names the catalog."""
    name = str(uuid.UUID(dataset_id)).replace("-", "_")
    return f"_{name}" if name[0].isdigit() else name


def build_cache(conn, dataset_id):
    cache = cache_name(dataset_id)
    target = f'"{cache}".d2e_training'

    def execute(statement):
        return conn.execute(statement, prepare=False)

    if execute(
        f"SELECT 1 FROM information_schema.tables WHERE table_catalog='{cache}' "
        "AND table_schema='d2e_training'"
    ).fetchone():
        raise ValueError("Cache already populated. Refusing to overwrite it.")
    tables = execute(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_catalog='synthetic__srcdb' AND table_schema='d2e_training'"
    ).fetchall()
    names = {row[0] for row in tables}
    if not {"person", "drug_exposure", "concept", "concept_synonym"} <= names:
        raise ValueError("Register the restricted connection using code synthetic first.")
    if not all(re.fullmatch("[a-z_]+", name) for name in names):
        raise ValueError("Unexpected table name in training schema")

    execute("BEGIN")
    try:
        execute(f"CREATE SCHEMA IF NOT EXISTS {target}")
        for name in sorted(names):
            execute(f'CREATE TABLE {target}."{name}" AS '
                    f'SELECT * FROM synthetic__srcdb.d2e_training."{name}"')
        count = execute(f"SELECT count(*) FROM {target}.person").fetchone()[0]
        if not count:
            raise ValueError("Empty training dataset")
        execute("COMMIT")
    except Exception:
        execute("ROLLBACK")
        raise
    return count


def index_cache(conn, dataset_id):
    cache = cache_name(dataset_id)

    def execute(statement):
        return conn.execute(statement, prepare=False)

    execute(f'USE "{cache}"')
    execute("LOAD fts")
    execute("ALTER TABLE d2e_training.concept_synonym ADD COLUMN IF NOT EXISTS "
            "fts_document_identifier_id BIGINT")
    execute("UPDATE d2e_training.concept_synonym SET fts_document_identifier_id=rowid+1 "
            "WHERE fts_document_identifier_id IS NULL")
    for table, key, fields in [
        ("concept", "concept_id", "concept_name,concept_code"),
        ("concept_synonym", "fts_document_identifier_id", "concept_synonym_name"),
    ]:
        execute(f"PRAGMA create_fts_index('{cache}.d2e_training.{table}',{key},{fields},"
                "stemmer='english',stopwords='english',ignore='[^a-z0-9]+',"
                "strip_accents=1,lower=1,overwrite=1)")


if __name__ == "__main__":
    import psycopg

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset_id", help="Portal dataset UUID")
    parser.add_argument("--index-only", action="store_true", help="Rebuild the two search indexes")
    args = parser.parse_args()
    with psycopg.connect(autocommit=True) as connection:
        if not args.index_only:
            print("Training subjects", build_cache(connection, args.dataset_id))
        index_cache(connection, args.dataset_id)
