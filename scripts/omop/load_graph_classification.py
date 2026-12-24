"""Load omop-graph's packaged relationship classification for Groundworkers.

Without cdm.relationship_class and cdm.relationship_mapping, Groundworkers
hides every tool backed by omop_graph, including concept_get and
system_vocabulary_catalogue.

Run inside the pinned Groundworkers image as omop_etl. Connection settings come
from libpq (PGHOST, PGPORT, PGDATABASE, PGUSER, PGPASSFILE):

  docker run --rm -e PGHOST -e PGPORT -e PGDATABASE=omop_cdm -e PGUSER=omop_etl \\
    -e PGPASSFILE=/run/pgpass -v "$PGPASSFILE:/run/pgpass:ro" \\
    -v "$PWD/scripts/omop:/scripts:ro" --entrypoint python \\
    ghcr.io/neurodesk/groundworkers@sha256:0a81d96d30c0e65950b0d85afd32734084684aefef14717a3a83e43ba8b709cf \\
    /scripts/load_graph_classification.py            # plan: load, check, roll back
    ... /scripts/load_graph_classification.py --apply  # commit

`omop-graph relationship-classification` cannot be used on this CDM. It claims
the schemas in a registry, rejects older relationship names, and declares a
foreign key to vocab.relationship. The seed Job creates no primary key for that
key to reference, and its TRUNCATE would fail if the key existed.

Run this again after a reseed of the synthetic starter set. Start a fresh
Groundworkers session afterwards.
To undo, as omop_etl:
  DROP TABLE cdm.relationship_mapping, cdm.relationship_class;
  DROP TYPE cdm.predicatekind;
"""
import argparse
import re

OMOP_GRAPH_VERSION = "5.0.0"
MARKER = "sciget synthetic omop-graph classification v1"


def preflight(connection, sa):
    """Refuse any other target and protect tables created by other tools."""
    row = connection.execute(sa.text("""
        SELECT current_database(), current_user,
               (SELECT value FROM cdm.sciget_vre_metadata WHERE key='data_classification'),
               (SELECT count(*) FROM vocab.concept),
               (SELECT count(*) FROM vocab.relationship)
    """)).one()
    if tuple(row) != ("omop_cdm", "omop_etl", "synthetic-and-open-only", 445, 480):
        raise RuntimeError("Expected omop_etl and the synthetic starter database")
    existing = list(connection.execute(sa.text("""
        SELECT c.relkind, pg_get_userbyid(c.relowner), obj_description(c.oid, 'pg_class')
        FROM pg_catalog.pg_class c
        WHERE c.relnamespace = 'cdm'::regnamespace
          AND c.relname IN ('relationship_class','relationship_mapping')
    """)))
    if existing and (len(existing) != 2 or any(
        tuple(entry) != ("r", "omop_etl", MARKER) for entry in existing
    )):
        raise RuntimeError("Refusing to replace a partial or unrecognized classification")


def align_names(relationships, stock_names):
    """Use the stock name where the CDM only adds a vocabulary, as in "Has method (SNOMED)".

    Any other difference is left for the library's own check to reject.
    """
    aligned, changed = {}, []
    for rid, (name, reverse) in relationships.items():
        stock = stock_names.get(rid)
        if stock is not None and name != stock and re.sub(r" \([^()]+\)$", "", name) == stock:
            changed.append(rid)
            name = stock
        aligned[rid] = (name, reverse)
    return aligned, sorted(changed)


def load(connection, reader):
    """Converge both tables to the packaged classification in the open transaction."""
    import sqlalchemy as sa
    from omop_alchemy.cdm.model.vocabulary.relationship import Relationship
    from omop_graph.cli import packaged_predicate_csv_dir
    from omop_graph.extensions.classification_data import (
        check_mapping_against_cdm,
        read_classification_files,
    )
    from omop_graph.extensions.relationship_classification import (
        HierarchyDirection,
        PredicateKind,
        RelationshipClass,
        RelationshipMapping,
        load_relationship_mapping,
    )
    from sqlalchemy.orm import Session

    classes, mapping = read_classification_files(packaged_predicate_csv_dir())
    relationships = {
        rid: (name, reverse)
        for rid, name, reverse in connection.execute(
            sa.select(
                Relationship.relationship_id,
                Relationship.relationship_name,
                Relationship.reverse_relationship_id,
            )
        )
    }
    relationships, renamed = align_names(
        relationships, dict(zip(mapping["relationship_id"], mapping["r_name"]))
    )
    report = check_mapping_against_cdm(mapping, relationships)
    if report.unclassified:
        raise RuntimeError("The starter vocabulary has unclassified relationships")
    print(f"{len(renamed)} CDM names differ only by a vocabulary suffix: {renamed}")
    print(f"{len(report.unclassified)} CDM relationships are unclassified: {report.unclassified}")
    print(f"{len(report.unknown_ids)} stock relationships are not in this CDM and are skipped")

    class_rows = [
        {**row, "predicate_kind": PredicateKind(row["predicate_kind"])}
        for row in classes.to_dict("records")
    ]
    mapping_rows = [
        {
            "relationship_id": row["relationship_id"],
            "predicate_kind": PredicateKind(row["predicate_kind"]),
            "predicate_subkind": row["predicate_subkind"],
            "direction": HierarchyDirection(row["direction"])
            if isinstance(row["direction"], str)
            else None,
            "generalises": bool(row["generalises"]),
        }
        for row in mapping.to_dict("records")
        if row["relationship_id"] in relationships
    ]

    class_table, mapping_table = RelationshipClass.__table__, RelationshipMapping.__table__
    if len(class_rows) != 31 or len(mapping_rows) != len(relationships):
        raise RuntimeError("Incomplete packaged relationship classification")
    class_table.c.predicate_kind.type.create(connection, checkfirst=True)
    for table in (class_table, mapping_table):
        # Keep the key between the two new tables, never the one to vocab.relationship.
        keys = [k for k in table.foreign_key_constraints if k.referred_table is class_table]
        connection.execute(
            sa.schema.CreateTable(table, if_not_exists=True, include_foreign_key_constraints=keys)
        )
    connection.execute(sa.delete(mapping_table))
    connection.execute(sa.delete(class_table))
    connection.execute(sa.insert(class_table), class_rows)
    connection.execute(sa.insert(mapping_table), mapping_rows)

    with Session(bind=connection) as session:
        loaded = load_relationship_mapping(session)
    if set(loaded) != {row["relationship_id"] for row in mapping_rows}:
        raise RuntimeError("Groundworkers would not read back the loaded classification")
    schema = connection.get_execution_options()["schema_translate_map"]["primary"]
    quote = connection.dialect.identifier_preparer.quote
    for table in (class_table, mapping_table):
        name = f"{quote(schema)}.{table.name}"
        connection.exec_driver_sql(f"COMMENT ON TABLE {name} IS '{MARKER}'")
        if not connection.scalar(
            sa.text("SELECT has_table_privilege(:role, :name, 'SELECT')"),
            {"role": reader, "name": name},
        ):
            raise RuntimeError(f"{reader} cannot SELECT from {name}; run this as omop_etl")
    print(f"{len(class_rows)} classes and {len(mapping_rows)} relationship mappings loaded")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--apply", action="store_true", help="commit; default is to roll back")
    args = parser.parse_args()

    from importlib.metadata import version

    import sqlalchemy as sa

    if version("omop-graph") != OMOP_GRAPH_VERSION:
        parser.error(f"needs omop-graph {OMOP_GRAPH_VERSION}, found {version('omop-graph')}")
    engine = sa.create_engine(
        "postgresql+psycopg://",
        execution_options={
            "schema_translate_map": {"primary": "cdm", "vocab": "vocab"}
        },
    )
    with engine.connect() as connection, connection.begin() as transaction:
        connection.execute(sa.text("SET LOCAL lock_timeout = '3s'"))
        connection.execute(sa.text("SET LOCAL statement_timeout = '30s'"))
        connection.execute(sa.text("SELECT pg_advisory_xact_lock(hashtext('sciget.omop_graph'))"))
        preflight(connection, sa)
        load(connection, "omop_reader")
        if not args.apply:
            transaction.rollback()
    print("APPLIED" if args.apply else "PLAN ONLY: rolled back. Pass --apply to commit.")


if __name__ == "__main__":
    main()
