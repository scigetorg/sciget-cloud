"""Run one read-only SQL file when psql is not available. Results go to stdout as CSV.

    /opt/omop-env/bin/python run_sql.py rabbit-target.sql > CDMV5.5.csv

Uses the desktop's PGHOST, PGDATABASE, PGUSER and PGPASSFILE settings. The file
must hold a single statement, either a query or COPY (...) TO STDOUT.
"""

import csv
from pathlib import Path
import re
import sys

import psycopg


def main(path):
    sql = Path(path).read_text(encoding="utf-8")
    body = re.sub(r"\A(\s*--[^\n]*\n)*\s*", "", sql)
    with psycopg.connect() as conn:
        conn.read_only = True
        with conn.cursor() as cur:
            if body[:4].upper() == "COPY":
                with cur.copy(sql) as copy:
                    for chunk in copy:
                        sys.stdout.buffer.write(chunk)
            else:
                cur.execute(sql)
                writer = csv.writer(sys.stdout, lineterminator="\n")
                writer.writerow(c.name for c in cur.description)
                writer.writerows(cur)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])
