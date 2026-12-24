# Check the Groundworkers vocabulary tools

Use this operator check on the synthetic GiBleed starter dataset only.
The desktop can start the local Groundworkers process even when its
vocabulary tools are unavailable. A successful connection alone is
insufficient for a mapping exercise.

## Before the check

Use an OMOP desktop with Groundworkers 0.19.1 in the catalogue. The
`agentAssetsJob` must have published its read-only TOML file with one
`omop_reader` connection, the `cdm` and `vocab` schemas and stdio transport.
Use the normal desktop database mount. Keep passwords out of the TOML,
the repository and the command line.

The check uses the local launcher without an AI client. It makes no model
requests. It does not enable Study Agent or authorize a language model.
Keep external services disabled until the approved service, model, access
controls and permitted data flow have been confirmed.

## Prepare the relationship metadata

Take a verified backup first. Use the pinned image and the operator command
in [the loader](../scripts/omop/load_graph_classification.py). The connection
must use the ETL owner on the synthetic starter database. Keep this separate
from the desktop's reader credentials. The default plan runs in a transaction
and rolls back. Confirm the plan finds 31 classes, 480 relationship mappings
and no unclassified relationships before using `--apply`.

The loader uses the omop-graph 5.0.0 classification files. It strips a trailing
vocabulary label for comparison only when the result exactly matches the stock
name for that relationship ID. It does not rewrite the supplied vocabulary.
The two classification tables reference each other via a foreign key. The
loader checks the mapping against the source in the transaction because the
starter vocabulary has no unique key on `relationship_id`. Repeat the check
after reseeding. The loader refuses to replace unmarked or partial tables.

## Run in a test desktop

From a checkout, set the switches for this command only.

```bash
OMOP_AGENTS_ENABLE=1 OMOP_GROUNDWORKERS_TRANSPORT=stdio \
OMOP_GROUNDWORKERS_VERSION=0.19.1 \
  /opt/omop-env/bin/python -I scripts/omop/check_groundworkers.py
```

The launcher checks the mounted configuration. The smoke test verifies the
MCP handshake, checks the tool list for read-only annotations and calls only
the catalogue and concept lookup tools. The server must report 445 concepts,
resolve the RxNorm aspirin ingredient (1112807), and return `NOT_FOUND` for
32020. The aspirin tablet used in the workshop is a different concept (19059056).

An exit code of 2 means a prerequisite was missing. Code 1 means a check
failed. Code 0 means the two local vocabulary tools passed. It does not
verify mapping fidelity, embedding search, study design or model access.

If the catalogue or lookup tool is missing, confirm the database connection
from the desktop and check that the reader can see the vocabulary and any
required omop-graph relationship metadata. The starter load alone does not
install those extensions. Do not give the desktop write access, substitute
empty tables or add a fake concept to make the check pass.
