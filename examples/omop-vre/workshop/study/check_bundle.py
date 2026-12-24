#!/usr/bin/env python3
"""Check a published study bundle without opening the database.

    python3 study/check_bundle.py study-output/first-aspirin-81mg
    python3 study/check_bundle.py BUNDLE --same-as ANOTHER_BUNDLE

It confirms that the bundle holds only the expected aggregate files, that they
have not changed since they were written, that the counts add up and that small
counts are hidden. --same-as also confirms that two runs are identical. A pass
does not prove who made the bundle. To confirm that, rerun the study.
Only the Python standard library is needed.
"""

import argparse
import csv
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys

STUDY = Path(__file__).resolve().parent
MIN_CELL = 5
HIDDEN = "suppressed"
HEADERS = {
    "attrition": ["step", "rule", "people", "excluded"],
    "characteristics": ["variable", "level", "people", "denominator", "percent"],
    "age_summary": ["people", "lower_quartile", "median", "upper_quartile"],
    "index_day_conditions": ["concept_id", "concept_name", "people", "denominator", "percent"],
    "repeat_records": ["sex", "people", "denominator", "percent"],
    "checks": ["check", "observed", "expected"],
    "environment": ["component", "version"],
    "manifest": ["file", "sha256"],
}
RESULTS = list(HEADERS)[:5]
FILES = {f"{name}.csv" for name in HEADERS} | {"definition.json", "cohort.sql", "report.html"}
SETTINGS = ["index_drug_concept_id", "prior_observation_days", "follow_up_days", "index_day_condition_concept_ids"]
LEVELS = {
    "Sex": ["Female", "Male", "Other or unknown"],
    "Age at index date": ["0 to 4", "5 to 9", "10 to 17", "18 or over"],
    "Year of index date": ["Before 1950", "1950 to 1969", "1970 or later"],
}


class Problem(Exception):
    pass


def need(condition, message):
    if not condition:
        raise Problem(message)


def table(folder, name):
    with (folder / f"{name}.csv").open(newline="", encoding="utf-8") as handle:
        rows = list(csv.reader(handle))
    need(rows and rows[0] == HEADERS[name], f"{name}.csv has unexpected columns")
    need(all(len(row) == len(rows[0]) for row in rows), f"{name}.csv has an uneven row")
    return [dict(zip(rows[0], row)) for row in rows[1:]]


def number(text, where):
    need(re.fullmatch(r"0|[1-9][0-9]*", text), f"{where}: '{text}' is not a count")
    return int(text)


def visible(value, where):
    need(not 0 < value < MIN_CELL, f"{where}: a count from 1 to {MIN_CELL - 1} is visible")
    return value


def share(row, where):
    """Check one people/denominator/percent row and return the two counts."""
    people = visible(number(row["people"], where), where)
    total = number(row["denominator"], where)
    need(people <= total and total > 0, f"{where}: {people} people out of {total}")
    need(re.fullmatch(r"[0-9]+\.[0-9]", row["percent"]) and abs(float(row["percent"]) - 100 * people / total) < 0.0501,
         f"{where}: percent does not match the counts")
    return people, total


class ReportScan(HTMLParser):
    """Find anything in the report that would load from outside the file."""

    def __init__(self):
        super().__init__()
        self.external = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name in {"src", "href", "srcset", "action", "data", "poster"} and value and not value.startswith(("#", "data:")):
                self.external.append(value)
        if tag in {"iframe", "object", "embed", "form", "base"}:
            self.external.append(f"<{tag}>")


def check_bundle(folder):
    need(folder.is_dir() and not folder.is_symlink(), f"{folder} is not a folder")
    # JupyterLab saves a checkpoint even when the learner just opens the
    # HTML report. Never exempt an unchecked directory from the file audit.
    checkpoints = folder / ".ipynb_checkpoints"
    entries = [entry for entry in folder.iterdir() if entry != checkpoints]
    names = {entry.name for entry in entries}
    need(names == FILES, f"unexpected or missing files: {', '.join(sorted(names ^ FILES))}")
    need(all(entry.is_file() and not entry.is_symlink() for entry in entries), "the bundle may hold only ordinary files")
    need(not checkpoints.is_symlink(), "unexpected checkpoint link")
    if checkpoints.exists():
        need(checkpoints.is_dir(), "unexpected checkpoint file")
        allowed = {f"{Path(name).stem}-checkpoint{Path(name).suffix}": folder / name for name in FILES}
        for item in checkpoints.iterdir():
            need(item.name in allowed and not item.is_symlink() and item.is_file(),
                 "unexpected entry in .ipynb_checkpoints")
            original = allowed[item.name]
            need(item.stat().st_size == original.stat().st_size and item.read_bytes() == original.read_bytes(),
                 "checkpoint differs from the published file")

    manifest = table(folder, "manifest")
    need(sorted(row["file"] for row in manifest) == sorted(FILES - {"manifest.csv"}), "the manifest does not list every file once")
    for row in manifest:
        digest = hashlib.sha256((folder / row["file"]).read_bytes()).hexdigest()
        need(digest == row["sha256"], f"{row['file']} changed after it was published")

    attrition = table(folder, "attrition")
    need([row["step"] for row in attrition] == ["1", "2", "3", "4"], "attrition.csv must have four steps")
    before = None
    for row in attrition:
        where = f"attrition step {row['step']}"
        people = visible(number(row["people"], where), where)
        excluded = visible(number(row["excluded"], where), where)
        need(excluded == (0 if before is None else before - people), f"{where}: the exclusions do not add up")
        before = people
    cohort = before

    characteristics = table(folder, "characteristics")
    need([(row["variable"], row["level"]) for row in characteristics]
         == [(variable, level) for variable, levels in LEVELS.items() for level in levels],
         "characteristics.csv has unexpected groups")
    by_sex = {}
    for variable in LEVELS:
        counts = {row["level"]: share(row, f"{variable}, {row['level']}") for row in characteristics if row["variable"] == variable}
        need(all(total == cohort for _, total in counts.values()) and sum(people for people, _ in counts.values()) == cohort,
             f"{variable} does not add up to the cohort of {cohort}")
        if variable == "Sex":
            by_sex = {level: people for level, (people, _) in counts.items() if people}

    age = table(folder, "age_summary")
    need(len(age) == 1 and number(age[0]["people"], "age_summary") == cohort, "age_summary.csv does not describe the cohort")
    quartiles = [age[0][name] for name in HEADERS["age_summary"][1:]]
    need(all(re.fullmatch(r"[0-9]{1,3}(\.5)?", value) for value in quartiles), "age_summary.csv has an invalid age")
    need([float(value) for value in quartiles] == sorted(map(float, quartiles)), "age_summary.csv has quartiles out of order")

    definition = json.loads((folder / "definition.json").read_text(encoding="utf-8"))
    need(isinstance(definition, dict) and set(definition) == {"study_id", "title", *SETTINGS}, "definition.json has unexpected fields")
    conditions = table(folder, "index_day_conditions")
    listed = definition["index_day_condition_concept_ids"]
    listed = listed if isinstance(listed, list) else [listed]
    need([row["concept_id"] for row in conditions] == [str(concept) for concept in listed],
         "index_day_conditions.csv does not match the definition")
    for row in conditions:
        where = f"condition {row['concept_id']}"
        need(number(row["denominator"], where) == cohort, f"{where}: wrong denominator")
        need((row["people"] == HIDDEN) == (row["percent"] == HIDDEN), f"{where}: only half of the row is suppressed")
        if row["people"] != HIDDEN:
            people, _ = share(row, where)
            visible(cohort - people, f"{where}, everyone else")

    repeats = table(folder, "repeat_records")
    counts = {}
    for row in repeats:
        where = f"repeat records, {row['sex']}"
        need(row["sex"] not in counts, f"{where}: listed twice")
        counts[row["sex"]] = share(row, where)
        visible(counts[row["sex"]][1] - counts[row["sex"]][0], f"{where}, everyone else")
    overall = counts.pop("All", None)
    need(overall and overall[1] == cohort, "repeat_records.csv does not describe the cohort")
    need({sex: total for sex, (_, total) in counts.items()} == by_sex and sum(people for people, _ in counts.values()) == overall[0],
         "repeat_records.csv does not add up by sex")

    checks = table(folder, "checks")
    need(checks and all(row["observed"] == row["expected"] for row in checks), "checks.csv records a failed check")

    report = (folder / "report.html").read_text(encoding="utf-8")
    scan = ReportScan()
    scan.feed(report)
    need(not scan.external and not re.search(r"@import|url\(\s*['\"]?(?!data:|#)", report),
         f"report.html refers to something outside the file: {', '.join(scan.external) or 'CSS'}")

    reference = json.loads((STUDY / "definition.json").read_text(encoding="utf-8"))
    if any(definition[name] != reference[name] for name in SETTINGS):
        need(definition["study_id"] != reference["study_id"], "a modified study uses the reference study_id")
        return cohort, "modified study, so there are no reference results to match"
    for name in RESULTS:
        need(table(folder, name) == table(STUDY / "reference", name), f"{name}.csv differs from the reference results")
    return cohort, "results match the reference"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--same-as", type=Path, metavar="BUNDLE")
    args = parser.parse_args(argv)
    try:
        cohort, status = check_bundle(args.bundle)
        if args.same_as:
            check_bundle(args.same_as)
            different = [name for name in sorted(FILES) if (args.bundle / name).read_bytes() != (args.same_as / name).read_bytes()]
            need(not different, f"the two bundles differ: {', '.join(different)}")
    except (Problem, OSError, ValueError, csv.Error) as error:
        print(f"FAILED: {error}", file=sys.stderr)
        return 1
    print(f"OK: {args.bundle}: {cohort} people, {status}")
    if args.same_as:
        print(f"OK: identical to {args.same_as}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
