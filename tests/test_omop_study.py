"""Workshop study tests.

The bundle checker is tested against bundles built from the reference results.
StudyRunTests runs the real study offline when the pinned HADES image is already
present. It is about 4 GB, so the tests never pull it.
"""
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKSHOP = ROOT / "examples/omop-vre/workshop"
STUDY = WORKSHOP / "study"
RESULTS = ["attrition", "characteristics", "age_summary", "index_day_conditions", "repeat_records"]
IMAGE = re.search(r"^  ohdsihades: (\S+)$", (ROOT / "charts/omop/values.yaml").read_text(encoding="utf-8"), re.M).group(1)


def run_checker(*args):
    return subprocess.run([sys.executable, str(STUDY / "check_bundle.py"), *map(str, args)], text=True, capture_output=True)


def seal(folder):
    """Write a manifest that matches the files, as someone hiding an edit would."""
    files = sorted(p for p in folder.iterdir() if p.name != "manifest.csv")
    with (folder / "manifest.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["file", "sha256"])
        writer.writerows([p.name, hashlib.sha256(p.read_bytes()).hexdigest()] for p in files)


class BundleCheckTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.bundle = Path(tmp.name) / "bundle"
        self.bundle.mkdir()
        for name in RESULTS:
            shutil.copy(STUDY / f"reference/{name}.csv", self.bundle)
        shutil.copy(STUDY / "definition.json", self.bundle)
        shutil.copy(STUDY / "cohort.sql", self.bundle)
        (self.bundle / "checks.csv").write_text("check,observed,expected\nrows,1,1\n", encoding="utf-8")
        (self.bundle / "environment.csv").write_text("component,version\nR,4\n", encoding="utf-8")
        (self.bundle / "report.html").write_text("<p>Report</p>", encoding="utf-8")
        seal(self.bundle)

    def edit(self, name, old, new):
        path = self.bundle / name
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def modify_study(self):
        self.edit("definition.json", "first-aspirin-81mg", "my-study")
        self.edit("definition.json", '"follow_up_days": 365', '"follow_up_days": 364')

    def assert_fails(self, message, reseal=True):
        if reseal:
            seal(self.bundle)
        result = run_checker(self.bundle)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(message, result.stderr)

    def test_reference_bundle_passes(self):
        result = run_checker(self.bundle, "--same-as", self.bundle)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1473 people, results match the reference", result.stdout)

    def test_opening_report_in_jupyter_preserves_verification(self):
        checkpoints = self.bundle / ".ipynb_checkpoints"
        checkpoints.mkdir()
        copy = checkpoints / "report-checkpoint.html"
        copy.write_bytes((self.bundle / "report.html").read_bytes())
        verified = run_checker(self.bundle)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        copy.write_text("changed")
        self.assert_fails("checkpoint differs", reseal=False)
        copy.rename(checkpoints / "people.csv")
        self.assert_fails("unexpected entry", reseal=False)

    def test_an_edit_after_publication_is_found(self):
        self.edit("attrition.csv", "1927", "1928")
        self.assert_fails("attrition.csv changed after it was published", reseal=False)

    def test_wrong_arithmetic_is_found_even_with_a_new_manifest(self):
        for name, old, new, message in (
            ("attrition.csv", ",454", ",455", "exclusions do not add up"),
            ("characteristics.csv", '"Female",745,1473,"50.6"', '"Female",746,1473,"50.6"', "Sex does not add up"),
            ("index_day_conditions.csv", "55.0", "56.0", "percent does not match"),
            ("repeat_records.csv", '"Male",53,728,"7.3"', '"Male",54,728,"7.4"', "does not add up by sex"),
        ):
            with self.subTest(name):
                original = (self.bundle / name).read_bytes()
                self.edit(name, old, new)
                self.assert_fails(message)
                (self.bundle / name).write_bytes(original)

    def test_consistent_but_wrong_results_do_not_match_the_reference(self):
        self.edit("index_day_conditions.csv", '810,1473,"55.0"', '811,1473,"55.1"')
        self.assert_fails("differs from the reference results")

    def test_small_counts_must_be_hidden(self):
        self.modify_study()
        self.edit("index_day_conditions.csv", '48,1473,"3.3"', '3,1473,"0.2"')
        self.assert_fails("a count from 1 to 4 is visible")
        self.edit("index_day_conditions.csv", '3,1473,"0.2"', '"suppressed",1473,"0.2"')
        self.assert_fails("only half of the row is suppressed")
        self.edit("index_day_conditions.csv", '"0.2"', '"suppressed"')
        seal(self.bundle)
        result = run_checker(self.bundle)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("modified study", result.stdout)

    def test_a_modified_study_cannot_use_the_reference_name(self):
        self.edit("definition.json", '"follow_up_days": 365', '"follow_up_days": 364')
        self.assert_fails("uses the reference study_id")

    def test_extra_files_and_columns_are_refused(self):
        self.edit("attrition.csv", '"excluded"', '"person_id"')
        self.assert_fails("unexpected columns")
        (self.bundle / "people.csv").write_text("person_id\n1\n", encoding="utf-8")
        self.assert_fails("unexpected or missing files: people.csv")

    def test_report_must_not_load_anything(self):
        for html in ('<img src="https://example.org/x.png">', '<link href="style.css">',
                     "<style>p { background: url(//example.org/x) }</style>", "<iframe></iframe>"):
            with self.subTest(html):
                (self.bundle / "report.html").write_text(html, encoding="utf-8")
                self.assert_fails("outside the file")


def image_present():
    if os.name == "nt" or not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0


# Each case starts from its own home folder and leaves a log and an exit code.
SCENARIOS = r'''
set -u
mkdir /tmp/seed && cd /tmp/seed || exit 1
# The first case follows the README from private_cdm.R onwards. The others start
# from the same bundled database, so they can run at the same time.
Rscript -e 'stopifnot(file.copy(CDMConnector::eunomiaDir(datasetName = "GiBleed", cdmVersion = "5.3"), "private-gibleed.duckdb"))' >/out/seed.log 2>&1 || exit 1
case_() {
  name=$1; shift
  export HOME=/tmp/$name; mkdir "$HOME"; cp -r /workshop "$HOME/w"; chmod -R u+w "$HOME/w"
  cd "$HOME/w"
  if [ "$name" = first ]; then Rscript private_cdm.R >/out/private.log 2>&1 || return 1; else cp /tmp/seed/private-gibleed.duckdb .; fi
  sha256sum private-gibleed.duckdb | cut -d' ' -f1 >/out/$name.before
  "$@" >/out/$name.log 2>&1; echo $? >/out/$name.code
  if [ -d study-output ]; then cp -r study-output /out/$name; fi
  sha256sum private-gibleed.duckdb | cut -d' ' -f1 >/out/$name.after
}
study() { Rscript study/run_study.R "$@"; }
modified() {
  sed 's/first-aspirin-81mg/no-washout/; s/"prior_observation_days": 365/"prior_observation_days": 0/; s/4237458/4237458, 4094814/' \
    study/definition.json >study/mine.json
  study study/mine.json
}
same_name() { sed 's/: 365/: 30/' study/definition.json >study/mine.json; study study/mine.json; }
rare() { sed 's/first-aspirin-81mg/rare/; s/19059056/1545959/' study/definition.json >study/mine.json; study study/mine.json; }
earlier() { mkdir -p study-output/first-aspirin-81mg; cp study/reference/*.csv study-output/first-aspirin-81mg; echo edited >>study-output/first-aspirin-81mg/attrition.csv; study; }
unrelated() { mkdir -p study-output/first-aspirin-81mg; echo keep >study-output/first-aspirin-81mg/notes.txt; study; }
empty() { mkdir -p study-output/first-aspirin-81mg; study; }
plain_file() { mkdir study-output; echo keep >study-output/first-aspirin-81mg; study; }
dangling() { mkdir study-output; ln -s /tmp/nowhere study-output/first-aspirin-81mg; study; }
# The report makes the folder while the study is running, after the first check.
race() {
  printf '\n```{r}\nd <- "%s"\ndir.create(d)\nwriteLines("keep", file.path(d, "notes.txt"))\n```\n' "$PWD/study-output/first-aspirin-81mg" >>study/report.Rmd
  study
}
linked() { mkdir /tmp/elsewhere; ln -s /tmp/elsewhere study-output; study; code=$?; ls -A /tmp/elsewhere; rm study-output; return $code; }
outside() { HOME=/tmp/seed study; }
other_data() {
  Rscript -e 'con <- DBI::dbConnect(duckdb::duckdb(), "private-gibleed.duckdb")
    invisible(DBI::dbExecute(con, "DELETE FROM drug_exposure WHERE drug_exposure_id = (SELECT min(drug_exposure_id) FROM drug_exposure)"))
    DBI::dbDisconnect(con, shutdown = TRUE)'
  study
}
for name in modified rare race same_name earlier unrelated empty plain_file dangling linked outside other_data; do
  case_ $name $name &
done
case_ first study &
case_ second study &
wait
chmod -R a+rwX /out
'''


@unittest.skipUnless(image_present(), "the pinned HADES image is not present")
class StudyRunTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.out = Path(tmp.name)
        cls.out.chmod(0o777)
        result = subprocess.run(
            ["docker", "run", "--rm", "--network", "none", "-v", f"{WORKSHOP}:/workshop:ro", "-v", f"{cls.out}:/out",
             IMAGE, "bash", "-c", SCENARIOS], text=True, capture_output=True, timeout=900)
        if result.returncode:
            seed = cls.out / "seed.log"
            raise AssertionError(result.stderr + (seed.read_text() if seed.exists() else ""))

    def log(self, name):
        return (self.out / f"{name}.log").read_text(encoding="utf-8")

    def assert_ran(self, name):
        self.assertEqual((self.out / f"{name}.code").read_text().strip(), "0", self.log(name))

    def assert_refused(self, name, message):
        self.assertNotEqual((self.out / f"{name}.code").read_text().strip(), "0", self.log(name))
        self.assertIn(message, self.log(name))
        self.assertEqual(list(self.out.glob(f"{name}/**/report.html")), [])
        self.assertEqual(list(self.out.glob(f"{name}/.building-*")), [])

    def assert_kept(self, name, contents):
        """The study refused to run and left the existing folder as it was."""
        self.assert_refused(name, "This study never replaces or deletes earlier results")
        folder = self.out / name / "first-aspirin-81mg"
        self.assertEqual({p.name: p.read_text() for p in folder.iterdir()}, contents)

    def test_reference_study_is_reproducible(self):
        for name in ("first", "second"):
            self.assert_ran(name)
            self.assertEqual((self.out / f"{name}.before").read_text(), (self.out / f"{name}.after").read_text())
        result = run_checker(self.out / "first/first-aspirin-81mg", "--same-as", self.out / "second/first-aspirin-81mg")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("results match the reference", result.stdout)

    def test_report_shows_the_results_and_no_personal_paths(self):
        report = (self.out / "first/first-aspirin-81mg/report.html").read_text(encoding="utf-8")
        for expected in ("132", "of 1473 people (9.0%)", "Otitis media", "Nothing here is causal", "CREATE TEMP TABLE study_cohort"):
            self.assertIn(expected, " ".join(report.split()))
        self.assertNotIn("/tmp/", report)

    def test_modified_study_matches_the_atlas_counts_and_hides_small_cells(self):
        self.assert_ran("modified")
        bundle = self.out / "modified/no-washout"
        result = run_checker(bundle)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1927 people, modified study", result.stdout)
        characteristics = (bundle / "characteristics.csv").read_text()
        self.assertIn('"Female",980,', characteristics)
        self.assertIn('"Male",947,', characteristics)
        self.assertIn('"Bullet wound","suppressed",1927,"suppressed"', (bundle / "index_day_conditions.csv").read_text())

    def test_unsafe_runs_publish_nothing(self):
        self.assert_refused("same_name", "give it a new study_id")
        self.assert_refused("rare", "Sex has a count from 1 to 4")
        self.assert_refused("linked", "study-output is a link")
        self.assert_refused("outside", "Copy the workshop into your home folder first")
        self.assert_refused("other_data", "Check failed: Source rows in drug_exposure")

    def test_earlier_results_are_never_replaced(self):
        earlier = {f"{name}.csv": (STUDY / f"reference/{name}.csv").read_text() for name in RESULTS}
        earlier["attrition.csv"] += "edited\n"
        self.assert_kept("earlier", earlier)
        self.assert_kept("unrelated", {"notes.txt": "keep\n"})
        self.assert_kept("empty", {})
        self.assert_kept("race", {"notes.txt": "keep\n"})
        message = "This study never replaces or deletes earlier results"
        self.assert_refused("plain_file", message)
        self.assertEqual((self.out / "plain_file/first-aspirin-81mg").read_text(), "keep\n")
        self.assert_refused("dangling", message)
        self.assertTrue((self.out / "dangling/first-aspirin-81mg").is_symlink())


if __name__ == "__main__":
    unittest.main()
