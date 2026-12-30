"""Runs the blocks of the runbook in docs/tre-volume-encryption.md that destroy something, on a made-up cluster.

A block is good to go on after only if it ends with its line in capitals. verify_admission.py shows on a real API
server that a deletion or a change with the UID of another object is refused. Needs bash and jq.
"""
import copy
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fake_cluster  # noqa: E402

DOC = HERE.parents[2] / "docs/tre-volume-encryption.md"
BLOCKS = {}
for text in re.findall(r"^( *)```bash\n(.*?)^\1```$", DOC.read_text(), re.M | re.S):
    code = textwrap.dedent(text[1])
    BLOCKS[re.match(r"(?:\( )?(?:# )?(.*)", code)[1]] = code
# Block, and its last line.
STEPS = [("stop the hub, the sessions and the database", "STOPPED"), ("show all claims", "LISTED"),
         ("take the inventory", "INVENTORY TAKEN"), ("delete the claims", "CLAIMS DELETED"), ("cut over", "CUT OVER"),
         ("write down the new volumes", "WRITTEN DOWN"), ("look at the old disks", "CAN BE DISPOSED OF"),
         ("dispose of the old disks", "DISPOSED OF")]
CHART = ["tre/hub-db-dir", "tre-data/tre-postgres-data", "tre-data/tre-postgres-audit", "tre-data/tre-postgres-temp",
         "tre-airlock/airlock-postgres-data", "tre-airlock/airlock-backup"]
APPROVED = [*CHART, "tre/claim-one"]


def disk(number):
    return f"{number:08d}-1111-1111-1111-111111111111"


class Runbook(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.home = pathlib.Path(scratch.name)
        self.state, bin_dir, self.work = self.home / "state.json", self.home / "bin", self.home / "tre-volumes"
        bin_dir.mkdir()
        for name in ("kubectl", "argocd", "openstack"):
            (bin_dir / name).symlink_to(HERE / "fake_cluster.py")
        self.env = {**os.environ, "HOME": str(self.home), "FAKE_STATE": str(self.state), "PATH": f"{bin_dir}:{os.environ['PATH']}"}
        self.world = {key: [] for key in ("pvc", "pv", "pods", "attachments", "records", "disks", "changes", "calls", "fail")}
        self.world |= {"copies": {}, "new": [*CHART, "tre/claim-tester"], "app": {
            "spec": {"syncPolicy": {}, "sources": [{"ref": "config"}, {"helm": {"values": json.dumps(
                {"storageClassName": "tre-luks", "allowedUsers": ["tester"]})}}]}, "status": {"operationState": {"phase": "Succeeded"}}}}
        for number, claim in enumerate([*APPROVED, "tre/claim-left", "tre/claim-gone", "omop/other"]):
            self.make(claim, disk(number))
        # A volume from an older claim with the name of an approved one.
        self.make("tre/claim-one", disk(50))
        for number in (8, 50):
            self.world["pvc"] = [c for c in self.world["pvc"] if c["metadata"]["uid"] != f"uid-{disk(number)}"]
            self.volume(disk(number))["status"]["phase"] = "Released"
        self.world["pods"] = [{"metadata": {"namespace": "tre", "name": "jupyter-one"},
                               "spec": {"volumes": [{"name": "x"}, {"persistentVolumeClaim": {"claimName": "claim-one"}}]}}]
        self.work.mkdir()
        self.approve(APPROVED)

    def make(self, claim, handle, *args):
        fake_cluster.make(self.world, *claim.split("/"), handle, *args)

    def approve(self, claims):
        (self.work / "approved.txt").write_text("".join(f"{claim}\n" for claim in claims))

    def volume(self, handle):
        return next(v for v in self.world["pv"] if v["metadata"]["name"] == f"pvc-{handle}")

    def claim(self, name):
        return next(c for c in self.world["pvc"] if "/".join((c["metadata"]["namespace"], c["metadata"]["name"])) == name)

    def run_block(self, title):
        self.world |= {"changes": [], "calls": []}
        self.state.write_text(json.dumps(self.world))
        # Nothing takes time here, so what is not there at once never comes.
        code = re.sub(r"until_empty \d+", "until_empty 0", BLOCKS[title])
        setup = BLOCKS["setup"].replace("kubectl config current-context\n", "") + BLOCKS["setup for the old disks"]
        result = subprocess.run(["bash", "-c", setup + code], env=self.env, stdin=subprocess.DEVNULL, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, check=False)
        self.world = json.loads(self.state.read_text())
        return result.returncode, result.stdout

    def good(self, title):
        code, output = self.run_block(title)
        self.assertEqual((code, output.splitlines()[-1:]), (0, [dict(STEPS)[title]]), output)
        return output

    def stops(self, title, reason="", changes=()):
        code, output = self.run_block(title)
        self.assertNotEqual(code, 0, output)
        self.assertNotIn(dict(STEPS)[title], output.splitlines())
        self.assertIn(reason, output)
        self.assertEqual(self.world["changes"], list(changes))

    def before(self, title):
        for step, _ in STEPS:
            if step == title:
                return
            self.good(step)

    def test_only_the_approved_volumes_go(self):
        others = [disk(7), disk(8), disk(9), disk(50)]
        untouched = copy.deepcopy([self.volume(handle) for handle in others])
        for title, _ in STEPS:
            output = self.good(title)
            if title == "show all claims":
                self.assertIn(disk(8), output)
                self.assertIn(disk(50), output)
            if title == "take the inventory":
                self.assertIn("tre/claim-left", output.split("Left alone:")[1])
        self.assertEqual([self.volume(handle) for handle in others], untouched)
        new = [record["status"]["handle"] for record in self.world["records"]]
        self.assertEqual(sorted(each["ID"] for each in self.world["disks"]), sorted([*others, *new]))
        self.assertEqual(self.claim("tre/claim-left")["spec"]["storageClassName"], "old")
        self.good("dispose of the old disks")
        self.assertEqual(self.world["changes"], [])

    def test_no_block_takes_a_failed_command_for_an_empty_answer(self):
        for title, _ in STEPS:
            start = copy.deepcopy(self.world)
            self.good(title)
            # Of the calls that differ only in the disk, the last one.
            end, calls = self.world, {re.sub(r"\S*\d{8}-\S*", "", call): call for call in self.world["calls"]}.values()
            files = {path: path.read_text() for path in self.work.iterdir()}
            for call in calls:
                with self.subTest(title=title, call=call):
                    self.world = {**copy.deepcopy(start), "fail": [call.replace("[", "[[]")]}
                    if title == "delete the claims":
                        (self.work / "deleted.txt").write_text("")
                    code, output = self.run_block(title)
                    self.assertNotEqual(code, 0, output)
                    self.assertNotIn(dict(STEPS)[title], output.splitlines())
            for path, text in files.items():
                path.write_text(text)
            self.world = end

    def test_a_sync_or_a_pod_stops_everything(self):
        app = {"automated": {**self.world["app"], "spec": {**self.world["app"]["spec"], "syncPolicy": {"automated": {"selfHeal": True}}}},
               "running": {**self.world["app"], "status": {"operationState": {"phase": "Running"}}},
               "requested": {**self.world["app"], "operation": {"sync": {}}}}
        quiet = self.world["app"]
        for title in [title for title, _ in STEPS][:5]:
            for name, state in app.items():
                with self.subTest(title=title, app=name):
                    self.world["app"] = state
                    self.stops(title, "tre is not idle")
            self.world["app"] = quiet
            if title in ("show all claims", "take the inventory", "delete the claims"):
                with self.subTest(title=title, use="pod"):
                    self.world["pods"] = [{"metadata": {"namespace": "tre-data", "name": "late"},
                                           "spec": {"volumes": [{"persistentVolumeClaim": {"claimName": "x"}}]}}]
                    self.stops(title, "pod tre-data/late")
                    self.world["pods"] = []
                with self.subTest(title=title, use="attachment"):
                    self.world["attachments"] = [{"spec": {"nodeName": "node", "source": {"persistentVolumeName": f"pvc-{disk(1)}"}}}]
                    self.stops(title, "attached pvc-")
                    self.world["attachments"] = []
            self.good(title)

    def test_the_inventory_is_what_was_approved(self):
        self.before("take the inventory")
        cases = {
            "an approved claim does not exist": lambda: self.approve([*APPROVED, "tre/claim-two"]),
            "the TRE needs this name: tre-airlock/airlock-backup": lambda: self.approve([c for c in APPROVED if "backup" not in c]),
            "unexpected: tre/hub-db-dir": lambda: self.claim("tre/hub-db-dir")["status"].update(phase="Pending"),
            "unexpected: tre/claim-one": lambda: self.volume(disk(6))["spec"]["claimRef"].update(uid="other"),
            "unexpected: tre-data/tre-postgres-data": lambda: self.volume(disk(1))["spec"]["csi"].update(driver="other"),
            "unexpected: tre-data/tre-postgres-temp": lambda: self.volume(disk(3))["spec"]["csi"].update(volumeHandle=disk(1)),
        }
        start = copy.deepcopy(self.world)
        for reason, change in cases.items():
            with self.subTest(reason):
                change()
                self.stops("take the inventory", reason)
                self.world = copy.deepcopy(start)
                self.approve(APPROVED)
        self.approve([])
        self.stops("take the inventory")

    def test_a_change_after_the_inventory_stops_the_deletion(self):
        self.before("delete the claims")
        cases = {
            "another claim": lambda: self.make("tre/claim-late", disk(60)),
            "a missing claim": lambda: self.world["pvc"].remove(self.claim("tre/claim-one")),
            "a new claim with the old name": lambda: self.claim("tre/claim-one")["metadata"].update(uid="other"),
            "a new volume with the old name": lambda: self.volume(disk(6))["metadata"].update(uid="other"),
            "another disk": lambda: self.volume(disk(6))["spec"]["csi"].update(volumeHandle=disk(9)),
        }
        start = copy.deepcopy(self.world)
        for name, change in cases.items():
            with self.subTest(name):
                change()
                self.stops("delete the claims", "the claims have changed")
                self.world = copy.deepcopy(start)

    def test_a_deletion_that_failed_halfway_can_go_on(self):
        self.before("delete the claims")
        self.world["fail"] = ["kubectl delete --raw */hub-db-dir *"]
        code, _ = self.run_block("delete the claims")
        self.assertNotEqual(code, 0)
        self.assertEqual(self.claim("tre/hub-db-dir")["spec"]["storageClassName"], "old")
        self.stops("take the inventory", "the deletion has begun")
        self.stops("cut over")
        self.world["fail"] = []
        self.good("delete the claims")

    def test_the_cut_over_needs_the_new_class(self):
        self.before("cut over")
        values = json.dumps({"storageClassName": "old", "allowedUsers": ["tester"]})
        self.world["app"]["spec"]["sources"][1]["helm"]["values"] = values
        self.stops("cut over")

    def test_a_new_volume_that_is_not_encrypted(self):
        self.before("write down the new volumes")
        start = copy.deepcopy(self.world)
        for reason, change in {
            "unexpected: tre/claim-late": lambda: self.make("tre/claim-late", disk(60)),
            "not formatted": lambda: self.world["records"][0]["status"].update(fsInit="started"),
            "no record": lambda: self.world["records"].pop(),
        }.items():
            with self.subTest(reason):
                change()
                self.stops("write down the new volumes", reason)
                self.world = copy.deepcopy(start)

    def test_only_the_same_free_disks_are_disposed_of(self):
        self.before("look at the old disks")
        start = copy.deepcopy(self.world)
        one = disk(6)
        for reason, change in {
            "Cinder does not list the new disks": lambda: self.world.update(disks=[]),
            "volume Released, disk gone": lambda: self.world.update(disks=[d for d in self.world["disks"] if d["ID"] != one]),
            "volume Released, disk in-use": lambda: next(d for d in self.world["disks"] if d["ID"] == one).update(Status="in-use"),
            "volume Bound": lambda: self.volume(one)["status"].update(phase="Bound"),
            "volume Released": lambda: self.volume(one)["metadata"].update(uid="other"),
            "volume gone, disk available": lambda: self.world["pv"].remove(self.volume(one)),
            f"snapshot of {one}: copy": lambda: self.world["copies"].update({f"snapshot {one}": ["copy"]}),
            f"backup of {one}: copy": lambda: self.world["copies"].update({f"backup {one}": ["copy"]}),
        }.items():
            for title in ("look at the old disks", "dispose of the old disks"):
                with self.subTest(reason, title=title):
                    change()
                    self.stops(title, reason)
                    self.world = copy.deepcopy(start)


if __name__ == "__main__":
    unittest.main()
