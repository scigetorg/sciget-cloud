"""Render checks for charts/tre-storage and its Application. Needs `helm dep build` of this chart and of charts/tre."""
import copy
import json
import pathlib
import subprocess
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
EXAMPLE = ROOT / "examples/omop-vre"
CLUSTER = [EXAMPLE / f"{name}.yaml" for name in ("config", "org", "server", "alerts")]
OVERLAYS = [EXAMPLE / "tre.yaml", EXAMPLE / "tre-storage.yaml"]

DRIVER_NS, KEY_NS = "cryptbridge-system", "tre-storage-keys"
PROTECTED = "Prune=false,Delete=false"
DIGEST = "sha256:" + "a" * 64
KEYS = {name: f"{name}-not-a-key-0123456789-0123456789" for name in ("tre", "tre-data", "tre-airlock")}
VALUES = {
    "volumeType": "example-type",
    "availabilityZone": "example-zone",
    "keys": KEYS,
    "cryptbridge-csi": {"image": {"digest": DIGEST}, "node": {"maxVolumes": 8}},
}


def helm(chart, values=None, files=(), namespace="argo", *args):
    command = ["helm", "template", chart, str(ROOT / "charts" / chart), "-n", namespace, "--include-crds",
               "--kube-version", "1.37.1", *args]
    for file in files:
        command += ["-f", str(file)]
    return subprocess.run([*command, "-f", "-"], input=yaml.safe_dump(values or {}), text=True, capture_output=True, check=False)


def manifests(result):
    if result.returncode:
        raise AssertionError(result.stderr)
    return [m for m in yaml.safe_load_all(result.stdout) if m]


def storage(**changes):
    """The chart with VALUES, and with `changes` at their dotted paths."""
    values = copy.deepcopy(VALUES)
    for path, value in changes.items():
        *parents, last = path.split("/")
        target = values
        for key in parents:
            target = target[key]
        target[last] = value
    return helm("tre-storage", values, namespace=DRIVER_NS)


def application(rendered):
    return next((m for m in rendered if m["metadata"]["name"] == "tre-storage"), None)


def wave(manifest):
    return int(manifest["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave", 0))


class ChartTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.all = manifests(storage())

    def one(self, kind, name):
        [found] = [m for m in self.all if m["kind"] == kind and m["metadata"]["name"] == name]
        return found

    def test_classes(self):
        self.assertEqual({m["metadata"]["name"] for m in self.all if m["kind"] == "StorageClass"}, {"tre-luks", "tre-luks-backing"})
        outer, backing = self.one("StorageClass", "tre-luks"), self.one("StorageClass", "tre-luks-backing")
        for each in (outer, backing):
            self.assertEqual((each["volumeBindingMode"], each["allowVolumeExpansion"], each["reclaimPolicy"]), ("Immediate", True, "Retain"))
            self.assertFalse([name for name in each["metadata"]["annotations"] if "is-default-class" in name])
        self.assertEqual(backing["provisioner"], "cinder.csi.openstack.org")
        self.assertEqual(backing["parameters"], {"type": "example-type", "availability": "example-zone"})
        self.assertEqual(outer["provisioner"], self.one("CSIDriver", "cryptbridge.csi.local")["metadata"]["name"])
        self.assertEqual(outer["parameters"], {
            "baseStorageClass": "tre-luks-backing",
            "csi.storage.k8s.io/fstype": "ext4",
            **{f"csi.storage.k8s.io/node-{use}-secret-{field}": value
               for use in ("stage", "expand") for field, value in (("name", "${pvc.namespace}"), ("namespace", KEY_NS))},
        })

    def test_each_namespace_with_claims_has_its_own_key(self):
        tre = manifests(helm("tre", {
            "cni": "cilium", "domain": "tre.example.org", "existingHubHost": "hub.example.org", "email": "ops@example.org",
            "allowedUsers": ["alice", "bob"], "image": f"example.org/desktop@{DIGEST}", "storageClassName": "tre-luks",
            "identityProvider": {"authorizeUrl": "https://hub.example.org/hub/api/oauth2/authorize"}, "useExistingSecrets": True,
            "airlock": {"enabled": True, "domain": "tre-airlock.example.org", "reviewers": ["bob"]},
        }, namespace="tre"))
        # The hub makes the workspaces in its own namespace.
        claiming = {m["metadata"]["namespace"] for m in tre if m["kind"] == "PersistentVolumeClaim"} | {"tre"}
        secrets = {m["metadata"]["name"]: m for m in self.all if m["kind"] == "Secret"}
        self.assertEqual(set(secrets), claiming)
        for secret in secrets.values():
            self.assertEqual((secret["metadata"]["namespace"], secret["immutable"], list(secret["data"])), (KEY_NS, True, ["passphrase"]))
        self.assertEqual(len({s["data"]["passphrase"] for s in secrets.values()}), 3)

    def test_nothing_runs_beside_the_keys(self):
        labels = self.one("Namespace", KEY_NS)["metadata"]["labels"]
        self.assertEqual(labels["pod-security.kubernetes.io/enforce"], "restricted")
        quota = self.one("ResourceQuota", "no-pods")
        self.assertEqual((quota["metadata"]["namespace"], quota["spec"]), (KEY_NS, {"hard": {"pods": "0"}}))

    def test_the_policy_guards_both_classes(self):
        policy, binding = (self.one(kind, "tre-storage-classes") for kind in ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"))
        self.assertEqual(binding["spec"], {"policyName": "tre-storage-classes", "validationActions": ["Deny"]})
        spec = policy["spec"]
        self.assertEqual(spec["failurePolicy"], "Fail")
        self.assertEqual(spec["matchConstraints"], {"resourceRules": [
            {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"], "resources": ["persistentvolumeclaims"]}]})
        self.assertNotIn("matchConditions", spec)
        for variable in spec["variables"]:
            self.assertIn("spec.?storageClassName", variable["expression"])
            self.assertIn('"volume.beta.kubernetes.io/storage-class"', variable["expression"])
        account = self.one("ServiceAccount", "cryptbridge-controller")["metadata"]["name"]
        self.assertEqual([rule["expression"] for rule in spec["validations"]], [
            '!("tre-luks" in variables.new) || "tre-luks" in variables.old || request.namespace in ["tre","tre-data","tre-airlock"]',
            '!("tre-luks-backing" in variables.new) || "tre-luks-backing" in variables.old || '
            f'request.userInfo.username == "system:serviceaccount:{DRIVER_NS}:{account}"',
        ])

    def test_the_order_of_a_sync(self):
        # The driver's chart decides about its CRD. Argo CD never deletes a CRD with an Application.
        protected = {(m["kind"], m["metadata"]["name"]): wave(m) for m in self.all if m["kind"] != "CustomResourceDefinition"
                     and m["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-options") == PROTECTED}
        self.assertEqual(protected, {
            ("Namespace", DRIVER_NS): -3, ("Namespace", KEY_NS): -3, ("ResourceQuota", "no-pods"): -3,
            **{("Secret", name): -2 for name in KEYS},
            ("ValidatingAdmissionPolicy", "tre-storage-classes"): -2, ("ValidatingAdmissionPolicyBinding", "tre-storage-classes"): -2,
            ("StorageClass", "tre-luks-backing"): -1,
            ("StorageClass", "tre-luks"): 1,
        })
        # Without the class no volume starts. So it comes after the driver, its CRD and its policies.
        self.one("CustomResourceDefinition", "cryptvolumes.cryptbridge.csi.local")
        for manifest in self.all:
            if manifest["metadata"]["name"] != "tre-luks":
                self.assertLess(wave(manifest), 1, manifest["metadata"]["name"])

    def test_the_driver_runs_our_image_by_digest(self):
        for kind, name in (("Deployment", "cryptbridge-controller"), ("DaemonSet", "cryptbridge-node")):
            containers = self.one(kind, name)["spec"]["template"]["spec"]["containers"]
            [driver] = [c for c in containers if c["name"] == "driver"]
            self.assertEqual(driver["image"], f"ghcr.io/scigetorg/sciget-cloud/cryptbridge-csi@{DIGEST}")
            for container in containers:
                self.assertRegex(container["image"], r"@sha256:[a-f0-9]{64}$")
        self.assertIn("--max-volumes=8", driver["args"])

    def test_refusals(self):
        short, few, driver = "a1-b2-c3-d4-e5-f6-g7-h8-i9-j0-k", "abcdefg" * 6, "cryptbridge-csi"
        cases = {
            "image.digest": [{f"{driver}/image": {}}, {f"{driver}/image/digest": ""}, {f"{driver}/image/digest": "sha256:abc"}],
            "node.maxVolumes": [{f"{driver}/node": {}}, *({f"{driver}/node/maxVolumes": n} for n in (0, -1, None, 1.5, "many"))],
            "volumeType must": [{"volumeType": ""}, {"volumeType": None}],
            "availabilityZone must": [{"availabilityZone": ""}, {"availabilityZone": None}],
            "keys.tre must": [{"keys": {}}, {"keys": None}],
            "keys.tre-data must be": [{"keys/tre-data": key} for key in (None, "", short, few, " " * 40, KEYS["tre-data"] + " x", 10**40)],
            "keys.tre-data must not": [{"keys/tre-data": KEYS["tre"]}],
            "keys must have only": [{"keys/tre-run": "PLAINTEXT-not-a-key-0123456789-0123456789"}],
            "not decrypted": [{"sops": {"version": "3.13.3"}}],
        }
        for message, changes in cases.items():
            for change in changes:
                with self.subTest(change):
                    result = storage(**change)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(message, result.stderr)
                    for key in (*KEYS.values(), short, few, "PLAINTEXT"):
                        self.assertNotIn(key, result.stderr)

    def test_the_defaults_do_not_render(self):
        self.assertIn("must be", helm("tre-storage", namespace=DRIVER_NS).stderr)


class PlatformTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = application(manifests(helm("apps", files=[*CLUSTER, *OVERLAYS])))

    def test_off_by_default(self):
        self.assertIsNone(application(manifests(helm("apps", files=CLUSTER))))
        self.assertIsNone(application(manifests(helm("apps", {"treStorage": {"enabled": False}}, [*CLUSTER, *OVERLAYS]))))

    def test_the_application(self):
        spec = self.app["spec"]
        self.assertEqual(self.app["metadata"]["annotations"], {"argocd.argoproj.io/sync-options": "Prune=false"})
        self.assertEqual(spec["destination"]["namespace"], DRIVER_NS)
        self.assertEqual(spec["syncPolicy"]["automated"], {"prune": False, "selfHeal": True})
        self.assertNotIn("CreateNamespace=true", spec["syncPolicy"]["syncOptions"])

    def test_its_values_render_the_chart(self):
        source = spec_source(self.app)
        self.assertRegex(source["helm"]["valueFiles"][0], r"^\$config/.+/secrets/tre-storage\.yaml$")
        forwarded = yaml.safe_load(source["helm"]["values"])
        forwarded["cryptbridge-csi"]["image"] = {"digest": DIGEST}
        rendered = manifests(helm("tre-storage", forwarded | {"keys": KEYS}, namespace=DRIVER_NS))
        self.assertIn("--max-volumes=8", json.dumps(rendered))

    def test_a_missing_limit_does_not_become_the_default_of_the_driver(self):
        app = application(manifests(helm("apps", {"treStorage": {"maxVolumesPerNode": None}}, [*CLUSTER, *OVERLAYS])))
        self.assertEqual(yaml.safe_load(spec_source(app)["helm"]["values"])["cryptbridge-csi"]["node"]["maxVolumes"], 0)

    def test_a_key_in_the_wrong_file_is_refused(self):
        result = helm("apps", {"treStorage": {"keys": {"tre": "PLAINTEXT"}}}, [*CLUSTER, *OVERLAYS])
        self.assertIn("secrets/tre-storage.yaml", result.stderr)
        self.assertNotIn("PLAINTEXT", result.stderr + result.stdout)

    def test_only_the_platform_project_may_deploy_it(self):
        projects = {m["metadata"]["name"]: m["spec"] for m in manifests(helm("argo", {"projects": {
            "enabled": True, "platformRepo": "https://git.example.org/p", "configRepo": "https://git.example.org/c"}})) if m["kind"] == "AppProject"}
        self.assertEqual(self.app["spec"]["project"], "platform-admin")
        for namespace in (DRIVER_NS, KEY_NS):
            destination = {"namespace": namespace, "name": "in-cluster"}
            self.assertIn(destination, projects["platform-admin"]["destinations"])
            self.assertNotIn(destination, projects["workloads"]["destinations"])


def spec_source(app):
    return next(s for s in app["spec"]["sources"] if s.get("path"))


if __name__ == "__main__":
    unittest.main()
