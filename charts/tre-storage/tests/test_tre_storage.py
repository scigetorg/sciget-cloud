"""Render checks for charts/tre-storage and its Application. Needs `helm dep build` of this chart, of charts/tre and
of charts/argo. verify_admission.py sends real requests to the policy."""
import base64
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
            target = target.setdefault(key, {})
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
        for name, secret in secrets.items():
            self.assertEqual((secret["metadata"]["namespace"], secret["immutable"], list(secret["data"])), (KEY_NS, True, ["passphrase"]))
            # No message may have a key.
            self.assertTrue(base64.b64decode(secret["data"]["passphrase"]).decode() == KEYS[name], f"the key of {name} is not the one in the file")

    def test_a_key_is_only_in_its_secret(self):
        rest = copy.deepcopy(self.all)
        for manifest in rest:
            if manifest["kind"] == "Secret":
                self.assertEqual(set(manifest), {"apiVersion", "kind", "metadata", "type", "immutable", "data"})
                del manifest["data"]["passphrase"]
        text = json.dumps(rest)
        for name, key in KEYS.items():
            # The middle of the key, at each of the three positions that Base64 knows.
            forms = [key, *(base64.b64encode(b"x" * shift + key.encode()).decode()[4:-4] for shift in range(3))]
            self.assertFalse([1 for form in forms if form in text], f"the key of {name} is also somewhere else")

    def test_nothing_runs_beside_the_keys(self):
        labels = self.one("Namespace", KEY_NS)["metadata"]["labels"]
        self.assertEqual(labels["pod-security.kubernetes.io/enforce"], "restricted")
        quota = self.one("ResourceQuota", "no-pods")
        self.assertEqual((quota["metadata"]["namespace"], quota["spec"]), (KEY_NS, {"hard": {"pods": "0"}}))

    def test_the_policy_guards_both_classes(self):
        policy, binding = (self.one(kind, "tre-storage-classes") for kind in ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"))
        self.assertEqual(binding["spec"], {"policyName": "tre-storage-classes", "validationActions": ["Deny"]})
        account = self.one("ServiceAccount", "cryptbridge-controller")["metadata"]["name"]

        def classes(claim):
            return (f'[string({claim}.spec.?storageClassName.orValue("")), '
                    f'string({claim}.metadata.?annotations[?"volume.beta.kubernetes.io/storage-class"].orValue(""))]')

        self.assertEqual(policy["spec"], {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": [{
                "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"],
                "resources": ["persistentvolumeclaims", "persistentvolumeclaims/status"]}]},
            "variables": [
                {"name": "new", "expression": classes("object")},
                {"name": "old", "expression": f'request.operation == "CREATE" ? ["", ""] : {classes("oldObject")}'},
            ],
            "validations": [
                {"expression": '!("tre-luks" in variables.new) || request.namespace in ["tre","tre-data","tre-airlock"]',
                 "message": "Only claims in the namespaces of the TRE may use the StorageClass tre-luks"},
                {"expression": f'!("tre-luks-backing" in variables.new) || request.namespace == "{DRIVER_NS}" && '
                               f'("tre-luks-backing" in variables.old || request.userInfo.username == "system:serviceaccount:{DRIVER_NS}:{account}")',
                 "message": "Only the encryption driver may use the StorageClass tre-luks-backing, whose volumes are not encrypted"},
            ],
        })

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
        driver = {kind: {wave(m) for m in self.all if m["kind"] == kind and m["metadata"]["name"] != "tre-storage-classes"}
                  for kind in ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding", "CustomResourceDefinition", "Deployment", "DaemonSet")}
        self.assertEqual(driver, {"ValidatingAdmissionPolicy": {-1}, "ValidatingAdmissionPolicyBinding": {-1},
                                  "CustomResourceDefinition": {-2}, "Deployment": {0}, "DaemonSet": {0}})

    def test_the_driver_runs_our_image_by_digest(self):
        for kind, name in (("Deployment", "cryptbridge-controller"), ("DaemonSet", "cryptbridge-node")):
            containers = self.one(kind, name)["spec"]["template"]["spec"]["containers"]
            [driver] = [c for c in containers if c["name"] == "driver"]
            self.assertEqual(driver["image"], f"ghcr.io/scigetorg/sciget-cloud/cryptbridge-csi@{DIGEST}")
            for container in containers:
                self.assertRegex(container["image"], r"@sha256:[a-f0-9]{64}$")
            # The controller starts the helper pods with this image.
            self.assertEqual([arg for arg in driver["args"] if arg.startswith("--image")],
                             [f"--image={driver['image']}"] if kind == "Deployment" else [])
        self.assertIn("--max-volumes=8", driver["args"])

    def test_refusals(self):
        short, few, driver = "a1-b2-c3-d4-e5-f6-g7-h8-i9-j0-k", "abcdefg" * 6, "cryptbridge-csi"
        cases = {
            "image must be pinned": [{f"{driver}/image/digest": None}, {f"{driver}/image/digest": ""}, {f"{driver}/image/digest": "sha256:abc"},
                                     {f"{driver}/image/digest": "PLACEHOLDER-sha256-digest-of-the-published-image"},
                                     {f"{driver}/image/repository": "example.org/driver:tag #"}],
            "sidecars.registrar must be pinned": [{f"{driver}/sidecars/registrar": image} for image in (
                "", None, "example.org/registrar:v1", f"example.org/registrar:v1 #@{DIGEST}")],
            "sidecars.more must be pinned": [{f"{driver}/sidecars/more": "example.org/more:v1"}],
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

    def test_the_values_file_cannot_undo_the_protection(self):
        """The SOPS file is a values file, so it could change the driver's chart as well."""
        annotations = yaml.safe_load((ROOT / "charts/tre-storage/values.yaml").read_text())["cryptbridge-csi"]["storageClass"]["annotations"]
        changes = {
            "storageClass": {"enabled": False, "name": "standard", "baseStorageClass": "standard", "reclaimPolicy": "Delete", "fsType": "xfs",
                             "secretName": "${pvc.name}", "secretNamespace": "tre-data", "allowedTopologies": []},
            "storageClass/annotations": {"storageclass.kubernetes.io/is-default-class": "true", **dict.fromkeys(annotations, "")},
        }
        cases = [(part, f"{part}/{key}", value) for part, values in changes.items() for key, value in values.items()]
        cases += [("driverName", "driverName", "other.csi.local"), ("unverifiedBackingDrivers", "unverifiedBackingDrivers", ["cinder.csi.openstack.org"]),
                  ("storageClass", "storageClass/annotations", None)]
        for part, path, value in cases:
            with self.subTest(path):
                result = storage(**{f"cryptbridge-csi/{path}": value})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"cryptbridge-csi.{part.split('/')[0]} must stay", result.stderr)

    def test_the_values_file_cannot_write_yaml(self):
        """Whether or not the driver's chart quotes a text, a second line never gets that far."""
        container = "IfNotPresent\n        - name: extra\n          image: example.org/extra:v1"
        cases = {"image/pullPolicy": container, "helper/cpu": "100m\n            - --namespace=PLAINTEXT",
                 "controller/resources/limits": {"memory": "1Gi\rPLAINTEXT"}, "tolerations": [{"key": "a"}, {"key": "PLAINTEXT\u2028b"}],
                 "nodeSelector": {"PLAINTEXT\nb": "c"}, "more": {"deep": [[{"er": "PLAINTEXT\x85"}]]}}
        for path, value in cases.items():
            with self.subTest(path):
                result = storage(**{f"cryptbridge-csi/{path}": value})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"cryptbridge-csi.{path.split('/')[0]}", result.stderr)
                self.assertIn("must have no line break or other control character", result.stderr)
                self.assertNotIn("PLAINTEXT", result.stderr)
        for policy in ("", None, "always", "Always # x", True):
            with self.subTest(policy=policy):
                self.assertIn("image.pullPolicy must be", storage(**{"cryptbridge-csi/image/pullPolicy": policy}).stderr)
        manifests(storage(**{"cryptbridge-csi/image/pullPolicy": "Always"}))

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

    def refused(self, change, message, files=(*CLUSTER, *OVERLAYS)):
        """Refused before there is an Application, with nothing of the value in the message."""
        with self.subTest(change):
            result = helm("apps", change, files)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(message, result.stderr)
            self.assertNotIn("PLAINTEXT", result.stderr + result.stdout)

    def test_a_key_in_the_wrong_file_is_refused(self):
        key = {"tre": "PLAINTEXT"}
        self.refused({"treStorage": {"keys": key}}, "secrets/tre-storage.yaml")
        for name in ("volumeType", "availabilityZone", "maxVolumesPerNode"):
            for value in ({"keys": key}, ["PLAINTEXT"], True):
                self.refused({"treStorage": {name: value}}, f"treStorage.{name}")

    def test_values_of_the_wrong_kind_are_refused(self):
        self.refused({"treStorage": "PLAINTEXT"}, "treStorage")
        for enabled in ("false", "true", 1, {"PLAINTEXT": 1}):
            self.refused({"treStorage": {"enabled": enabled}}, "treStorage.enabled must be true or false")
        for name in ("volumeType", "availabilityZone"):
            for value in (None, "", 7, "PLAINTEXT\n"):
                self.refused({"treStorage": {name: value}}, f"treStorage.{name}")
        for value in (None, 0, -1, 1.5, 1000, "8", "PLAINTEXT"):
            self.refused({"treStorage": {"maxVolumesPerNode": value}}, "treStorage.maxVolumesPerNode")

    def test_the_path_of_the_key_file_names_one_directory(self):
        # Without tre, whose template has the same check.
        for path in ("clusters/*", "clusters/?", "clusters/[a]", "clusters/{a,b}", "../other", "clusters/../other", "clusters/..", "$x", "a,b", "!a", "a\\b"):
            self.refused({"tre": {"enabled": False}, "configRepo": {"clusterPath": path}}, "clusterPath must name one directory")
        for path in ("clusters/PLAINTEXT\n    - other", "clusters/<no value>PLAINTEXT", "clusters/PLAINTEXT\u2028"):
            self.refused({"tre": {"enabled": False}, "configRepo": {"clusterPath": path}}, "configRepo.clusterPath has")

    def test_the_path_of_the_key_file_arrives_as_it_is(self):
        for path in ("clusters/a #foo", "clusters/a: b", "clusters/'a\""):
            with self.subTest(path):
                app = application(manifests(helm("apps", {"tre": {"enabled": False}, "configRepo": {"clusterPath": path}}, [*CLUSTER, *OVERLAYS])))
                self.assertEqual(spec_source(app)["helm"]["valueFiles"], [f"$config/{path}/secrets/tre-storage.yaml"])

    def test_only_the_platform_project_may_deploy_it(self):
        projects = {m["metadata"]["name"]: m["spec"] for m in manifests(helm("argo", {"projects": {
            "enabled": True, "platformRepo": "https://git.example.org/p", "configRepo": "https://git.example.org/c"}})) if m["kind"] == "AppProject"}
        self.assertEqual(self.app["spec"]["project"], "platform-admin")
        for namespace in (DRIVER_NS, KEY_NS):
            destination = {"namespace": namespace, "name": "in-cluster"}
            self.assertIn(destination, projects["platform-admin"]["destinations"])
            self.assertNotIn(destination, projects["workloads"]["destinations"])

    def test_the_project_is_explicit(self):
        for missing in (None, ""):
            self.refused({"appProjects": {"platform": missing}}, "appProjects.platform must be set")
        for other in ("workloads", "default", ""):
            self.refused({"appProjects": {"tre-storage": other}}, "appProjects.tre-storage must not differ from appProjects.platform")
        app = application(manifests(helm("apps", {"appProjects": {"platform": "mine", "tre-storage": "mine"}}, [*CLUSTER, *OVERLAYS])))
        self.assertEqual(app["spec"]["project"], "mine")

    def test_the_example_does_not_switch_the_tre(self):
        """The class changes in a step of its own, when the driver is verified."""
        with_storage, without = (next(m for m in manifests(helm("apps", files=files)) if m["metadata"]["name"] == "tre")
                                 for files in ([*CLUSTER, *OVERLAYS], [*CLUSTER, OVERLAYS[0]]))
        self.assertEqual(with_storage, without)


def spec_source(app):
    return next(s for s in app["spec"]["sources"] if s.get("path"))


if __name__ == "__main__":
    unittest.main()
