"""What charts/tre renders of the airlock's records, unit 2 of docs/tre-airlock.md."""
import json
import os
import re
import subprocess
import unittest

import leaks
import yaml
from test_tre_render import DROP_ALL, PROTECTED, peer, read_policy
from tre_render import AIRLOCK, AIRLOCK_SECRETS, CHART, SECRETS, VALID_VALUES, render

SOPS_VALUES = {k: v for k, v in VALID_VALUES.items() if k != "useExistingSecrets"} | {"secrets": SECRETS | AIRLOCK_SECRETS}
ON = {"airlock": AIRLOCK | {"dataSize": "30Gi", "backupSize": "120Gi"}, "nodeSelector": {"pool": "tre"}}
POSTGRES, BACKUP = {"app": "airlock-postgres"}, {"app": "airlock-backup"}
# The pods of the Network table that exist so far, and of these the ones that this file is about.
PODS = {"airlock Postgres": POSTGRES, "airlock backup": BACKUP, "airlock controller": {"app": "airlock-controller"},
        "airlock page": {"app": "airlock-web"}}
OF_THE_RECORDS = ("airlock Postgres", "airlock backup")
# Unit 4b, see test_tre_airlock_job.py.
OF_A_RUN = [("CiliumNetworkPolicy", "tre-run", "run"), ("ServiceAccount", "tre-run", "tre-run"), ("PodTemplate", "tre-run", "tre-run"),
            *((kind, None, name) for kind in ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding") for name in ("tre-run-jobs", "tre-run-pods"))]  # fmt: skip
PASSWORDS = {"airlock_controller": "controller-password", "airlock_web": "web-password", "airlock_backup": "backup-password"}


class AirlockRecordsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        off = render(SOPS_VALUES | {"nodeSelector": ON["nodeSelector"]})
        cls.manifests = [m for m in render(SOPS_VALUES | ON) if m not in off]
        cls.there_when_off = {cls.place(m) for m in off}
        cls.server = cls.one("StatefulSet", "airlock-postgres")["spec"]["template"]
        cls.job = cls.one("CronJob", "airlock-backup")["spec"]["jobTemplate"]
        cls.backup = cls.job["spec"]["template"]

    @staticmethod
    def place(manifest):
        return manifest["kind"], manifest["metadata"].get("namespace"), manifest["metadata"]["name"]

    @classmethod
    def one(cls, kind, name):
        [found] = [m for m in cls.manifests if (m["kind"], m["metadata"]["name"]) == (kind, name)]
        return found

    def test_these_objects_and_no_other(self):
        """All that turning on adds, in every namespace. What it changes is in test_tre_airlock_submission.py."""
        objects = [place for place in map(self.place, self.manifests) if place not in self.there_when_off]
        records = [(kind, "tre-airlock", name) for kind, name in (
            ("CiliumNetworkPolicy", "airlock-postgres"), ("CiliumNetworkPolicy", "airlock-backup"), ("Secret", "tre-airlock-secrets"),
            ("ConfigMap", "airlock-postgres"), ("ConfigMap", "airlock-backup"), ("Issuer", "self-signed"), ("Certificate", "airlock-postgres-tls"),
            ("PersistentVolumeClaim", "airlock-postgres-data"), ("PersistentVolumeClaim", "airlock-backup"),
            ("Service", "airlock-postgres"), ("StatefulSet", "airlock-postgres"), ("CronJob", "airlock-backup"))]  # fmt: skip
        frame = [("ResourceQuota", "tre-run", "tre-run"), ("Namespace", None, "tre-airlock"), ("Namespace", None, "tre-run"),
                 ("CiliumNetworkPolicy", "tre-airlock", "default-deny"), ("CiliumNetworkPolicy", "tre-run", "default-deny")]  # fmt: skip
        submission = [(kind, "tre-airlock", "airlock-controller") for kind in ("CiliumNetworkPolicy", "ConfigMap", "Deployment", "ServiceAccount")]
        rights = [(kind, "tre-run", "airlock-controller") for kind in ("Role", "RoleBinding")]
        # Unit 6, see test_tre_airlock_page.py.
        page = [(kind, "tre-airlock", "airlock-web") for kind in ("CiliumNetworkPolicy", "ConfigMap", "Deployment", "Service", "Ingress")]
        page += [(kind, "tre-airlock", name) for kind, name in (("CiliumNetworkPolicy", "acme-http01-solver"), ("Issuer", "letsencrypt"), ("Certificate", "airlock-web-tls"))]
        self.assertCountEqual(objects, records + frame + submission + rights + page + OF_A_RUN)

    def test_the_policies_are_the_rows_of_the_contract_for_the_pods_that_exist(self):
        text = (CHART.parents[1] / "docs/tre-airlock.md").read_text()
        rows = [[cell.strip() for cell in line.strip("|").split("|")]
                for line in text[text.index("## Network"):text.index("## Identity")].splitlines() if line.startswith("| ")]  # fmt: skip
        rows = {row[0]: row[1:] for row in rows}

        def there(cell):
            """The peers in a cell that exist. The others come with the unit that brings their pod."""
            if cell == "nothing":
                return set()
            names, port = re.fullmatch(r"(.+), TCP (\d+)", re.sub(r" \([^)]*\)", "", cell)).groups()
            return {(*peer(PODS[name]), f"{port}/TCP") for name in re.split(", | and ", names) if name in PODS}

        for name in OF_THE_RECORDS:
            labels = PODS[name]
            with self.subTest(pod=name):
                policy, namespace, receives, connects = rows[name]
                self.assertEqual(namespace, "`tre-airlock`")
                found = read_policy(self.one("CiliumNetworkPolicy", policy.strip("`")))
                self.assertEqual(found, (labels, there(receives), there(connects)))
                self.assertTrue(found[1] or found[2])

    def test_the_labels_that_policies_and_operators_look_for(self):
        for labels, objects in ((POSTGRES, [self.server]), (BACKUP, [self.job, self.backup])):
            for item in objects:
                self.assertLessEqual(labels.items(), item["metadata"]["labels"].items())
        self.assertEqual(self.one("Service", "airlock-postgres")["spec"]["selector"], POSTGRES)
        self.assertEqual(self.one("StatefulSet", "airlock-postgres")["spec"]["selector"]["matchLabels"], POSTGRES)

    def test_every_container_is_locked_down(self):
        image = yaml.safe_load((CHART / "values.yaml").read_text())["postgres"]["image"]
        self.assertRegex(image, r"@sha256:[a-f0-9]{64}$")
        for template in (self.server, self.backup):
            pod = template["spec"]
            self.assertIs(pod["automountServiceAccountToken"], False)
            self.assertNotIn("serviceAccountName", pod)
            self.assertFalse({"hostNetwork", "hostPID", "hostIPC"} & set(pod))
            self.assertEqual(pod["nodeSelector"], {"pool": "tre"})
            self.assertLessEqual({"runAsNonRoot": True, "runAsUser": 999, "seccompProfile": {"type": "RuntimeDefault"}}.items(), pod["securityContext"].items())
            for container in pod.get("initContainers", []) + pod["containers"]:
                with self.subTest(container=container["name"]):
                    self.assertEqual(container["image"], image)
                    self.assertEqual(container["securityContext"], DROP_ALL | {"capabilities": {"drop": ["ALL"]}})
                    self.assertEqual(container["resources"], {"requests": {"cpu": "100m", "memory": "256Mi"}, "limits": {"cpu": "1", "memory": "1Gi"}})

    def test_mounts(self):
        def mounts(template):
            volumes = {}
            for volume in template["spec"]["volumes"]:
                name = volume.pop("name")
                [(kind, source)] = volume.items()
                volumes[name] = (kind, *source.values())
            return {
                container["name"]: {mount["mountPath"]: (*volumes[mount["name"]], mount.get("readOnly", False)) for mount in container["volumeMounts"]}
                for container in template["spec"].get("initContainers", []) + template["spec"]["containers"]
            }

        server = {
            "/var/lib/postgresql/data": ("persistentVolumeClaim", "airlock-postgres-data", False),
            "/opt/airlock-postgres": ("configMap", "airlock-postgres", True), "/var/run/postgresql": ("emptyDir", False),
        }  # fmt: skip
        self.assertEqual(mounts(json.loads(json.dumps(self.server))), {
            "bootstrap": server, "postgres": server | {"/etc/airlock-postgres-tls": ("secret", "airlock-postgres-tls", 0o440, True)},
        })  # fmt: skip
        self.assertEqual(mounts(json.loads(json.dumps(self.backup))), {"backup": {
            "/backup": ("persistentVolumeClaim", "airlock-backup", False), "/opt/airlock-backup": ("configMap", "airlock-backup", True),
        }})  # fmt: skip

    def test_variables(self):
        """Each container gets only the keys that it uses."""
        def secret(key):
            return {"secretKeyRef": {"name": "tre-airlock-secrets", "key": key}}

        def variables(container):
            self.assertNotIn("envFrom", container)
            return {entry["name"]: entry.get("value", entry.get("valueFrom")) for entry in container.get("env", [])}

        [bootstrap], [server] = self.server["spec"]["initContainers"], self.server["spec"]["containers"]
        self.assertEqual(variables(bootstrap), {f"{role.upper()}_PASSWORD": secret(key) for role, key in PASSWORDS.items()})
        self.assertEqual(variables(server), {})
        [backup] = self.backup["spec"]["containers"]
        self.assertEqual(variables(backup), {
            "PGHOST": "$(AIRLOCK_POSTGRES_SERVICE_HOST)", "PGDATABASE": "airlock", "PGUSER": "airlock_backup", "PGSSLMODE": "require",
            "PGCHANNELBINDING": "require", "PGPASSWORD": secret("backup-password"),
        })  # fmt: skip
        # Kubernetes sets the address of the server only with this.
        self.assertIs(self.backup["spec"]["enableServiceLinks"], True)

    def test_the_secrets(self):
        values = {"controller-password": "airlockControllerPassword", "web-password": "airlockWebPassword", "backup-password": "airlockBackupPassword",
                  "postgres-airlock-password": "postgresAirlockPassword", "airlock-api-token": "airlockApiToken"}  # fmt: skip
        actual = self.one("Secret", "tre-airlock-secrets")["stringData"]
        expected = {key: AIRLOCK_SECRETS[name] for key, name in values.items()}
        self.assertEqual(set(actual), set(expected))
        self.assertEqual([key for key in expected if actual[key] != expected[key]], [])
        for m in self.manifests:
            if m["kind"] != "Secret":
                leaks.without(self, json.dumps(m), ("PLAINTEXT",), m["metadata"]["name"])
        existing = render(VALID_VALUES | ON)
        self.assertFalse([m for m in existing if m["kind"] == "Secret" and m["metadata"].get("namespace") == "tre-airlock"])
        # A new password restarts the server, whose bootstrap sets it.
        changed = render(SOPS_VALUES | ON | {"secrets": SECRETS | AIRLOCK_SECRETS | {"airlockWebPassword": "x" * 40}})
        [server] = [m for m in changed if m["kind"] == "StatefulSet" and m["metadata"]["name"] == "airlock-postgres"]
        self.assertNotEqual(server["spec"]["template"]["metadata"]["annotations"], self.server["metadata"]["annotations"])

    def test_the_scripts_refuse_a_weak_or_missing_password(self):
        bootstrap = [f"{role.upper()}_PASSWORD" for role in PASSWORDS]
        for script, names in (("bootstrap.sh", bootstrap), ("backup.sh", ["PGPASSWORD"])):
            for name in names:
                for case, value in enumerate((None, "", "x" * 31, "x" * 20 + " " + "x" * 20, "x" * 40 + "\n")):
                    with self.subTest(script=script, name=name, case=case):
                        env = {"PATH": os.environ["PATH"]} | dict.fromkeys(names, "x" * 32) | {name: value}
                        done = subprocess.run(["bash", CHART / "files/airlock" / script], env={key: text for key, text in env.items() if text is not None},
                                              capture_output=True, text=True, check=False)  # fmt: skip
                        secrets_to_hide = ("x" * 32, *((value,) if isinstance(value, str) and value else ()))
                        leaks.without(self, done.stdout + done.stderr, secrets_to_hide)
                        expected = f"{name} must have at least 32 characters and no space or line break\n"
                        self.assertEqual((done.returncode, len(done.stdout)), (1, 0))
                        self.assertTrue(done.stderr == expected, f"unexpected stderr length={len(done.stderr)}")

    def test_the_claims_stay_and_nothing_else_does(self):
        protected = [m for m in self.manifests if "argocd.argoproj.io/sync-options" in m["metadata"].get("annotations", {})]
        self.assertTrue(all(m["metadata"]["annotations"]["argocd.argoproj.io/sync-options"] == PROTECTED for m in protected))
        frame = {("Namespace", None, "tre-airlock"), ("Namespace", None, "tre-run"), ("CiliumNetworkPolicy", "tre-airlock", "default-deny"),
                 ("CiliumNetworkPolicy", "tre-run", "default-deny"), ("ResourceQuota", "tre-run", "tre-run")}  # fmt: skip
        # Nobody can mount or read anything of these. They say what a run is, as long as the namespace is there.
        frame |= {place for place in OF_A_RUN if place[0] not in ("CiliumNetworkPolicy", "ServiceAccount")}
        claims = {"airlock-postgres-data": "30Gi", "airlock-backup": "120Gi"}
        self.assertEqual({(m["kind"], m["metadata"].get("namespace"), m["metadata"]["name"]) for m in protected},
                         frame | {("PersistentVolumeClaim", "tre-airlock", name) for name in claims})  # fmt: skip
        for name, size in claims.items():
            self.assertEqual(self.one("PersistentVolumeClaim", name)["spec"], {
                "accessModes": ["ReadWriteOnce"], "storageClassName": "encrypted", "resources": {"requests": {"storage": size}},
            })  # fmt: skip

    def test_policies_come_before_any_pod(self):
        waves = {(m["kind"], m["metadata"]["name"]): int(m["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave", 0)) for m in self.manifests}
        before = [wave for (kind, _), wave in waves.items() if kind == "CiliumNetworkPolicy"]
        between = [waves[place] for place in (("Secret", "tre-airlock-secrets"), ("Certificate", "airlock-postgres-tls"), ("ConfigMap", "airlock-postgres"))]
        self.assertLess(max(before), min(between))
        self.assertLess(max(between), waves["StatefulSet", "airlock-postgres"])
        self.assertEqual(waves["PersistentVolumeClaim", "airlock-postgres-data"], waves["StatefulSet", "airlock-postgres"])
        self.assertEqual(waves["PersistentVolumeClaim", "airlock-backup"], waves["CronJob", "airlock-backup"])
        self.assertGreater(waves["PersistentVolumeClaim", "airlock-backup"], waves["StatefulSet", "airlock-postgres"])

    def test_the_backup_runs_every_hour_one_at_a_time_and_once(self):
        spec = self.one("CronJob", "airlock-backup")["spec"]
        self.assertEqual((spec["schedule"], spec["concurrencyPolicy"]), ("0 * * * *", "Forbid"))
        self.assertEqual((self.job["spec"]["backoffLimit"], self.backup["spec"]["restartPolicy"]), (0, "Never"))
        # Two hours: one for a run that has the lock, one for its own work. Two late backups are within the limit of 6 hours.
        self.assertEqual(self.job["spec"]["activeDeadlineSeconds"], 7200)

    def test_the_server_logs_no_error_and_no_statement(self):
        settings = dict(re.findall(r"(?m)^(\w+) = '?([^'#\n]*?)'?(?: *#.*)?$", (CHART / "files/airlock/postgresql.conf").read_text()))
        self.assertLessEqual({"log_min_messages": "log", "log_statement": "none", "log_min_error_statement": "panic", "log_error_verbosity": "terse",
                              "ssl": "on", "password_encryption": "scram-sha-256"}.items(), settings.items())  # fmt: skip
        access = [line.split() for line in (CHART / "files/airlock/pg_hba.conf").read_text().splitlines() if line and not line.startswith("#")]
        network = [line for line in access if line[0] != "local"]
        self.assertEqual({tuple(line[1:3]) for line in network if line[-1] != "reject"}, {("airlock", role) for role in PASSWORDS})
        self.assertTrue(all(line[0] == "hostssl" and line[-1] == "scram-sha-256" for line in network if line[-1] != "reject"))
        self.assertEqual(network[-1][:4], ["host", "all", "all", "all"])
        self.assertEqual(network[-1][-1], "reject")


if __name__ == "__main__":
    unittest.main()
