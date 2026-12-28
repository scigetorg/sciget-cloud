"""What charts/tre renders for the page of the airlock and its login, units 6 and 7 of docs/tre-airlock.md.

The server is in test_tre_airlock_web.py, and what a bundle looks like in test_tre_airlock_bundle.py.
"""
import hashlib
import json
import re
import unittest
from unittest import mock

import yaml
from test_tre_airlock_records import ON, SOPS_VALUES
from test_tre_airlock_submission import CONTRACT, by_place, secret, variables
from test_tre_render import DNS, DROP_ALL, HUB, IN_THE_CONTRACT, IN_TRE, NAMESPACE, TRAEFIK, contract_peers, expect, read_policy
from tre_render import AIRLOCK_SECRETS, CHART, SECRETS, VALID_VALUES, render

PAGE, SOLVER = {"app": "airlock-web"}, {"acme.cert-manager.io/http01-solver": "true"}
HOST = "tre-airlock.example.org"
SCRIPTS = ("airlock_check.py", "airlock_evidence.py", "airlock_flags.py", "airlock_html.py", "airlock_store.py", "airlock_style.css", "airlock_web.py", "tre_db.py", "tre_gate.py")
# The names in the contract's Network table, and the pods that they stand for from this namespace.
NAMES = {"airlock page": PAGE, "airlock Postgres": {"app": "airlock-postgres"}, "airlock controller": {"app": "airlock-controller"}, "airlock backup": {"app": "airlock-backup"}}


def rows():
    text = CONTRACT[CONTRACT.index("## Network"):CONTRACT.index("## Identity")]
    return {cells[0]: cells[1:] for cells in ([cell.strip() for cell in line.strip("|").split("|")] for line in text.splitlines() if line.startswith("| "))}


class AirlockPageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.on, cls.off = by_place(render(SOPS_VALUES | ON)), by_place(render(SOPS_VALUES | {"nodeSelector": ON["nodeSelector"]}))
        cls.deployment = cls.of("Deployment", "airlock-web")["spec"]
        cls.template = cls.deployment["template"]
        [cls.container] = cls.template["spec"]["containers"]

    @classmethod
    def of(cls, kind, name, namespace="tre-airlock"):
        return cls.on[kind, namespace, name]

    def changed(self, **values):
        return by_place(render(SOPS_VALUES | ON | values))

    def test_the_policies_are_the_rows_of_the_contract(self):
        documented = {"airlock page": PAGE, "certificate solver of cert-manager, while it runs": SOLVER}
        names = NAMES | {"Traefik": TRAEFIK, "hub": IN_TRE | HUB}
        for pod, labels in documented.items():
            policy, namespace, receives, connects = rows()[pod]
            self.assertEqual(namespace, "`tre-airlock`")
            with mock.patch.dict(IN_THE_CONTRACT, names):
                wanted = labels, set(contract_peers(receives)), set(contract_peers(connects))
            self.assertEqual(read_policy(self.of("CiliumNetworkPolicy", policy.strip("`"))), wanted, pod)
        # The same, without the table.
        self.assertEqual(read_policy(self.of("CiliumNetworkPolicy", "airlock-web")), (
            PAGE, expect((TRAEFIK, "8080/TCP")), expect((IN_TRE | HUB, "8081/TCP"), ({"app": "airlock-postgres"}, "5432/TCP"), *DNS)))  # fmt: skip
        self.assertEqual(read_policy(self.of("CiliumNetworkPolicy", "acme-http01-solver")), (SOLVER, expect((TRAEFIK, "8089/TCP")), set()))

    def test_every_policy_of_both_namespaces_is_a_row_and_every_row_a_policy(self):
        text = CONTRACT[CONTRACT.index("## Network"):CONTRACT.index("Two rows of the hub's table")]
        documented = set()
        for line in text.splitlines():
            if row := re.fullmatch(r"\| [^|]+ \| `([\w-]+)` \| ([^|]+) \|.*", line):
                documented |= {(name, row[1]) for name in re.findall(r"`([\w-]+)`", row[2])}
        rendered = {(namespace, name) for kind, namespace, name in self.on if kind == "CiliumNetworkPolicy" and namespace in ("tre-airlock", "tre-run")}
        self.assertEqual(rendered, documented)
        self.assertEqual(len(rendered), 8)
        self.assertFalse([place for place in self.on if place[0] == "NetworkPolicy" and place[1] in ("tre-airlock", "tre-run")])

    def test_the_hub_gets_one_more_peer(self):
        self.assertIn("| hub | may receive from the airlock page, TCP 8081 |", CONTRACT)
        place = "CiliumNetworkPolicy", "tre", "hub"
        (labels, before, connects), (same, after, still) = read_policy(self.off[place]), read_policy(self.on[place])
        self.assertEqual((labels, connects), (same, still))
        self.assertEqual((after - before, before - after), (expect(({NAMESPACE: "tre-airlock"} | PAGE, "8081/TCP")), set()))

    def test_no_rule_leads_from_a_session_or_a_run_to_the_page(self):
        for place, manifest in self.on.items():
            if place[0] == "CiliumNetworkPolicy":
                _, _, connects = read_policy(manifest)
                self.assertFalse([target for _, target, _ in connects if "airlock-web" in target], place)

    def test_one_page_that_is_locked_down(self):
        self.assertEqual((self.deployment["replicas"], self.deployment["strategy"]), (1, {"type": "Recreate"}))
        self.assertEqual(self.deployment["selector"]["matchLabels"], PAGE)
        self.assertLessEqual(PAGE.items(), self.template["metadata"]["labels"].items())
        pod = self.template["spec"]
        self.assertEqual(set(pod), {"automountServiceAccountToken", "enableServiceLinks", "dnsConfig", "nodeSelector", "securityContext", "containers", "volumes"})
        self.assertIs(pod["automountServiceAccountToken"], False)
        self.assertIs(pod["enableServiceLinks"], False)
        self.assertEqual(pod["dnsConfig"], {"options": [{"name": "ndots", "value": "1"}]})
        self.assertEqual(pod["nodeSelector"], {"pool": "tre"})
        self.assertEqual(pod["securityContext"], {"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 1000, "seccompProfile": {"type": "RuntimeDefault"}})
        self.assertEqual(self.container["securityContext"], DROP_ALL | {"capabilities": {"drop": ["ALL"]}})
        self.assertEqual(self.container["resources"], {"requests": {"cpu": "100m", "memory": "256Mi"}, "limits": {"cpu": "1", "memory": "1Gi"}})
        hub = yaml.safe_load((CHART / "values.yaml").read_text())["jupyterhub"]["hub"]["image"]
        self.assertEqual(self.container["image"], f"{hub['name']}:{hub['tag']}")
        self.assertRegex(self.container["image"], r"@sha256:[a-f0-9]{64}$")
        self.assertEqual(pod["volumes"], [{"name": "files", "configMap": {"name": "airlock-web"}}])
        self.assertEqual(self.container["volumeMounts"], [{"name": "files", "mountPath": "/etc/airlock-web", "readOnly": True}])
        self.assertEqual(self.container["command"], ["python3", "/etc/airlock-web/airlock_web.py"])
        for probe in ("readinessProbe", "livenessProbe"):
            self.assertEqual(self.container[probe]["httpGet"], {"path": "/healthz", "port": "http"})

    def test_it_has_no_right_in_kubernetes(self):
        for (kind, _, _), manifest in self.on.items():
            if kind in ("ServiceAccount", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"):
                self.assertNotIn("airlock-web", json.dumps(manifest))

    def test_the_variables_are_those_of_the_contract(self):
        """The two keys that it uses, and the settings under "Identity"."""
        self.assertEqual(variables(self.container), {
            "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1", "JUPYTERHUB_CLIENT_ID": "service-tre-airlock", "JUPYTERHUB_HOST": "https://tre.example.org",
            "JUPYTERHUB_API_URL": "http://hub.tre.svc.cluster.local:8081/hub/api", "JUPYTERHUB_BASE_URL": "/", "JUPYTERHUB_SERVICE_PREFIX": "/",
            "JUPYTERHUB_OAUTH_CALLBACK_URL": f"https://{HOST}/oauth_callback", "JUPYTERHUB_PUBLIC_URL": f"https://{HOST}/",
            "JUPYTERHUB_API_TOKEN": secret("tre-airlock-secrets", "airlock-api-token"), "AIRLOCK_WEB_PASSWORD": secret("tre-airlock-secrets", "web-password"),
        })  # fmt: skip

    def test_the_configuration_is_two_lists_a_host_and_an_address(self):
        data = self.of("ConfigMap", "airlock-web")["data"]
        self.assertEqual(json.loads(data["config.json"]), {
            "domain": HOST, "allowedUsers": VALID_VALUES["allowedUsers"], "reviewers": ["bob"],
            "records": {"host": "airlock-postgres.tre-airlock.svc.cluster.local", "port": 5432, "database": "airlock"},
        })  # fmt: skip
        for name in SCRIPTS:
            self.assertEqual(data[name].rstrip("\n"), (CHART / "files" / name).read_text().rstrip("\n"))
        self.assertEqual(set(data), {"config.json", *SCRIPTS})

    def test_the_way_in(self):
        """Traefik reaches it on its own host only, with a certificate of its own, and never over plain HTTP."""
        ingress = self.of("Ingress", "airlock-web")
        self.assertEqual(ingress["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.entrypoints"], "websecure")
        self.assertEqual(ingress["spec"], {"ingressClassName": "traefik", "tls": [{"hosts": [HOST], "secretName": "airlock-web-tls"}], "rules": [{"host": HOST, "http": {"paths": [
            {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "airlock-web", "port": {"name": "http"}}}}]}}]})  # fmt: skip
        self.assertEqual(self.of("Certificate", "airlock-web-tls")["spec"], {
            "secretName": "airlock-web-tls", "issuerRef": {"name": "letsencrypt", "kind": "Issuer"}, "dnsNames": [HOST]})  # fmt: skip
        self.assertEqual(self.of("Issuer", "letsencrypt")["spec"], self.of("Issuer", "letsencrypt", "tre")["spec"])
        self.assertEqual(self.of("Service", "airlock-web")["spec"], {"selector": PAGE, "ports": [{"name": "http", "port": 8080, "targetPort": "http"}]})
        self.assertEqual(self.container["ports"], [{"name": "http", "containerPort": 8080}])
        # No other Ingress has this host, and this one not that of the hub.
        hosts = {place: [rule["host"] for rule in manifest["spec"]["rules"]] for place, manifest in self.on.items() if place[0] == "Ingress"}
        self.assertEqual([place for place, names in hosts.items() if HOST in names], [("Ingress", "tre-airlock", "airlock-web")])

    def test_the_token_is_in_two_secrets_and_nowhere_else(self):
        self.assertIn("| `airlockApiToken` | `airlock-api-token` in `tre/tre-secrets` and `tre-airlock/tre-airlock-secrets` | 6 |", CONTRACT)
        token = AIRLOCK_SECRETS["airlockApiToken"]
        found = {place for place, manifest in self.on.items() if token in json.dumps(manifest)}
        self.assertEqual(found, {("Secret", "tre", "tre-secrets"), ("Secret", "tre-airlock", "tre-airlock-secrets")})
        for place in found:
            self.assertEqual(self.on[place]["stringData"]["airlock-api-token"], token)
        self.assertNotIn("airlock-api-token", self.off["Secret", "tre", "tre-secrets"]["stringData"])

    def test_nobody_reads_or_decides_while_it_drains(self):
        changed = self.changed(airlock=ON["airlock"] | {"drain": True})
        self.assertEqual(changed["Deployment", "tre-airlock", "airlock-web"]["spec"]["replicas"], 0)
        self.assertIn("the page stays away until a new backup was made", CONTRACT)
        for kind in ("Ingress", "Service", "ConfigMap", "CiliumNetworkPolicy"):
            self.assertEqual(changed[kind, "tre-airlock", "airlock-web"], self.of(kind, "airlock-web"))

    def test_what_replaces_the_pod(self):
        """A script, the style sheet and its two keys. The lists do not: the page restarts by itself for them."""
        scripts = {name: (CHART / "files" / name).read_text() for name in SCRIPTS}
        text = json.dumps(scripts, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        for sign in "&<>":  # As Go writes them.
            text = text.replace(sign, f"\\u{ord(sign):04x}")
        self.assertEqual(self.template["metadata"]["annotations"]["checksum/scripts"], hashlib.sha256(text.encode()).hexdigest())
        for values, replaced in (
            ({"allowedUsers": ["bob"]}, False), ({"airlock": ON["airlock"] | {"reviewers": ["alice@example.org"]}}, False),
            *(({"secrets": SECRETS | AIRLOCK_SECRETS | {name: "x" * 40}}, name in ("airlockApiToken", "airlockWebPassword")) for name in AIRLOCK_SECRETS),
        ):  # fmt: skip
            template = self.changed(**values)["Deployment", "tre-airlock", "airlock-web"]["spec"]["template"]
            self.assertEqual(template != self.template, replaced, list(values))

    def test_the_order_of_a_sync(self):
        def wave(kind, name):
            return int(self.of(kind, name)["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave", 0))

        page = wave("Deployment", "airlock-web")
        self.assertLess(max(wave("CiliumNetworkPolicy", name) for name in ("airlock-web", "acme-http01-solver")), wave("ConfigMap", "airlock-web"))
        self.assertLess(wave("ConfigMap", "airlock-web"), page)
        self.assertLess(page, min(wave("Ingress", "airlock-web"), wave("Certificate", "airlock-web-tls"), wave("Issuer", "letsencrypt")))

    def test_no_earlier_wave_waits_for_a_backup(self):
        """With WaitForFirstConsumer, a PVC with no always-running consumer stays Pending (not healthy)
        until a Job mounts it. No such claim, and no CronJob, may sit in an earlier wave than the page's
        Ingress, Certificate and Issuer, and each sits in the last wave so ArgoCD finishes the sync
        without waiting for a backup to run.
        """
        def wave(manifest):
            return int(manifest["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave", 0))

        for drain in (False, True):
            with self.subTest(drain=drain):
                manifests = self.on if not drain else self.changed(airlock=ON["airlock"] | {"drain": True})
                page_wave = min(
                    wave(manifests[kind, "tre-airlock", name])
                    for kind, name in (("Ingress", "airlock-web"), ("Certificate", "airlock-web-tls"), ("Issuer", "letsencrypt"))
                )
                last_wave = max(wave(m) for m in manifests.values())
                bound_by_wave = set()
                for (kind, namespace, _), manifest in manifests.items():
                    if kind in ("Deployment", "StatefulSet", "DaemonSet"):
                        if kind != "DaemonSet" and manifest["spec"].get("replicas", 1) == 0:
                            continue
                        ns = namespace or "tre"
                        w = wave(manifest)
                        for volume in manifest["spec"]["template"]["spec"].get("volumes", []):
                            if "persistentVolumeClaim" in volume:
                                bound_by_wave.add((ns, volume["persistentVolumeClaim"]["claimName"], w))

                for (kind, namespace, name), manifest in manifests.items():
                    w = wave(manifest)
                    if kind == "PersistentVolumeClaim":
                        ns = namespace or "tre"
                        if (ns, name, w) not in bound_by_wave:
                            self.assertGreaterEqual(w, page_wave, f"{ns}/{name} has no always-running consumer in wave {w}")
                            self.assertEqual(w, last_wave, f"{ns}/{name} would block a later sync wave")
                    elif kind == "CronJob":
                        self.assertGreaterEqual(w, page_wave, f"CronJob {namespace}/{name} is before the page's wave")
                        self.assertEqual(w, last_wave, f"CronJob {namespace}/{name} would block a later sync wave")

                self.assertEqual(page_wave, last_wave)

    def test_nothing_of_it_stays_when_the_airlock_is_off(self):
        for (kind, namespace, name), manifest in self.on.items():
            if namespace == "tre-airlock" and name in ("airlock-web", "airlock-web-tls", "acme-http01-solver", "letsencrypt"):
                self.assertNotIn("argocd.argoproj.io/sync-options", manifest["metadata"].get("annotations", {}), kind)

    def test_the_role_of_the_page_may_call_five_functions(self):
        """verify_airlock_records.py asks the database itself."""
        granted = " ".join((CHART / "files/airlock/records.sql").read_text().split())
        found = re.findall(r"GRANT EXECUTE ON FUNCTION ([^;]+?) TO ([^;]*\bairlock_web\b[^;]*);", granted)
        self.assertEqual(found, [("airlock.own_exports, airlock.open_view, airlock.approve, airlock.reject, airlock.deliver", "airlock_web")])

    def test_the_hub_gets_the_login_of_the_page(self):
        data, before = self.of("ConfigMap", "tre-hub", "tre")["data"], self.off["ConfigMap", "tre", "tre-hub"]["data"]
        files = {name: (CHART / "files" / name).read_text().rstrip("\n") for name in ("tre_hub.py", "tre_hub_airlock.py")}
        self.assertEqual((data["tre_hub_base.py"].rstrip("\n"), data["tre_hub.py"].rstrip("\n")), (files["tre_hub.py"], files["tre_hub_airlock.py"]))
        # Off, the hub has what it had: neither the file nor a setting.
        self.assertEqual(before["tre_hub.py"].rstrip("\n"), files["tre_hub.py"])
        self.assertNotIn("airlock", before["config.json"])
        self.assertEqual({name for name in data if data[name] != before.get(name)}, {"tre_hub.py", "tre_hub_base.py", "config.json"})
        self.assertEqual(json.loads(data["config.json"]), json.loads(before["config.json"]) | {"airlock": {"domain": HOST}})


if __name__ == "__main__":
    unittest.main()
