"""What charts/tre renders, checked against docs/tre-hub.md."""
import base64
import json
import pathlib
import re
import unittest

import leaks
import yaml
from tre_render import AIRLOCK, CHART, SECRETS, VALID_VALUES, helm_template, render

SOPS_VALUES = {k: v for k, v in VALID_VALUES.items() if k != "useExistingSecrets"} | {"secrets": SECRETS}
PROTECTED = "Prune=false,Delete=false"
NAMESPACE = "k8s:io.kubernetes.pod.namespace"
DROP_ALL = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True}

HUB = {"app": "jupyterhub", "component": "hub"}
PROXY = {"app": "jupyterhub", "component": "proxy"}
SESSION = {"app": "jupyterhub", "component": "singleuser-server"}
GATE = {"app": "tre-gate"}
POSTGRES = {"app": "tre-postgres"}
LOAD_JOB = {"app": "tre-load-job"}
TRAEFIK = {NAMESPACE: "traefik", "app.kubernetes.io/name": "traefik"}
IN_DATA = {NAMESPACE: "tre-data"}
IN_TRE = {NAMESPACE: "tre"}


def only(node, *keys, optional=()):
    """The values of `keys`, if `node` has those and no field that this test does not know."""
    if not isinstance(node, dict) or not set(keys) <= set(node) <= {*keys, *optional}:
        raise AssertionError(f"expected {keys} and at most {optional}: {node}")
    return [node[key] for key in keys]


def labels_of(selector):
    [labels] = only(selector, "matchLabels")
    if not labels or not all(isinstance(text, str) for item in labels.items() for text in item):
        raise AssertionError(f"a selector without labels: {selector}")
    return labels


def port_of(entry):
    port, protocol = only(entry, "port", "protocol")
    if not re.fullmatch(r"[1-9][0-9]*", port) or protocol not in ("TCP", "UDP"):
        raise AssertionError(f"not one port: {entry}")
    return f"{port}/{protocol}"


def peer(target):
    """(kind, peer) of labels, or of a pair such as ("Entities", "world"). Labels can look like any other kind."""
    kind, target = target if isinstance(target, tuple) else ("Endpoints", target)
    return kind, json.dumps(target, sort_keys=True)


def peers(rules, side):
    """Flatten rules to (kind, peer, port/protocol). What this cannot read is an error, as it may permit more."""
    kinds = {
        "fromEndpoints": labels_of, "toEndpoints": labels_of, "toEntities": lambda entity: ("Entities", entity),
        "toFQDNs": lambda name: ("FQDNs", only(name, "matchName")[0]),
    }  # fmt: skip
    if rules in (None, [{}]):  # In Cilium an empty rule matches no peer.
        return set()
    found = set()
    for rule in rules:
        [kind] = set(rule) & {kind for kind in kinds if kind.startswith(side)} or [f"{side}Endpoints"]
        targets, port_rules = only(rule, kind, "toPorts")
        if not targets or not port_rules:
            raise AssertionError(f"every peer or every port: {rule}")
        for port_rule in port_rules:
            [ports] = only(port_rule, "ports", optional=["rules"])
            ports = [port_of(entry) for entry in ports]
            if "rules" in port_rule:
                [names] = only(port_rule["rules"], "dns")
                if side != "to" or {port.split("/")[0] for port in ports} != {"53"}:
                    raise AssertionError(f"DNS names on another port: {rule}")
                for name in names:
                    only(name, "matchName" if "matchName" in name else "matchPattern")
            if not ports:
                raise AssertionError(f"every port: {rule}")
            found |= {(*peer(kinds[kind](target)), port) for target in targets for port in ports}
    return found


def read_policy(manifest):
    """(labels of the pods, peers they may receive from, peers they may connect to)"""
    _, _, _, spec = only(manifest, "apiVersion", "kind", "metadata", "spec")
    [selector] = only(spec, "endpointSelector", optional=["enableDefaultDeny", "ingress", "egress"])
    if spec.get("enableDefaultDeny", {"ingress": True, "egress": True}) != {"ingress": True, "egress": True}:
        raise AssertionError("a policy without the default deny")
    return labels_of(selector) if selector else {}, peers(spec.get("ingress"), "from"), peers(spec.get("egress"), "to")


def expect(*pairs):
    return {(*peer(target), port) for target, port in pairs}


DNS = [
    ({NAMESPACE: "kube-system", "k8s-app": "kube-dns"}, "53/UDP"),
    ({NAMESPACE: "kube-system", "k8s-app": "kube-dns"}, "53/TCP"),
]


# The pods that the Network table of the contract names, with their namespace.
IN_THE_CONTRACT = {
    "session": IN_TRE | SESSION,
    "gate": IN_TRE | GATE,
    "hub proxy": IN_TRE | PROXY,
    "hub": IN_TRE | HUB,
    "certificate solver of cert-manager": IN_TRE | {"acme.cert-manager.io/http01-solver": "true"},
    "Postgres": IN_DATA | POSTGRES,
    "load job": IN_DATA | LOAD_JOB,
    "every pod": None,
    "Traefik": TRAEFIK,
    "Kubernetes API": ("Entities", "kube-apiserver"),
    "identity provider": {NAMESPACE: "jupyter"} | HUB,
    "DNS": {NAMESPACE: "kube-system", "k8s-app": "kube-dns"},
}


def contract_peers(cell):
    """Read "hub proxy and hub, TCP 80 (a remark); DNS, UDP and TCP 53" as (kind, peer, port/protocol)."""
    if cell == "nothing":
        return
    for clause in re.sub(r" \([^)]*\)", "", cell).split("; "):
        names, protocols, ports = re.fullmatch(r"(.+), ((?:TCP|UDP)(?: and (?:TCP|UDP))?) (\d+(?: and \d+)*)", clause).groups()
        for name in re.split(", | and ", names):
            for protocol in protocols.split(" and "):
                for port in ports.split(" and "):
                    yield *peer(IN_THE_CONTRACT[name]), f"{port}/{protocol}"


IN_CLUSTER = {"matchPattern": "**.cluster.local"}


class RenderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifests = render(VALID_VALUES)
        cls.sops = render(SOPS_VALUES)

    def one(self, kind, name, manifests=None, namespace=None):
        found = [
            m for m in manifests or self.manifests
            if m["kind"] == kind and m["metadata"]["name"] == name
            and namespace in (None, m["metadata"].get("namespace"))
        ]  # fmt: skip
        self.assertEqual(len(found), 1, f"{kind}/{name}")
        return found[0]

    def pod(self, kind, name):
        return self.one(kind, name)["spec"]["template"]["spec"]

    # Network

    def test_network_table(self):
        """Every row of the contract's Network table, and no other policy."""
        table = {
            ("tre", "default-deny"): ({}, expect(), expect()),
            ("tre-data", "default-deny"): ({}, expect(), expect()),
            ("tre", "session"): (
                SESSION, expect((PROXY, "80/TCP"), (HUB, "80/TCP")),
                expect((IN_DATA | POSTGRES, "5432/TCP")),
            ),
            ("tre", "gate"): (
                GATE, expect((TRAEFIK, "8080/TCP")),
                expect((PROXY, "8000/TCP"), (HUB, "8081/TCP"), *DNS),
            ),
            ("tre", "hub-proxy"): (
                PROXY, expect((GATE, "8000/TCP"), (HUB, "8001/TCP")),
                expect((HUB, "8081/TCP"), (SESSION, "80/TCP")),
            ),
            ("tre", "hub"): (
                HUB, expect((PROXY, "8081/TCP"), (GATE, "8081/TCP")),
                expect(
                    (("Entities", "kube-apiserver"), "443/TCP"),
                    (("Entities", "kube-apiserver"), "6443/TCP"), (PROXY, "8001/TCP"), (SESSION, "80/TCP"),
                    (IN_DATA | POSTGRES, "5432/TCP"), ({NAMESPACE: "jupyter"} | HUB, "8081/TCP"), *DNS,
                ),
            ),
            ("tre", "acme-http01-solver"): (
                {"acme.cert-manager.io/http01-solver": "true"}, expect((TRAEFIK, "8089/TCP")), expect(),
            ),
            ("tre-data", "postgres"): (
                POSTGRES,
                expect((IN_TRE | SESSION, "5432/TCP"), (IN_TRE | HUB, "5432/TCP"), (LOAD_JOB, "5432/TCP")),
                expect(),
            ),
            ("tre-data", "load-job"): (LOAD_JOB, expect(), expect((POSTGRES, "5432/TCP"))),
        }  # fmt: skip
        rendered = {}
        for m in self.manifests:
            self.assertNotEqual(m["kind"], "NetworkPolicy", "an upstream policy would widen the rules")
            if m["kind"] == "CiliumNetworkPolicy":
                rendered[m["metadata"]["namespace"], m["metadata"]["name"]] = read_policy(m)
        self.assertEqual(rendered, table)

    def test_the_contract_has_a_row_for_every_rule(self):
        """The Network table in docs/tre-hub.md, read as (namespace, policy, direction, peer, port), and nothing else."""
        text = (CHART.parents[1] / "docs/tre-hub.md").read_text()
        rows = [
            [cell.strip() for cell in line.strip("|").split("|")]
            for line in text[text.index("## Network"):text.index("## Identity")].splitlines() if line.startswith("| ")
        ]  # fmt: skip
        self.assertEqual(rows.pop(0), ["Pod", "Policy", "Namespace", "May receive from", "May connect to"])
        documented, pods = [], {}
        for pod, policy, namespaces, *directions in rows:
            for namespace in re.findall(r"`([^`]+)`", namespaces):
                policy = policy.strip("`")
                self.assertNotIn((namespace, policy), pods)
                pods[namespace, policy] = IN_THE_CONTRACT[pod.partition(",")[0]]
                for side, cell in zip(("from", "to"), directions):
                    documented += [(namespace, policy, side, *found) for found in contract_peers(cell)]
        rendered, selected = [], {}
        for m in self.manifests:
            if m["kind"] == "CiliumNetworkPolicy":
                namespace, policy = m["metadata"]["namespace"], m["metadata"]["name"]
                labels, *directions = read_policy(m)
                selected[namespace, policy] = {NAMESPACE: namespace} | labels if labels else None
                for side, found in zip(("from", "to"), directions):
                    for kind, target, port in found:
                        if kind == "Endpoints":
                            _, target = peer({NAMESPACE: namespace} | json.loads(target))
                        rendered.append((namespace, policy, side, kind, target, port))
        self.assertEqual(pods, selected)
        self.assertEqual(sorted(documented), sorted(rendered))

    def test_a_permission_that_the_table_cannot_show_is_an_error(self):
        """Each of these opens more than the pairs above would say."""
        port = {"port": "80", "protocol": "TCP"}
        rule = {"fromEndpoints": [{"matchLabels": PROXY}], "toPorts": [{"ports": [port]}]}
        egress = {"toEndpoints": [{"matchLabels": PROXY}], "toPorts": [{"ports": [port]}]}
        policy = {"apiVersion": "", "kind": "", "metadata": {}, "spec": {"endpointSelector": {"matchLabels": SESSION}}}

        def with_spec(**fields):
            return policy | {"spec": policy["spec"] | fields}

        def with_ports(*ports, **fields):
            return with_spec(ingress=[rule | {"toPorts": [{"ports": list(ports)} | fields]}])

        read_policy(with_spec(ingress=[rule], egress=[egress]))
        for name, wider in {
            "no peer": with_spec(ingress=[rule, {"toPorts": rule["toPorts"]}]),
            "no peer to connect to": with_spec(egress=[{"toPorts": egress["toPorts"]}]),
            "an empty list of peers": with_spec(ingress=[rule | {"fromEndpoints": []}]),
            "a selector for every pod": with_spec(ingress=[rule | {"fromEndpoints": [{}]}]),
            "a selector with no labels": with_spec(ingress=[rule | {"fromEndpoints": [{"matchLabels": {}}]}]),
            "expressions": with_spec(ingress=[rule | {"fromEndpoints": [{"matchLabels": PROXY, "matchExpressions": []}]}]),
            "an entity": with_spec(ingress=[{"fromEntities": ["world"], "toPorts": rule["toPorts"]}]),
            "addresses": with_spec(ingress=[rule | {"fromCIDR": ["192.0.2.0/24"]}]),
            "every name": with_spec(egress=[{"toFQDNs": [{"matchPattern": "*"}], "toPorts": rule["toPorts"]}]),
            "no port": with_spec(ingress=[{"fromEndpoints": rule["fromEndpoints"]}]),
            "an empty list of ports": with_ports(),
            "a range of ports": with_ports(port | {"endPort": 81}),
            "port 0": with_ports(port | {"port": "0"}),
            "every protocol": with_ports({"port": "80"}),
            "another protocol": with_ports(port | {"protocol": "ANY"}),
            "rules of another kind": with_ports(port, rules={"http": [{}]}),
            "ICMP": with_spec(ingress=[rule, {"icmps": [{"fields": [{"type": 8}]}]}]),
            "an empty rule among others": with_spec(ingress=[rule, {}]),
            "no default deny": with_spec(enableDefaultDeny={"ingress": False, "egress": True}),
            "a deny rule": with_spec(ingressDeny=[rule]),
            "expressions for the pods": with_spec(endpointSelector={"matchLabels": SESSION, "matchExpressions": []}),
            "more than one spec": policy | {"specs": [policy["spec"]]},
        }.items():
            with self.subTest(name), self.assertRaises(AssertionError):
                read_policy(wider)

    def test_labels_are_not_taken_for_another_kind_of_peer(self):
        ports = [{"ports": [{"port": "443", "protocol": "TCP"}]}]
        for other, labels in (
            ({"toEntities": ["kube-apiserver"]}, {"entity": "kube-apiserver"}),
            ({"toEntities": ["kube-apiserver"]}, {"Entities": "kube-apiserver"}),
            ({"toFQDNs": [{"matchName": "idp.example.org"}]}, {"fqdn": "idp.example.org"}),
            ({"toFQDNs": [{"matchName": "idp.example.org"}]}, {"matchName": "idp.example.org"}),
        ):
            with self.subTest(labels=labels):
                endpoints = {"toEndpoints": [{"matchLabels": labels}], "toPorts": ports}
                self.assertNotEqual(peers([other | {"toPorts": ports}], "to"), peers([endpoints], "to"))
        # The same change in the rendered policy of the hub.
        policy = json.loads(json.dumps(self.one("CiliumNetworkPolicy", "hub")))
        [rule] = [rule for rule in policy["spec"]["egress"] if rule.pop("toEntities", None)]
        rule["toEndpoints"] = [{"matchLabels": {"entity": "kube-apiserver"}}]
        self.assertNotEqual(read_policy(policy), read_policy(self.one("CiliumNetworkPolicy", "hub")))

    def test_no_value_loosens_the_way_to_a_session(self):
        """The gate protects a session only while nothing can go around it."""
        altered = render(VALID_VALUES | {
            "domain": "other.example.org",
            "nodeSelector": {"pool": "x"},
            "ingress": {"className": "other", "controllerNamespace": "other"},
            "identityProvider": {
                "authorizeUrl": "https://idp.example.org/a", "tokenUrl": "http://idp.other.svc.cluster.local:9000/token",
                "userdataUrl": "http://idp.other.svc.cluster.local:9000/me", "podLabels": {"app": "other"},
            },
            "session": {"nodeSelector": {"pool": "x"}, "workspaceSize": "1Gi"},
            "postgres": {"testFixture": True, "dataSize": "60Gi"},
            "jupyterhub": {"cull": {"timeout": 60}, "hub": {"nodeSelector": {"pool": "x"}}},
        })  # fmt: skip
        for manifests in (self.manifests, altered):
            into_sessions, into_proxy = set(), set()
            for m in manifests:
                if m["kind"] != "CiliumNetworkPolicy" or m["metadata"]["namespace"] != "tre":
                    continue
                selected, ingress, _ = read_policy(m)
                if selected.items() <= SESSION.items():
                    into_sessions |= ingress
                if selected.items() <= PROXY.items():
                    into_proxy |= ingress
            self.assertEqual(into_sessions, expect((PROXY, "80/TCP"), (HUB, "80/TCP")))
            self.assertEqual(into_proxy, expect((GATE, "8000/TCP"), (HUB, "8001/TCP")))
            self.assertEqual(
                self.one("CiliumNetworkPolicy", "session", manifests),
                self.one("CiliumNetworkPolicy", "session"),
            )

    def test_both_namespaces_deny_by_default(self):
        for namespace in ("tre", "tre-data"):
            spec = self.one("CiliumNetworkPolicy", "default-deny", namespace=namespace)["spec"]
            self.assertEqual(spec["endpointSelector"], {})
            self.assertEqual(spec["enableDefaultDeny"], {"ingress": True, "egress": True})
            self.assertEqual((spec["ingress"], spec["egress"]), ([{}], [{}]))

    def test_policies_select_the_pods_the_chart_creates(self):
        for kind, name, labels in (
            ("Deployment", "hub", HUB), ("Deployment", "proxy", PROXY),
            ("Deployment", "tre-gate", GATE), ("StatefulSet", "tre-postgres", POSTGRES),
        ):  # fmt: skip
            pod_labels = self.one(kind, name)["spec"]["template"]["metadata"]["labels"]
            self.assertLessEqual(labels.items(), pod_labels.items())

    def test_an_external_provider_is_allowed_by_name(self):
        provider = {
            "authorizeUrl": "https://idp.example.org/authorize",
            "tokenUrl": "https://idp.example.org/token",
            "userdataUrl": "https://api.example.org:8443/me",
        }
        manifests = render(VALID_VALUES | {"identityProvider": provider})
        egress = self.one("CiliumNetworkPolicy", "hub", manifests)["spec"]["egress"]
        found = peers(egress, "to")
        self.assertLessEqual(
            expect((("FQDNs", "idp.example.org"), "443/TCP"), (("FQDNs", "api.example.org"), "8443/TCP")), found
        )
        self.assertNotIn("jupyter\"", str(found))
        names = {"matchName": "idp.example.org"}, {"matchName": "api.example.org"}
        self.assertEqual(self.dns_names("hub", manifests), [IN_CLUSTER, *names])
        self.assertEqual(self.dns_names("gate", manifests), [IN_CLUSTER])

    def dns_names(self, policy, manifests=None):
        egress = self.one("CiliumNetworkPolicy", policy, manifests)["spec"]["egress"]
        [dns] = [r for r in egress if "kube-dns" in str(r)]
        [ports] = dns["toPorts"]
        return ports["rules"]["dns"]

    def test_only_names_the_hub_and_the_gate_need_resolve(self):
        for policy, workload in (("hub", "hub"), ("gate", "tre-gate")):
            self.assertEqual(self.dns_names(policy), [IN_CLUSTER])
            # Otherwise a node's search domain, which the rule refuses, is tried first.
            self.assertEqual(
                self.pod("Deployment", workload)["dnsConfig"], {"options": [{"name": "ndots", "value": "1"}]}
            )
        for m in self.manifests:
            if m["kind"] == "CiliumNetworkPolicy" and m["metadata"]["name"] not in ("hub", "gate"):
                self.assertNotIn("kube-dns", str(m))

    # Order

    def test_policies_are_in_place_before_any_pod(self):
        def wave(m):
            return int(m["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave", 0))

        for manifests in (self.manifests, self.sops):
            waves = {}
            for m in manifests:
                waves.setdefault(m["kind"], set()).add(wave(m))
            pods = waves["Deployment"] | waves["StatefulSet"]
            self.assertEqual(len(pods), 1)
            [pods] = pods
            self.assertLess(max(waves["Namespace"]), min(waves["CiliumNetworkPolicy"]))
            others = [w for kind, found in waves.items() if kind not in ("Namespace", "CiliumNetworkPolicy") for w in found]
            self.assertLess(max(waves["CiliumNetworkPolicy"]), min(others))
            self.assertGreater(min(waves["Ingress"]), pods)
            # ArgoCD waits for a claim to be bound, and it may need its pod for that.
            self.assertEqual(waves["PersistentVolumeClaim"], {pods})
            for m in manifests:
                if m["kind"] in ("ConfigMap", "Secret") and m["metadata"]["name"] != "hub":
                    self.assertLess(wave(m), pods, m["metadata"]["name"])
            self.assertLess(wave(self.one("Certificate", "tre-postgres-tls", manifests)), pods)

    # Request path

    def test_the_gate_is_the_only_way_in(self):
        [ingress] = [m for m in self.manifests if m["kind"] in ("Ingress", "IngressRoute")]
        self.assertEqual(ingress["metadata"]["namespace"], "tre")
        self.assertEqual(ingress["spec"]["ingressClassName"], "traefik")
        [rule] = ingress["spec"]["rules"]
        self.assertEqual(rule["host"], "tre.example.org")
        [path] = rule["http"]["paths"]
        self.assertEqual(path["backend"]["service"]["name"], "tre-gate")
        self.assertEqual(ingress["spec"]["tls"], [{"hosts": ["tre.example.org"], "secretName": "tre-tls"}])
        self.assertEqual(ingress["metadata"]["annotations"], {
            "argocd.argoproj.io/sync-wave": "1",
            "traefik.ingress.kubernetes.io/router.entrypoints": "websecure",
            "traefik.ingress.kubernetes.io/router.middlewares": "tre-root-to-hub@kubernetescrd",
        })  # fmt: skip
        redirect = self.one("Middleware", "root-to-hub", namespace="tre")["spec"]["redirectRegex"]
        self.assertEqual(redirect["replacement"], "https://tre.example.org/hub/")
        for url, matches in {
            "https://tre.example.org/": True, "https://tre.example.org": True, "https://tre.example.org/?a=b": True,
            "https://tre.example.org/hub/": False, "https://tre.example.org/user/a/": False,
        }.items():  # fmt: skip
            self.assertEqual(bool(re.search(redirect["regex"], url)), matches, url)
        self.assertEqual(self.one("Certificate", "tre-tls")["spec"]["issuerRef"]["kind"], "Issuer")
        self.one("Issuer", "letsencrypt")
        for m in self.manifests:
            if m["kind"] == "Service":
                self.assertIn(m["spec"].get("type", "ClusterIP"), ("ClusterIP",), m["metadata"]["name"])

    def test_gate_environment(self):
        [gate] = self.pod("Deployment", "tre-gate")["containers"]
        self.assertEqual(gate["command"], ["python3", "/srv/tre-gate/tre_gate.py"])
        environment = {e["name"]: e.get("value", e.get("valueFrom")) for e in gate["env"]}
        self.assertEqual(
            {k: v for k, v in environment.items() if not k.startswith("PYTHON")},
            {
                "TRE_GATE_UPSTREAM": "http://proxy-public.tre.svc.cluster.local:80",
                "TRE_GATE_PORT": "8080",
                "TRE_GATE_ORIGIN": "https://tre.example.org",
                "JUPYTERHUB_API_TOKEN": {"secretKeyRef": {"name": "tre-secrets", "key": "gate-api-token"}},
                "JUPYTERHUB_API_URL": "http://hub.tre.svc.cluster.local:8081/hub/api",
                "JUPYTERHUB_CLIENT_ID": "service-tre-gate",
                "JUPYTERHUB_SERVICE_PREFIX": "/services/tre-gate/",
                "JUPYTERHUB_OAUTH_CALLBACK_URL": "https://tre.example.org/services/tre-gate/oauth_callback",
                "JUPYTERHUB_BASE_URL": "/",
                "JUPYTERHUB_HOST": "",
            },
        )
        for probe in ("livenessProbe", "readinessProbe"):
            self.assertEqual(gate[probe]["httpGet"]["path"], "/tre-gate/healthz")

    # Workloads

    def test_every_workload_is_locked_down(self):
        workloads = [m for m in self.manifests if m["kind"] in ("Deployment", "StatefulSet", "DaemonSet", "Job")]
        self.assertEqual(
            sorted((m["kind"], m["metadata"]["name"]) for m in workloads),
            [("Deployment", "hub"), ("Deployment", "proxy"), ("Deployment", "tre-gate"), ("StatefulSet", "tre-postgres")],
        )
        for m in workloads:
            pod = m["spec"]["template"]["spec"]
            name = m["metadata"]["name"]
            if name != "hub":
                self.assertIs(pod["automountServiceAccountToken"], False, name)
            for key in ("hostNetwork", "hostPID", "hostIPC"):
                self.assertNotIn(key, pod)
            self.assertFalse([v for v in pod.get("volumes", []) if "hostPath" in v])
            for container in pod.get("initContainers", []) + pod["containers"]:
                with self.subTest(workload=name, container=container["name"]):
                    security = pod.get("securityContext", {}) | container["securityContext"]
                    self.assertLessEqual(DROP_ALL.items(), security.items())
                    self.assertEqual(security["capabilities"], {"drop": ["ALL"]})
                    self.assertIs(security["runAsNonRoot"], True)
                    self.assertGreater(security["runAsUser"], 0)
                    self.assertEqual(security["seccompProfile"], {"type": "RuntimeDefault"})
                    self.assertRegex(container["image"], r"@sha256:[a-f0-9]{64}$")

    def test_namespaces(self):
        for name, level in (("tre", "baseline"), ("tre-data", "restricted")):
            metadata = self.one("Namespace", name)["metadata"]
            self.assertEqual(metadata["labels"]["pod-security.kubernetes.io/enforce"], level)
            self.assertEqual(metadata["annotations"]["argocd.argoproj.io/sync-options"], PROTECTED)

    def test_every_claim_is_protected_and_encrypted(self):
        claims = {m["metadata"]["name"]: m for m in self.manifests if m["kind"] == "PersistentVolumeClaim"}
        self.assertEqual(sorted(claims), ["hub-db-dir", "tre-postgres-audit", "tre-postgres-data", "tre-postgres-temp"])
        for name, claim in claims.items():
            self.assertEqual(claim["metadata"]["annotations"]["argocd.argoproj.io/sync-options"], PROTECTED)
            self.assertEqual(claim["spec"]["storageClassName"], "encrypted")
            self.assertEqual(claim["metadata"]["namespace"], "tre" if name == "hub-db-dir" else "tre-data")
        hub = self.pod("Deployment", "hub")
        [volume] = [v["name"] for v in hub["volumes"] if v.get("persistentVolumeClaim") == {"claimName": "hub-db-dir"}]
        self.assertIn({"name": volume, "mountPath": "/srv/jupyterhub"}, hub["containers"][0]["volumeMounts"])

    def test_the_hub_role_covers_pods_claims_and_events_only(self):
        """It cannot read Secrets, though a pod it creates in tre can mount them."""
        for m in self.manifests:
            self.assertNotIn(m["kind"], ("ClusterRole", "ClusterRoleBinding"))
        [role] = [m for m in self.manifests if m["kind"] == "Role"]
        self.assertEqual(role["metadata"]["namespace"], "tre")
        resources = {r for rule in role["rules"] for r in rule["resources"]}
        self.assertEqual(resources, {"pods", "persistentvolumeclaims", "events"})
        self.assertNotIn("*", {v for rule in role["rules"] for v in rule["verbs"]})

    def test_the_hub_refuses_logins_if_its_configuration_did_not_load(self):
        values = yaml.safe_load(base64.b64decode(self.one("Secret", "hub")["data"]["values.yaml"]))
        self.assertEqual(values["hub"]["config"]["JupyterHub"]["authenticator_class"], "null")
        self.assertIs(values["cull"]["enabled"], True)
        self.assertGreater(values["cull"]["maxAge"], 0)
        self.assertEqual(list(values["hub"]["extraConfig"]), ["tre"])

    # Secrets

    def test_secrets_reach_only_their_own_objects(self):
        homes = {
            "hubCookieSecret": {("tre-secrets", "cookie-secret")},
            "proxyAuthToken": {("tre-secrets", "proxy-auth-token")},
            "gateApiToken": {("tre-secrets", "gate-api-token")},
            "oauthClientId": {("tre-secrets", "oauth-client-id")},
            "oauthClientSecret": {("tre-secrets", "oauth-client-secret")},
            "postgresSuperuserPassword": {("tre-data-secrets", "postgres-superuser-password")},
            "postgresOwnerPassword": {("tre-data-secrets", "postgres-owner-password")},
            "postgresBrokerPassword": {
                ("tre-secrets", "postgres-broker-password"), ("tre-data-secrets", "postgres-broker-password"),
            },
        }  # fmt: skip
        found = {key: set() for key in SECRETS}
        for m in self.sops:
            if m["kind"] == "Secret" and m["metadata"]["name"] != "hub":
                self.assertEqual(
                    m["metadata"]["namespace"], {"tre-secrets": "tre", "tre-data-secrets": "tre-data"}[m["metadata"]["name"]]
                )
                for data_key, value in m["stringData"].items():
                    [name] = [k for k, v in SECRETS.items() if v == value]
                    found[name].add((m["metadata"]["name"], data_key))
                continue
            text = json.dumps(m)
            if m["kind"] == "Secret":
                text += "".join(base64.b64decode(v).decode() for v in m["data"].values())
            for name, value in SECRETS.items():
                if name != "oauthClientId":
                    leaks.without(self, text, (value,), f"{name} in {m['kind']}/{m['metadata']['name']}")
        self.assertEqual(found, homes)

    def test_existing_secrets_render_no_secret_object(self):
        self.assertEqual([m["metadata"]["name"] for m in self.manifests if m["kind"] == "Secret"], ["hub"])

    def test_every_reference_names_something_that_exists(self):
        """Walks the parsed manifests, so a misspelt Secret, ConfigMap, claim or key fails."""
        exists = {}
        for m in self.sops:
            place = m["kind"], m["metadata"].get("namespace", "tre"), m["metadata"]["name"]
            exists[place] = set(m.get("data", {})) | set(m.get("stringData", {}))
            if m["kind"] == "Certificate":
                # cert-manager writes this Secret.
                exists["Secret", place[1], m["spec"]["secretName"]] = {"tls.crt", "tls.key", "ca.crt"}
        kinds = {
            "secretKeyRef": ("Secret", "name"), "configMapKeyRef": ("ConfigMap", "name"),
            "secretRef": ("Secret", "name"), "configMapRef": ("ConfigMap", "name"),
            "secret": ("Secret", "secretName"), "configMap": ("ConfigMap", "name"),
            "persistentVolumeClaim": ("PersistentVolumeClaim", "claimName"),
        }  # fmt: skip
        found = []

        def walk(node, namespace, where):
            if isinstance(node, list):
                for item in node:
                    walk(item, namespace, where)
            elif isinstance(node, dict):
                for key, value in node.items():
                    if key in kinds and isinstance(value, dict):
                        kind, field = kinds[key]
                        place = kind, namespace, value[field]
                        self.assertIn(place, exists, where)
                        self.assertNotIn("optional", value, where)
                        wanted = [value["key"]] if "key" in value else [i["key"] for i in value.get("items", [])]
                        for name in wanted:
                            self.assertIn(name, exists[place], f"{where}: {place}")
                        found.append((*place, *wanted))
                    walk(value, namespace, where)

        for m in self.sops:
            if m["kind"] in ("Deployment", "StatefulSet"):
                walk(m["spec"]["template"], m["metadata"].get("namespace", "tre"), m["metadata"]["name"])
            if m["kind"] == "Ingress":
                for tls in m["spec"]["tls"]:
                    self.assertIn(("Secret", "tre", tls["secretName"]), exists)
        self.assertGreater(len(found), 10)
        # The hub reads its keys from the mounted volume.
        wanted = re.search(r"(?s)\nSECRETS = \{(.*?)\n\}", (CHART / "files/tre_hub.py").read_text())[1]
        self.assertEqual(set(re.findall(r'(?m)^    "([a-z-]+)":', wanted)), exists["Secret", "tre", "tre-secrets"])

    def test_each_consumer_gets_exactly_its_secrets(self):
        variables, mounts = {}, {}
        for m in self.sops:
            if m["kind"] not in ("Deployment", "StatefulSet"):
                continue
            pod = m["spec"]["template"]["spec"]
            secrets = {v["name"]: v["secret"]["secretName"] for v in pod.get("volumes", []) if "secret" in v}
            for container in pod.get("initContainers", []) + pod["containers"]:
                place = m["metadata"]["name"], container["name"]
                self.assertNotIn("envFrom", container)
                for item in container.get("env", []):
                    if "secretKeyRef" in item.get("valueFrom", {}):
                        reference = item["valueFrom"]["secretKeyRef"]
                        variables[*place, item["name"]] = reference["name"], reference["key"]
                for mount in container.get("volumeMounts", []):
                    if mount["name"] in secrets:
                        mounts[*place, mount["mountPath"]] = secrets[mount["name"]]
        # The Secret "hub" is upstream's, and holds public placeholders only.
        self.assertEqual(variables, {
            ("hub", "hub", "CONFIGPROXY_AUTH_TOKEN"): ("hub", "hub.config.ConfigurableHTTPProxy.auth_token"),
            ("proxy", "chp", "CONFIGPROXY_AUTH_TOKEN"): ("hub", "hub.config.ConfigurableHTTPProxy.auth_token"),
            ("proxy", "chp", "TRE_PROXY_AUTH_TOKEN"): ("tre-secrets", "proxy-auth-token"),
            ("tre-gate", "gate", "JUPYTERHUB_API_TOKEN"): ("tre-secrets", "gate-api-token"),
            ("tre-postgres", "bootstrap", "TRE_SUPERUSER_PASSWORD"): ("tre-data-secrets", "postgres-superuser-password"),
            ("tre-postgres", "bootstrap", "TRE_OWNER_PASSWORD"): ("tre-data-secrets", "postgres-owner-password"),
            ("tre-postgres", "bootstrap", "TRE_BROKER_PASSWORD"): ("tre-data-secrets", "postgres-broker-password"),
        })  # fmt: skip
        self.assertEqual(mounts, {
            ("hub", "hub", "/usr/local/etc/jupyterhub/secret/"): "hub",
            ("hub", "hub", "/etc/tre/secrets"): "tre-secrets",
            ("tre-postgres", "postgres", "/etc/tre-postgres-tls"): "tre-postgres-tls",
        })  # fmt: skip

    def test_renders_are_reproducible(self):
        """ArgoCD would restart the hub for ever if a render generated a secret."""
        self.assertEqual(self.manifests, render(VALID_VALUES))

    # Postgres

    def test_audit_settings(self):
        config = self.one("ConfigMap", "tre-postgres-config")["data"]
        settings = dict(
            re.split(r"\s*=\s*", line, maxsplit=1)
            for line in config["postgresql.conf"].splitlines() if line and not line.startswith("#")
        )  # fmt: skip
        for key, value in {
            "log_statement": "'all'", "log_connections": "on", "log_disconnections": "on",
            "logging_collector": "on", "log_directory": "'/var/log/tre-audit'",
            "log_truncate_on_rotation": "off", "password_encryption": "'scram-sha-256'",
            "shared_preload_libraries": "'auto_explain'", "auto_explain.log_min_duration": "0",
            "auto_explain.log_nested_statements": "on", "log_parameter_max_length": "-1",
            "auto_explain.log_parameter_max_length": "-1", "ssl": "on",
        }.items():  # fmt: skip
            self.assertEqual(settings[key], value, key)
        self.assertNotIn("auto_explain.log_analyze", settings)
        for field in ("time=%m", "role=%u", "db=%d", "client=%h"):
            self.assertIn(field, settings["log_line_prefix"])
        [server] = self.pod("StatefulSet", "tre-postgres")["containers"]
        mounts = {m["mountPath"]: m["name"] for m in server["volumeMounts"]}
        volumes = {v["name"]: v for v in self.pod("StatefulSet", "tre-postgres")["volumes"]}
        self.assertEqual(
            volumes[mounts["/var/log/tre-audit"]]["persistentVolumeClaim"]["claimName"], "tre-postgres-audit"
        )

    def test_temporary_files_have_a_volume_of_their_own(self):
        """Where Postgres writes them, in the server only: initdb needs an empty directory."""
        pod = self.pod("StatefulSet", "tre-postgres")
        [bootstrap], [server] = pod["initContainers"], pod["containers"]
        [volume] = [v["name"] for v in pod["volumes"] if v.get("persistentVolumeClaim") == {"claimName": "tre-postgres-temp"}]
        config = self.one("ConfigMap", "tre-postgres-config")["data"]["postgresql.conf"]
        directory = re.search(r"(?m)^data_directory = '(.+)'$", config)[1] + "/base/pgsql_tmp"
        directory = pathlib.PurePosixPath(directory)
        # The queue of NOTIFY, which every role may fill, goes there too.
        self.assertEqual([m for m in server["volumeMounts"] if m["name"] == volume], [
            {"name": volume, "mountPath": str(directory), "subPath": "pgsql_tmp"},
            {"name": volume, "mountPath": str(directory.parents[1] / "pg_notify"), "subPath": "pgsql_tmp.notify"},
        ])  # fmt: skip
        # The bootstrap makes both directories, so that Postgres owns them.
        self.assertEqual([m for m in bootstrap["volumeMounts"] if m["name"] == volume], [{"name": volume, "mountPath": "/temp"}])
        scripts = self.one("ConfigMap", "tre-postgres-scripts")["data"]
        self.assertIn("mkdir -p /temp/pgsql_tmp /temp/pgsql_tmp.notify\n", scripts["bootstrap.sh"])
        for name in ("bootstrap.sh", "server.sh"):
            self.assertIn("ulimit -c 0\n", scripts[name])

    def test_host_based_authentication(self):
        lines = self.one("ConfigMap", "tre-postgres-config")["data"]["pg_hba.conf"].splitlines()
        rules = [line.split() for line in lines if line and not line.startswith("#")]
        self.assertEqual(rules, [
            ["local", "all", "postgres", "peer"],
            ["hostssl", "tre", "tre_owner", "all", "scram-sha-256"],
            ["hostssl", "tre", "tre_broker", "all", "scram-sha-256"],
            ["include_if_exists", "/var/run/postgresql/pg_hba_sessions.conf"],
            ["host", "all", "all", "all", "reject"],
        ])  # fmt: skip
        # The rule for sessions is with the scripts. server.sh puts it there, on a volume of the pod.
        scripts = self.one("ConfigMap", "tre-postgres-scripts")["data"]
        self.assertEqual([line.split() for line in scripts["pg_hba_sessions.conf"].splitlines() if not line.startswith("#")],
                         [["hostssl", "tre", "+tre_reader", "all", "scram-sha-256"]])  # fmt: skip
        for line in ("config=/etc/tre-postgres", "run=/var/run/postgresql", "door=$run/pg_hba_sessions.conf", "hba=$run/pg_hba.conf"):
            self.assertIn(f"\n{line}\n", scripts["server.sh"])

    def test_the_database_stays_in_its_service_until_it_stops(self):
        """The broker comes through the Service too, so no fill level may end readiness."""
        [container] = self.pod("StatefulSet", "tre-postgres")["containers"]
        for probe in ("startupProbe", "readinessProbe", "livenessProbe"):
            self.assertEqual(container[probe]["exec"]["command"][0], "pg_isready")
        # A cleanup can lock pg_authid for minutes, and each login waits for that. verify_postgres.py shows that this does not.
        for probe in ("startupProbe", "livenessProbe"):
            self.assertEqual(container[probe]["exec"]["command"][2:], ["--dbname=host=/var/run/postgresql replication=none"])

    def test_the_server_gets_its_certificate(self):
        certificate = self.one("Certificate", "tre-postgres-tls", namespace="tre-data")["spec"]
        self.assertEqual(certificate["issuerRef"], {"name": "self-signed", "kind": "Issuer"})
        self.assertEqual(self.one("Issuer", "self-signed", namespace="tre-data")["spec"], {"selfSigned": {}})
        pod = self.pod("StatefulSet", "tre-postgres")
        [volume] = [v for v in pod["volumes"] if v["name"] == "tls"]
        # Owned by root, readable by the group that fsGroup gives it, by nobody else.
        self.assertEqual(volume["secret"], {"secretName": certificate["secretName"], "defaultMode": 0o440})
        self.assertEqual(pod["securityContext"]["fsGroup"], 999)
        [mount] = [m for m in pod["containers"][0]["volumeMounts"] if m["name"] == "tls"]
        config = self.one("ConfigMap", "tre-postgres-config")["data"]["postgresql.conf"]
        for name, key in (("ssl_cert_file", "tls.crt"), ("ssl_key_file", "tls.key")):
            self.assertIn(f"{name} = '{mount['mountPath']}/{key}'", config)

    def test_no_plaintext_password_in_the_bootstrap(self):
        scripts = self.one("ConfigMap", "tre-postgres-scripts")["data"]
        for name, text in scripts.items():
            with self.subTest(script=name):
                self.assertNotRegex(text, r"(?i)password\s+e?'(?!\)|,)")
                self.assertNotRegex(text, r"(?m)^\s*set -\w*x")
        # What does carry a password runs on a server that logs no statement.
        bootstrap = scripts["bootstrap.sh"]
        self.assertIn("log_statement=none", bootstrap)
        self.assertIn("log_min_error_statement=panic", bootstrap)
        self.assertIn("listen_addresses=''", bootstrap)
        self.assertLess(bootstrap.index("log_statement=none"), bootstrap.index("roles.sql"))
        for name in ("postgres-superuser-password", "postgres-owner-password", "postgres-broker-password"):
            [server] = self.pod("StatefulSet", "tre-postgres")["containers"]
            self.assertNotIn(name, json.dumps(server))

    def test_bootstrap_grants(self):
        scripts = self.one("ConfigMap", "tre-postgres-scripts")["data"]
        roles, database = (" ".join(scripts[f].split()) for f in ("roles.sql", "database.sql"))
        for statement in (
            "GRANT tre_reader TO tre_broker WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;",
            "GRANT pg_signal_backend, pg_use_reserved_connections TO tre_broker;",
            "GRANT pg_read_all_stats TO tre_broker;",
            "ALTER ROLE tre_reader WITH NOLOGIN",
            "REVOKE ALL ON DATABASE %I FROM PUBLIC",
        ):
            self.assertIn(statement, roles)
        for statement in (
            "REVOKE ALL ON SCHEMA public FROM PUBLIC;", "REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC",
            "'^(lo_|pg_advisory_|pg_try_advisory_)'", "'pg_notify'", "'pg_export_snapshot'", "'pg_logical_emit_message'",
            "'data_classification'",
            "REVOKE USAGE ON LANGUAGE plpgsql FROM PUBLIC;", "GRANT USAGE ON LANGUAGE plpgsql TO tre_owner;",
        ):  # fmt: skip
            self.assertIn(statement, database)
        self.assertNotRegex(roles + database, r"(?i)create extension|create language")

    def test_the_fixture_is_off_by_default(self):
        [bootstrap] = self.pod("StatefulSet", "tre-postgres")["initContainers"]
        environment = {e["name"]: e.get("value") for e in bootstrap["env"]}
        self.assertEqual(environment["TRE_TEST_FIXTURE"], "false")
        self.assertEqual(environment["TRE_DATA_CLASSIFICATION"], "synthetic-and-open-only")

    # The hub's own files

    def test_the_hub_gets_its_code_and_settings(self):
        data = self.one("ConfigMap", "tre-hub")["data"]
        for name in ("tre_hub.py", "tre_spawner.py", "tre_db.py", "tre_reaper.py", "login.html"):
            self.assertEqual(data[name].strip(), (CHART / "files" / name).read_text().strip())
        self.assertIn('{% extends "templates/login.html" %}', data["login.html"])
        self.assertEqual(re.findall(r"{% block (\w+)", data["login.html"]), ["stylesheet"])
        self.assertNotIn("<script", data["login.html"])
        settings = json.loads(data["config.json"])
        self.assertEqual(settings["allowedUsers"], VALID_VALUES["allowedUsers"])
        self.assertEqual(settings["image"], VALID_VALUES["image"])

    def test_no_document_is_dropped_by_a_template_mistake(self):
        result = helm_template(VALID_VALUES)
        self.assertEqual(len(re.findall(r"(?m)^kind: ", result.stdout)), len(self.manifests))


class AirlockFrameTest(unittest.TestCase):
    """Unit 1 of docs/tre-airlock.md: two sealed, empty namespaces."""

    @classmethod
    def setUpClass(cls):
        cls.off = render(VALID_VALUES)
        cls.on = render(VALID_VALUES | {"airlock": AIRLOCK})
        cls.added = [m for m in cls.on if m not in cls.off]
        # The rest is of the later units, see test_tre_airlock_records.py, test_tre_airlock_submission.py, test_tre_airlock_job.py and test_tre_airlock_page.py.
        cls.frame = [m for m in cls.added if m["kind"] in ("Namespace", "ResourceQuota") or m["metadata"]["name"] == "default-deny"]

    def test_off_renders_nothing_of_it(self):
        self.assertEqual(render(VALID_VALUES | {"airlock": AIRLOCK | {"enabled": False}}), self.off)
        self.assertNotRegex(yaml.safe_dump_all(self.off), "tre-airlock|tre-run|ResourceQuota")

    def test_on_adds_these_objects_and_changes_no_other_but_those_of_the_hub_and_the_tre_database(self):
        def place(m):
            return m["kind"], m["metadata"].get("namespace"), m["metadata"]["name"]

        there = {place(m) for m in self.off}
        changed = {place(m) for m in self.added} & there
        self.assertEqual(changed, {("CiliumNetworkPolicy", "tre-data", "postgres"), ("ConfigMap", "tre-data", "tre-postgres-scripts"),
                                   ("ConfigMap", "tre-data", "tre-postgres-config"), ("StatefulSet", "tre-data", "tre-postgres"),
                                   ("CiliumNetworkPolicy", "tre", "hub"), ("ConfigMap", "tre", "tre-hub")})  # fmt: skip
        self.assertEqual([m for m in self.on if m not in self.added], [m for m in self.off if place(m) not in changed])

        def annotations(wave):
            return {"argocd.argoproj.io/sync-options": PROTECTED, "argocd.argoproj.io/sync-wave": wave}

        labels = {"app.kubernetes.io/part-of": "tre", "app.kubernetes.io/managed-by": "Helm"}
        restricted = {f"pod-security.kubernetes.io/{mode}": "restricted" for mode in ("enforce", "warn", "audit")}
        expected = [
            {
                "apiVersion": "v1", "kind": "ResourceQuota",
                "metadata": {"name": "tre-run", "namespace": "tre-run", "labels": labels, "annotations": annotations("-2")},
                "spec": {"hard": {
                    "pods": "4", "count/jobs.batch": "20", "secrets": "0", "persistentvolumeclaims": "0",
                    "requests.cpu": "4", "requests.memory": "16Gi", "requests.ephemeral-storage": "40Gi",
                    "limits.cpu": "16", "limits.memory": "64Gi", "limits.ephemeral-storage": "40Gi",
                }},
            },
        ]  # fmt: skip
        for namespace in ("tre-airlock", "tre-run"):
            expected += [
                {
                    "apiVersion": "v1", "kind": "Namespace",
                    "metadata": {"name": namespace, "labels": labels | restricted, "annotations": annotations("-3")},
                },
                {
                    "apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
                    "metadata": {"name": "default-deny", "namespace": namespace, "annotations": annotations("-2")},
                    "spec": {"endpointSelector": {}, "enableDefaultDeny": {"ingress": True, "egress": True}, "ingress": [{}], "egress": [{}]},
                },
            ]  # fmt: skip
        self.assertCountEqual(self.frame, expected)

    def test_the_policies_are_the_default_deny_of_the_contract(self):
        text = (CHART.parents[1] / "docs/tre-airlock.md").read_text()
        rows = [
            [cell.strip() for cell in line.strip("|").split("|")]
            for line in text[text.index("## Network"):text.index("## Identity")].splitlines() if line.startswith("| ")
        ]  # fmt: skip
        [(_, _, namespaces, *directions)] = [row for row in rows if row[1:2] == ["`default-deny`"]]
        self.assertEqual(directions, ["nothing", "nothing"])
        policies = {m["metadata"]["namespace"]: m for m in self.frame if m["kind"] == "CiliumNetworkPolicy"}
        self.assertEqual(set(re.findall(r"`([^`]+)`", namespaces)), set(policies))
        for policy in policies.values():
            self.assertEqual(read_policy(policy), ({}, set(), set()))


if __name__ == "__main__":
    unittest.main()
