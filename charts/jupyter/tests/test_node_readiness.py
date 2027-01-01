from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

import yaml
from kubernetes_asyncio import client as kube_client


ROOT = Path(__file__).resolve().parents[3]


def load_node_readiness(prev_hook=None):
    values = yaml.safe_load((ROOT / "charts/jupyter/values.yaml").read_text())
    script = values["jupyterhub"]["hub"]["extraConfig"]["zz-node-readiness.py"]
    cfg = SimpleNamespace(KubeSpawner=SimpleNamespace(modify_pod_hook=prev_hook))
    ns = {"c": cfg, "get_config": lambda key, default=None: default}
    exec(compile(script, "zz-node-readiness.py", "exec"), ns)
    return ns, cfg


def make_node(
    name,
    *,
    cpu="32",
    memory="128Gi",
    fuse="150",
    gpu=None,
    labels=None,
    taints=None,
    ready=True,
    unschedulable=False,
    images=None,
):
    alloc = {"cpu": cpu, "memory": memory}
    if fuse is not None:
        alloc["smarter-devices/fuse"] = fuse
    if gpu is not None:
        alloc["nvidia.com/gpu"] = gpu
    return {
        "metadata": {
            "name": name,
            "labels": {"capi.stackhpc.com/node-group": "app-worker-200g", **(labels or {})},
        },
        "spec": {"unschedulable": unschedulable, "taints": taints or []},
        "status": {
            "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
            "allocatable": alloc,
            "images": [{"names": [img]} for img in (images or [])],
        },
    }


def make_user_pod(
    image="ghcr.io/neurodesk/ai-ready:a42daa41",
    *,
    cpu="2",
    memory="8G",
    fuse="1",
    gpu=None,
    home_csi=True,
    cvmfs=True,
    node_selector=None,
    tolerations=None,
    affinity=None,
):
    reqs = {"cpu": cpu, "memory": memory}
    if fuse is not None:
        reqs["smarter-devices/fuse"] = fuse
    if gpu is not None:
        reqs["nvidia.com/gpu"] = gpu
    volumes = []
    if home_csi:
        volumes.append({"name": "volume-user", "csi": {"driver": "home-image.csi.neurodesk.org"}})
    if cvmfs:
        volumes.append({"name": "cvmfs", "persistentVolumeClaim": {"claimName": "cvmfs"}})
    return {
        "spec": {
            "nodeSelector": (
                {"capi.stackhpc.com/node-group": "app-worker-200g"}
                if node_selector is None
                else node_selector
            ),
            "tolerations": tolerations or [],
            "affinity": affinity,
            "volumes": volumes,
            "containers": [
                {"name": "notebook", "image": image, "resources": {"requests": reqs}},
            ],
        }
    }


def make_existing_pod(node_name, component, *, cpu="2", memory="8G", phase="Running", gpu=None):
    reqs = {"cpu": cpu, "memory": memory}
    if gpu is not None:
        reqs["nvidia.com/gpu"] = gpu
    return {
        "metadata": {"labels": {"component": component}},
        "spec": {"nodeName": node_name, "containers": [{"resources": {"requests": reqs}}]},
        "status": {"phase": phase},
    }


def make_puller_pod(node_name, *, ready=False, init_states=None):
    inits = []
    statuses = []
    for idx, (img, exit_code) in enumerate(init_states or []):
        cname = f"init-{idx}"
        inits.append({"name": cname, "image": img})
        state = {"terminated": {"exitCode": exit_code}} if exit_code is not None else {"waiting": {"reason": "Pulling"}}
        statuses.append({"name": cname, "image": img, "state": state})
    return {
        "metadata": {"labels": {"component": "continuous-image-puller"}},
        "spec": {"nodeName": node_name, "initContainers": inits, "containers": []},
        "status": {
            "phase": "Running" if ready else "Pending",
            "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
            "initContainerStatuses": statuses,
        },
    }


class NodeReadinessTest(unittest.IsolatedAsyncioTestCase):
    def test_excludes_cold_node_missing_home_csi_when_warm_node_has_placeholders(self):
        ns, _ = load_node_readiness()
        select = ns["_nr_select_cold_nodes_to_exclude"]

        nodes = [make_node("warm-1"), make_node("cold-j8vtc")]
        csi = {
            "warm-1": ["cvmfs.csi.cern.ch", "home-image.csi.neurodesk.org"],
            "cold-j8vtc": ["cvmfs.csi.cern.ch"],
        }
        ns_pods = [
            make_puller_pod("warm-1", ready=True),
            make_puller_pod("cold-j8vtc", ready=False),
            *[make_existing_pod("warm-1", "user-placeholder") for _ in range(15)],
            *[make_existing_pod("cold-j8vtc", "user-placeholder") for _ in range(10)],
        ]
        pod = make_user_pod()

        self.assertEqual(select(nodes, csi, ns_pods, pod), ["cold-j8vtc"])

    def test_excludes_node_with_active_puller_until_requested_image_is_pulled(self):
        ns, _ = load_node_readiness()
        select = ns["_nr_select_cold_nodes_to_exclude"]

        ai_ready = "ghcr.io/neurodesk/ai-ready:a42daa41"
        datadesktop = "ghcr.io/scigetorg/datadesktop:03ac658@sha256:aaaa"

        nodes = [make_node("warm-1"), make_node("warming-2")]
        csi = {
            "warm-1": ["cvmfs.csi.cern.ch", "home-image.csi.neurodesk.org"],
            "warming-2": ["cvmfs.csi.cern.ch", "home-image.csi.neurodesk.org"],
        }
        ns_pods = [
            make_puller_pod("warm-1", ready=True),
            make_puller_pod("warming-2", ready=False, init_states=[(ai_ready, 0), (datadesktop, None)]),
            make_existing_pod("warm-1", "user-placeholder"),
        ]

        # ai-ready is already pulled on warming-2, so warming-2 is warm for ai-ready.
        self.assertEqual(select(nodes, csi, ns_pods, make_user_pod(image=ai_ready)), [])
        # datadesktop is NOT pulled yet on warming-2, so warming-2 is excluded in favor of warm-1.
        self.assertEqual(select(nodes, csi, ns_pods, make_user_pod(image=datadesktop)), ["warming-2"])

    def test_matches_digest_stripped_image_in_node_status_images(self):
        ns, _ = load_node_readiness()
        select = ns["_nr_select_cold_nodes_to_exclude"]

        datadesktop = "ghcr.io/scigetorg/datadesktop:03ac658@sha256:abcdef1234"
        nodes = [
            make_node("warm-1"),
            make_node("warming-2", images=["ghcr.io/scigetorg/datadesktop@sha256:abcdef1234"]),
        ]
        csi = {
            "warm-1": ["cvmfs.csi.cern.ch", "home-image.csi.neurodesk.org"],
            "warming-2": ["cvmfs.csi.cern.ch", "home-image.csi.neurodesk.org"],
        }
        ns_pods = [
            make_puller_pod("warm-1", ready=True),
            make_puller_pod("warming-2", ready=False),
            make_existing_pod("warm-1", "user-placeholder"),
        ]
        self.assertEqual(select(nodes, csi, ns_pods, make_user_pod(image=datadesktop)), [])

    def test_does_not_exclude_when_all_warm_nodes_are_full_of_real_users(self):
        ns, _ = load_node_readiness()
        select = ns["_nr_select_cold_nodes_to_exclude"]

        nodes = [make_node("full-warm", cpu="32", memory="128Gi"), make_node("new-cold")]
        csi = {
            "full-warm": ["cvmfs.csi.cern.ch", "home-image.csi.neurodesk.org"],
            "new-cold": [],
        }
        # 15 real users * 2 CPU = 30 CPU out of 32 (leaving 2 CPU <= 2 CPU headroom).
        ns_pods = [
            make_puller_pod("full-warm", ready=True),
            make_puller_pod("new-cold", ready=False),
            *[make_existing_pod("full-warm", "singleuser-server", cpu="2", memory="8G") for _ in range(15)],
        ]
        # Must fail open so the pod can land on new-cold instead of causing an extra scale-up.
        self.assertEqual(select(nodes, csi, ns_pods, make_user_pod()), [])

    def test_ignores_tainted_nodes_and_nodes_without_extended_resources(self):
        ns, _ = load_node_readiness()
        select = ns["_nr_select_cold_nodes_to_exclude"]

        nodes = [
            make_node("control-plane", taints=[{"key": "node-role.kubernetes.io/control-plane", "effect": "NoSchedule"}]),
            make_node("no-fuse-yet", fuse=None),
            make_node("cold-j8vtc"),
        ]
        csi = {
            "control-plane": ["cvmfs.csi.cern.ch", "home-image.csi.neurodesk.org"],
            "no-fuse-yet": ["cvmfs.csi.cern.ch", "home-image.csi.neurodesk.org"],
            "cold-j8vtc": [],
        }
        ns_pods = [
            make_puller_pod("no-fuse-yet", ready=True),
            make_puller_pod("cold-j8vtc", ready=False),
        ]
        # Neither control-plane (untolerated taint) nor no-fuse-yet (no fuse resource) can fit the pod.
        self.assertEqual(select(nodes, csi, ns_pods, make_user_pod()), [])

    def test_falls_back_to_csi_ready_tier_when_no_node_is_warm(self):
        ns, _ = load_node_readiness()
        select = ns["_nr_select_cold_nodes_to_exclude"]

        nodes = [make_node("csi-ready-pulling"), make_node("no-csi-yet")]
        csi = {
            "csi-ready-pulling": ["cvmfs.csi.cern.ch", "home-image.csi.neurodesk.org"],
            "no-csi-yet": [],
        }
        ns_pods = [
            make_puller_pod("csi-ready-pulling", ready=False),
            make_puller_pod("no-csi-yet", ready=False),
        ]
        self.assertEqual(select(nodes, csi, ns_pods, make_user_pod()), ["no-csi-yet"])

    def test_exclude_nodes_merges_into_v1pod_existing_affinity_terms(self):
        ns, _ = load_node_readiness()
        exclude = ns["_nr_exclude_nodes_in_pod_affinity"]

        pod = kube_client.V1Pod(
            spec=kube_client.V1PodSpec(
                containers=[kube_client.V1Container(name="notebook", image="img:1")],
                affinity=kube_client.V1Affinity(
                    node_affinity=kube_client.V1NodeAffinity(
                        required_during_scheduling_ignored_during_execution=kube_client.V1NodeSelector(
                            node_selector_terms=[
                                kube_client.V1NodeSelectorTerm(
                                    match_expressions=[
                                        kube_client.V1NodeSelectorRequirement(
                                            key="hub.jupyter.org/node-purpose",
                                            operator="In",
                                            values=["user"],
                                        )
                                    ]
                                ),
                                kube_client.V1NodeSelectorTerm(
                                    match_expressions=[
                                        kube_client.V1NodeSelectorRequirement(
                                            key="custom/pool",
                                            operator="In",
                                            values=["alt"],
                                        )
                                    ]
                                ),
                            ]
                        )
                    )
                ),
            )
        )
        exclude(pod, ["cold-1", "cold-2"])
        terms = pod.spec.affinity.node_affinity.required_during_scheduling_ignored_during_execution.node_selector_terms
        self.assertEqual(len(terms), 2)
        for term in terms:
            self.assertEqual(term.match_expressions[-1].key, "kubernetes.io/hostname")
            self.assertEqual(term.match_expressions[-1].operator, "NotIn")
            self.assertEqual(term.match_expressions[-1].values, ["cold-1", "cold-2"])

    async def test_modify_pod_hook_wraps_previous_hook_and_fails_open(self):
        events = []

        async def prev_hook(spawner, pod):
            events.append("prev")
            pod.spec.volumes.append(
                kube_client.V1Volume(
                    name="home",
                    csi=kube_client.V1CSIVolumeSource(driver="home-image.csi.neurodesk.org"),
                )
            )
            return pod

        ns, cfg = load_node_readiness(prev_hook=prev_hook)
        pod = kube_client.V1Pod(
            spec=kube_client.V1PodSpec(
                volumes=[],
                containers=[kube_client.V1Container(name="notebook", image="img:1")],
            )
        )
        spawner = SimpleNamespace(namespace="jupyter", user=SimpleNamespace(name="example-admin"))

        async def failing_apis():
            raise RuntimeError("apiserver unreachable")

        with mock.patch.dict(ns, {"_nr_kube_apis": failing_apis}):
            result = await cfg.KubeSpawner.modify_pod_hook(spawner, pod)

        self.assertEqual(events, ["prev"])
        self.assertIs(result, pod)
        self.assertEqual(result.spec.volumes[0].csi.driver, "home-image.csi.neurodesk.org")
        self.assertIsNone(result.spec.affinity)

    async def test_modify_pod_hook_excludes_cold_nodes_end_to_end(self):
        ns, cfg = load_node_readiness()
        observed = {}

        class FakeCoreV1:
            async def list_node(self, label_selector=None):
                observed["label_selector"] = label_selector
                return {"items": [make_node("warm-1"), make_node("cold-2")]}

            async def list_namespaced_pod(self, namespace):
                observed["namespace"] = namespace
                return {
                    "items": [
                        make_puller_pod("warm-1", ready=True),
                        make_puller_pod("cold-2", ready=False),
                        make_existing_pod("warm-1", "user-placeholder"),
                    ]
                }

        class FakeStorageV1:
            async def list_csi_node(self):
                return {
                    "items": [
                        {
                            "metadata": {"name": "warm-1"},
                            "spec": {
                                "drivers": [
                                    {"name": "cvmfs.csi.cern.ch"},
                                    {"name": "home-image.csi.neurodesk.org"},
                                ]
                            },
                        },
                        {
                            "metadata": {"name": "cold-2"},
                            "spec": {"drivers": [{"name": "cvmfs.csi.cern.ch"}]},
                        },
                    ]
                }

        async def fake_apis():
            return FakeCoreV1(), FakeStorageV1()

        pod = kube_client.V1Pod(
            spec=kube_client.V1PodSpec(
                node_selector={"capi.stackhpc.com/node-group": "app-worker-200g"},
                volumes=[
                    kube_client.V1Volume(
                        name="volume-user",
                        csi=kube_client.V1CSIVolumeSource(driver="home-image.csi.neurodesk.org"),
                    ),
                    kube_client.V1Volume(
                        name="cvmfs",
                        persistent_volume_claim=kube_client.V1PersistentVolumeClaimVolumeSource(claim_name="cvmfs"),
                    ),
                ],
                containers=[
                    kube_client.V1Container(
                        name="notebook",
                        image="ghcr.io/neurodesk/ai-ready:a42daa41",
                        resources=kube_client.V1ResourceRequirements(
                            requests={"cpu": "2", "memory": "8G", "smarter-devices/fuse": "1"}
                        ),
                    )
                ],
            )
        )
        spawner = SimpleNamespace(namespace="jupyter", user=SimpleNamespace(name="alice"))

        with mock.patch.dict(ns, {"_nr_kube_apis": fake_apis}):
            result = await cfg.KubeSpawner.modify_pod_hook(spawner, pod)

        self.assertIs(result, pod)
        self.assertEqual(observed["label_selector"], "capi.stackhpc.com/node-group=app-worker-200g")
        self.assertEqual(observed["namespace"], "jupyter")
        terms = result.spec.affinity.node_affinity.required_during_scheduling_ignored_during_execution.node_selector_terms
        self.assertEqual(len(terms), 1)
        expr = terms[0].match_expressions[-1]
        self.assertEqual(expr.key, "kubernetes.io/hostname")
        self.assertEqual(expr.operator, "NotIn")
        self.assertEqual(expr.values, ["cold-2"])


if __name__ == "__main__":
    unittest.main()
