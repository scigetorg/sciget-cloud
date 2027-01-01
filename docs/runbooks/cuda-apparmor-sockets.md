# CUDA initialization and AppArmor socket denials

[Neurodesktop issue 1083](https://github.com/neurodesk/neurodesktop/issues/1083)
reports that `nvidia-smi` works on Play Europe's A40 while `cuInit(0)` returns
304 in both a conda environment and FreeSurfer 8.0.0.

Retained Loki kernel logs confirm notebook AppArmor bind denials on October 12
around 02:40Z and October 13 around 01:36Z, 2026. The latter entries came from
`neurocloud-europe-gpu-worker-001`. For example, the 01:36:03Z entry records:

```text
apparmor="DENIED" operation="bind" class="net" profile="notebook"
comm="python" family="unix" sock_type="seqpacket" requested="bind" denied="bind"
addr="@637564612D75766D66642D343032363533343030322D3138363400"
```

The address decodes to `@cuda-uvmfd-4026534002-1864` with a trailing NUL.
The same bind denial reproduces as UID 1000 in an enforced CPU notebook,
without needing a GPU. Device-file access and `nvidia-smi` do not exercise this
CUDA initialization socket.

## Scoped permission

Play Europe's fork-based SPO profile receives this raw rule through
`charts/security/templates/AppArmor.yml`:

```apparmor
unix (bind, listen) type=seqpacket addr="@cuda-uvmfd-[0-9a-f]*",
```

This matches the established CUDA permission in
[Canonical's snapd OpenGL policy](https://github.com/canonical/snapd/blob/master/interfaces/builtin/opengl.go).
The wildcard accommodates variable namespace/process identifiers and the
trailing NUL. It grants bind and listen only, with no connect, accept, or
send/receive permission. Stream and datagram sockets remain restricted.
Keep AppArmor enforced. Do not grant unrestricted `unix,` or `network unix,`.

Stock SPO branches deliver the permission through a `cuda-unix-sockets`
DaemonSet and `security.cudaUnixSockets: true` in both config copies.
The loader checks the Ubuntu base.d include and generated notebook profile,
installs `/etc/apparmor.d/abstractions/base.d/neurocloud-cuda-uvm`, then
reloads the profile using `apparmor_parser --skip-cache -r`. It stays unready
if prerequisites are missing. Do not copy the fork-only `abstract.extra`
field to stock SPO. The fragment also affects other profiles that include
Ubuntu base on those nodes. Both loader flags must be enabled; disabling
AppArmor never creates a CUDA loader.

Main and MGH retain their existing GPU-only selector and bind/listen/accept
rule. Main's CUDA flag is now enabled. New loaders on sciget-play-australia, Caba, k0s,
and SNIRP24 follow the existing MATLAB loader's placement on all nodes,
including tainted GPUs, so they do not depend on environment-specific GPU
labels. Newly added permissions grant only bind/listen. Existing accept
permissions on Edu, Play America, Main, and MGH are preserved.

## Verify

Confirm node identities and the security Application's branch before changing
policy. Use the intended cluster's kubeconfig on every command. On Europe:

```bash
export KUBECONFIG="$HOME/.kube/play-europe.neurodesk.org"
kubectl get nodes -o wide
kubectl -n argo get application security \
  -o jsonpath='{.spec.sources[*].targetRevision}{"\n"}'

# Before the fix, require the CUDA socket to be denied.
kubectl -n jupyter exec -i <notebook-pod> -c notebook -- \
  python3 - --expect-cuda-denied < scripts/check_cuda_apparmor.py

# After Argo/SPO reconciliation, require bind and listen to succeed.
kubectl -n jupyter exec -i <notebook-pod> -c notebook -- \
  python3 - < scripts/check_cuda_apparmor.py

kubectl get securityprofilenodestatus \
  -l spo.x-k8s.io/profile-id=AppArmorProfile-notebook
kubectl -n argo get applications
```

The probe checks both address variants, rejects stream/datagram CUDA sockets
and unrelated sequenced-packet names, and closes all sockets. It changes no
user data. Run the existing MATLAB probe too when modifying the shared policy.
SPO reloads profiles in place; existing notebooks need no restart.

For a GPU notebook, run the original end-to-end check in each environment:

```bash
python3 -c "import ctypes; print(ctypes.CDLL('libcuda.so.1').cuInit(0))"
ml freesurfer/8.0.0
fspython -c "import ctypes; print(ctypes.CDLL('libcuda.so.1').cuInit(0))"
```

Both should return `0`. In the user's PyTorch environment, also require
`torch.cuda.is_available()` to return `True`. A passing socket probe alone
does not verify the driver or GPU compute. At diagnosis time on October 13,
the idle GPU node had already been removed, so the full CUDA check was
unavailable. Later that day, the original `cuInit(0)` check returned `0`
as UID 1000 in example-admin's new A40 notebook under `notebook (enforce)`.
Do not provision a billed GPU solely for this probe.

Retained journal denials can be queried from Loki without the deleted node:

```logql
{job="journal", service="kernel"} |= "apparmor=\"DENIED\"" |= "profile=\"notebook\""
```

Limit queries to the reported UTC window and inspect the exact operation,
socket type, and decoded address before extending permissions. For current
nodes, read the generated notebook profile and relevant kernel entries from a
`kubectl debug node/...` pod, as described in
`docs/runbooks/matlab-apparmor-sockets.md`.

Fork-based rollback removes only the CUDA raw rule through Git and Argo.
For the stock-SPO loader, remove its base.d fragment and reload the notebook
profile before disabling the flag. Deleting the loader alone leaves the host
fragment behind.

## Branch coverage, October 14, 2026

| Delivery | Branches |
|---|---|
| Fork SPO raw CUDA rule | balgrist, edu, kasm-prototype, kyle-dev, labtest, play-america, play-australia, play.example.org, play-europe, polimeni-local.neurodesk.org |
| Stock SPO base.d fragment | sciget-play-australia, caba, k0s-version, main, mgh, snirp24 |
| Existing unrestricted Unix/network permission | gpu.neurodesk.org, lnl.neurodesk.org, nifasm, uow.neurodesk.org |
| No AppArmor policy | eks_mit_nivirginia |

Balgrist keeps complain mode. Polimeni keeps its disabled AppArmor setting;
the chart contains the scoped exception for use if AppArmor is enabled later.
SNIRP24 has no chart-managed notebook profile, so its loader waits for an
existing operator-managed profile; it never creates or replaces one.

The legacy `singleuser` profiles already allow `network,`, including these
Unix sockets. Their policy is preserved rather than adding a redundant rule.
The EKS branch needs no AppArmor permission change. These branches receive
documentation and the probe without introducing or changing enforcement.
The probe requires an enforced `notebook` profile and intentionally rejects
legacy `singleuser`, complain-mode, and unconfined sessions. On legacy branches,
use the original CUDA initialization check for end-to-end verification.

Every chart/config change must render successfully, keep config mirrors aligned,
and preserve operator selection and profile modes. Branch commits and local
renders do not establish live deployment. Verify Argo reconciliation, loader
readiness, per-node loaded policy, and CUDA where cluster access is available.
The workstation's cluster connection was closed during this branch rollout;
the earlier Play Europe live result remains the end-to-end evidence.

For modified security charts, run `helm dependency update charts/security` and
`python3 -m unittest discover -s charts/security/tests -p 'test_*.py'` (or
`charts/security/tests/test_socket_policies.py` and
`charts/security/tests/test_security_defaults.py`). The checks exercise enabled
and disabled delivery, loader shell syntax, and resource budgets for both CUDA and
MATLAB socket policies.
