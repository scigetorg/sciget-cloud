# MATLAB Service Host abstract socket denials

MATLAB error 5202 can occur when Service Host cannot bind or listen on its abstract Unix
mutex socket, whose name starts with `@mw-mutex::1000::`. A filesystem socket
can still work because AppArmor mediates it through file permissions.

On October 8, 2026, a probe inside an existing Play Europe notebook reproduced
`EACCES` with `notebook (enforce)`. The worker kernel logged:

```text
apparmor="DENIED" operation="bind" class="net" profile="notebook"
family="unix" sock_type="stream" requested="bind" denied="bind"
addr="@mw-mutex::1000::neurocloud-apparmor-probe-5807"
```

The notebook policy had TCP and UDP permissions but no matching abstract socket
bind permission. The same failure reproduced as UID 1000 with stream, datagram,
and sequenced-packet sockets. Filesystem socket binding passed.

After deploying Europe commit `f9f8c6c8`, the same running notebook passed the
UID-1000 regression probe for all three socket types. Unrelated abstract names,
different UID prefixes, and different MathWorks prefixes remained denied.
All four nodes received the rule, all seven Argo applications were Synced and
Healthy, and all five notebook sessions stayed ready with zero restarts.

MATLAB subsequently reported `EACCES` from `listen()` on the same mutex socket
and continued to exit with error 5202. The expanded regression probe reproduced
that denial as UID 1000 for stream and sequenced-packet sockets, and the kernel
confirmed `operation="listen"` under `profile="notebook"`. The rule now also
permits `listen` on the same prefix. Datagram sockets do not support `listen()`.

The operator subsequently confirmed that MATLAB starts successfully after both
bind and listen permissions are allowed.

## Policy and branch compatibility

Fork-based branches add this rule directly through the operator's
`spec.abstract.extra` in `charts/security/templates/AppArmor.yml`:

```apparmor
unix (bind, listen) addr="@mw-mutex::1000::*",
```

Only binding and listening on that mutex prefix are granted. The UID is part of the socket name,
not an AppArmor check of the caller's UID. All notebook processes share this
profile; Kubernetes network namespaces provide the usual per-pod separation
for abstract sockets. The rule grants no additional accept, connect, or
communication permissions. If MATLAB reports another denial, inspect its
operation, socket type, and exact address before extending the policy.

Keep the notebook profile enforced. Do not use `unix,`, `network unix,`, or
complain mode as a workaround. See the official
[AppArmor Unix socket rules](https://www.apparmor.net/man/4.0/apparmor.d/#unix-socket-rules).

Stock upstream SPO v1.0.0 has no raw-rule or socket-address field in its
[AppArmor API](https://github.com/kubernetes-sigs/security-profiles-operator/blob/v1.0.0/api/apparmorprofile/v1alpha1/apparmorprofile_types.go).
Branches with structured profiles use `security.matlabUnixSockets: true` in
`config/config.yaml`, mirrored into `charts/apps/config/config.yaml`. The existing
security Application passes this flag into the security chart's `enableComponent`.
Its `matlab-unix-sockets` DaemonSet runs on all nodes, installs the rule in
`/etc/apparmor.d/abstractions/base.d/neurocloud-matlab-mutex`, and reloads the
unchanged generated notebook profile with the host's `apparmor_parser`.

The node must provide `apparmor_parser`, Ubuntu's `abstractions/base.d` include,
and a notebook profile that includes `abstractions/base`. Missing prerequisites
leave the DaemonSet unready. The fragment also grants the same scoped permission
to other profiles that include this base abstraction when those profiles load.
It is not restricted to notebooks. Preserve the stock operator, its structured
profile, and existing CUDA socket configuration.

SNIRP24 has no chart-managed notebook profile. Its fragment loader waits for
an existing operator-managed `/etc/apparmor.d/notebook`; it does not create or
replace the missing chart resource. Legacy `singleuser` and Kasm profiles that
already grant `network,` or `unix,` already permit these sockets. Branches without
AppArmor policy need no permission change. Do not enable AppArmor in an environment
that deliberately has it disabled merely to apply this exception.

To roll back the fragment-based fix on an existing node, remove only
`/etc/apparmor.d/abstractions/base.d/neurocloud-matlab-mutex` and reload
`/etc/apparmor.d/notebook` with `apparmor_parser --skip-cache -r`, then disable
`security.matlabUnixSockets` in both config copies. Deleting the DaemonSet alone
does not remove its host fragment. Reload other affected base-using profiles if
the permission must also be revoked there. Fork-based branches roll back through
the chart-managed AppArmor rule and operator reconciliation.

## Inspect and verify

Confirm the intended cluster by checking node names and the security
Application's Git branch before any mutation. Use the cluster-specific
kubeconfig on every command. On Europe, the security namespace is `security`;
on stock upstream environments it is `security-profiles-operator`.

```bash
export KUBECONFIG="$HOME/.kube/play-europe.neurodesk.org"
kubectl config current-context
kubectl get nodes -o wide
kubectl -n argo get application security \
  -o jsonpath='{.spec.sources[*].targetRevision}{"\n"}'
kubectl get apparmorprofile notebook -o yaml
kubectl -n jupyter get pods -l component=singleuser-server -o wide
```

For a notebook on a worker, start a node debug pod on that same node.
`kubectl debug node/...` mounts the host root at `/host`. Read only the
relevant kernel entries; do not restart notebooks to get logs. Delete the
debug pods afterwards.

```bash
kubectl debug node/<node> -q --attach --profile=sysadmin \
  --image=ubuntu:24.04 -- chroot /host sh -c \
  'journalctl -k --since "1 hour ago" --no-pager |
   grep -E "apparmor=.*DENIED.*(mw-mutex|neurocloud-probe)" | tail -30'
kubectl debug node/<node> -q --attach --profile=sysadmin \
  --image=ubuntu:24.04 -- cat /host/etc/apparmor.d/notebook
kubectl get pods -o name | grep '^pod/node-debugger-' | xargs -r kubectl delete
```

Run the regression probe in an existing notebook. It drops root to UID 1000,
checks enforcement, uses unique socket names, and removes its temporary files.
It does not start MATLAB or alter user data.

```bash
# Before the fix, confirm that the mutex bind is denied.
kubectl -n jupyter exec -i <notebook-pod> -c notebook -- \
  python3 - --expect-mathworks-denied < scripts/check_matlab_apparmor.py

# After Argo sync and SPO reconciliation, require scoped bind and listen to pass.
kubectl -n jupyter exec -i <notebook-pod> -c notebook -- \
  python3 - < scripts/check_matlab_apparmor.py
```

The post-change probe must allow the MathWorks mutex and filesystem socket
while denying unrelated names, a different UID prefix, and a different
MathWorks prefix. It checks binding for all three Unix socket types and listening
for stream and sequenced-packet sockets. The bind-only policy fails these listen
checks. Check the generated
profile on every node and SPO's per-node statuses, since global `Installed`
status alone does not prove all nodes loaded a changed rule:

```bash
kubectl get securityprofilenodestatus \
  -l spo.x-k8s.io/profile-id=AppArmorProfile-notebook
kubectl -n argo get applications
kubectl -n security get pods -l name=spod -o wide
```

SPO or the fragment loader replaces the loaded profile in place, so existing sessions can receive the
permission without a notebook restart. Confirm this with the probe, then retry
MATLAB in the affected session. A passing probe verifies the socket permission;
successful MATLAB startup remains the end-to-end check.

## Chart validation

Run `helm dependency update charts/security` and
`python3 -m unittest discover -s charts/security/tests -p 'test_*.py'` (or
`charts/security/tests/test_socket_policies.py` and
`charts/security/tests/test_security_defaults.py`) with Helm and PyYAML
installed. These checks cover enabled and disabled delivery, the per-feature
loader toggle, shell syntax, and resource requests/limits for both MATLAB and
CUDA socket policies.
Also render the app-of-apps with the environment config and placeholder runtime
tokens to verify that the fragment flag reaches the security Application.
The raw rules and fragment installation commands were compiled against Ubuntu
24.04 AppArmor in an isolated container without loading host kernel policy.

## Remote branch coverage

The rollout covers all 21 remote branches. Direct raw rules apply on `balgrist`,
`edu`, `kasm-prototype`, `kyle-dev`, `labtest`, `play-america`, `play-australia`,
`play.example.org`, `play-europe`, and `polimeni-local.neurodesk.org`.
The existing operator and enforcement settings are preserved, including
Balgrist's configured complain mode and Polimeni's disabled AppArmor toggle.

Managed base.d fragments apply on `sciget-play-australia`, `caba`, `k0s-version`,
`main`, `mgh`, and `snirp24`. The last branch relies on an existing notebook
profile; the loader does not introduce a chart-managed profile there.

The legacy branches `gpu.neurodesk.org`, `lnl.neurodesk.org`, `nifasm`, and
`uow.neurodesk.org` already grant unrestricted `network,` in their active
`singleuser` profiles, including Unix bind/listen, so they need no extra rule.
`eks_mit_nivirginia` has no AppArmor policy to amend. These five branches are
covered by inspection rather than a redundant or newly enabled policy.

The enforced-notebook regression probe is intended for enforced profiles. A
branch deliberately using complain mode will fail its enforcement prerequisite;
do not change that branch's mode merely to run the probe. Branch updates and
render validation do not by themselves prove a remote cluster has reconciled.
Verify Argo status, loader readiness, generated profiles, and the live probe
where cluster access is available.
