# Glycin icon loading and Bubblewrap AppArmor denials

On October 27, 2026, Play Australia's AAF notebook on
`neurocloud-worker-006`, running `neurodesktop:2026-10-23`, failed to load
system SVG icons through Glycin. Both VNC and RDP used LXDE desktops.
Bubblewrap 0.11.1 reproduced `bwrap: pivot_root: Permission denied` as
root and as UID 1000. A GdkPixbuf icon load with a fresh temporary HOME
also failed, excluding saved desktop settings as the cause of that error.

The worker's SPO log-enricher captured the matching kernel denial:

```text
apparmor="DENIED" operation="pivotroot" profile="notebook"
executable="bwrap" name="/tmp/" extra_info="srcname='/tmp/oldroot/'"
```

The profile already allowed `mount,` and `umount,`; AppArmor mediates
`pivot_root` separately. The policy adds these two rules using the branch-specific delivery below:

```apparmor
pivot_root oldroot=/tmp/oldroot/ /tmp/,
pivot_root oldroot=/newroot/ /newroot/,
```

These match Bubblewrap's initial pivot and its final `pivot_root(".", ".")`
inside `/newroot`. They retain the notebook profile and enforcement mode.
Do not replace them with unrestricted `pivot_root,` or disable Glycin's sandbox.
References: [Bubblewrap source](https://github.com/containers/bubblewrap/blob/v0.11.1/bubblewrap.c)
and [AppArmor pivot root rules](https://apparmor.net/man/3.0/apparmor.d/#pivot-root-rules).

## Verify

Use the intended cluster's kubeconfig explicitly and verify the node and
Argo branch before modifying policy. For Play Australia:

```bash
export KUBECONFIG="$HOME/.kube/play.neurodesk.cloud.edu.au"
kubectl get nodes -o wide
kubectl -n argo get application security -o jsonpath='{.spec.sources[*].targetRevision}'
kubectl -n jupyter get pods -l component=singleuser-server -o wide

# Before the fix, confirm the same sandbox and icon-loading failures.
kubectl -n jupyter exec -i <notebook-pod> -c notebook -- \
  /usr/bin/python3 - --expect-denied < scripts/check_glycin_apparmor.py

# After Git/Argo/SPO reconciliation, both must pass under notebook (enforce).
kubectl -n jupyter exec -i <notebook-pod> -c notebook -- \
  /usr/bin/python3 - < scripts/check_glycin_apparmor.py
kubectl get securityprofilenodestatus \
  -l spo.x-k8s.io/profile-id=AppArmorProfile-notebook
kubectl -n argo get applications
```

The probe drops to UID 1000, checks enforcement, runs a minimal Bubblewrap
sandbox and decodes a system SVG through GdkPixbuf/Glycin with a temporary
HOME/cache. It changes no saved desktop settings. Use `/usr/bin/python3` for
the image's PyGObject bindings, rather than the conda Python.

Select the SPO pod on the notebook's worker and inspect only relevant denials:

```bash
kubectl -n security logs <spod-pod> -c log-enricher --since=10m |
  rg 'executable="bwrap".*profile="notebook"'
```

SPO reloads profiles in place, so no notebook restart is required. Existing
desktop programs may require a redraw or reconnect to retry failed icons.
Confirm both desktop views after the probe passes. Rollback removes only these
two rules through Git/Argo; subsequent Glycin loads will fail again.


## Branch coverage and security scope

The October 27 rollout covers all 21 branches present on GitHub:

| Delivery | Branches |
| --- | --- |
| Fork SPO raw rules | balgrist, edu, kasm-prototype, kyle-dev, labtest, play-america, play-australia, play.example.org, play-europe, polimeni-local.neurodesk.org |
| Scoped runtime notebook overlay | sciget-play-australia, caba, k0s-version, main, mgh, snirp24 |
| Existing singleuser ConfigMap | gpu.neurodesk.org, lnl.neurodesk.org, nifasm, uow.neurodesk.org |
| No AppArmor policy to change | eks_mit_nivirginia |

Fork branches use `abstract.extra`. Balgrist retains complain mode, and
Polimeni retains disabled AppArmor. Legacy branches add the two rules to
their active `singleuser` profiles; historical archive files stay unchanged.
The standalone `neurodesk-kasm` profile already grants `pivot_root,` and needs
no additional permission. EKS receives the documentation and probe without
enabling AppArmor or adding a loader.

Upstream SPO's structured API cannot express pivot-root rules. These branches
use `security.glycinSandbox: true` in both config paths. The security chart's
`glycin-sandbox` DaemonSet runs on every node, including tainted nodes. It
requires privileged host namespace access to reload policy, like the existing
socket-policy loaders. It has no Kubernetes API token. Preserve the selected
operator, profile mode, and all existing profile restrictions.

The loader validates an existing single `notebook` profile, compiles a temporary
copy with only the two additional rules, and loads that copy. It never changes
SPO's generated source or a shared `abstractions/base.d` file. The grant therefore
applies only to notebook, rather than unrelated host services. Temporary copies
are removed. A root-owned stamp under `/run/neurocloud-glycin` records the source
and loaded-kernel-policy hashes. The loader checks every ten seconds and reapplies
the overlay after SPO or another loader reloads the original policy. That interval
can briefly expose the original denial during reconciliation. Missing source,
unexpected profile format, unavailable kernel hashes, or parser failure leaves
the loader unready; it never creates a missing profile. SNIRP24 relies on its
existing operator-managed profile.

These permissions are path scoped, not executable scoped. Every process using
the affected notebook or singleuser profile can use them, subject to kernel
capability and namespace checks. They do not grant host capabilities, host mounts,
or privileged notebook containers. Glycin's inner sandbox and the profile's
existing rules remain in use. The broader pre-existing file/mount permissions
are unchanged. Successful rendering tests are not a container-escape audit.

For overlay rollback, disable the glycinSandbox flag in both config paths,
wait until all loader pods have stopped, then reload the original
`/etc/apparmor.d/notebook` on every affected node with
`apparmor_parser --skip-cache -r /etc/apparmor.d/notebook`. Stopping the loader
alone does not remove already-loaded permissions. No persistent base.d fragment
needs removal. Remove the optional `/run/neurocloud-glycin` stamp after stopping
the loader. Raw-rule/legacy branches roll back their two rules through the
existing deployment mechanism.

Use `--profile singleuser` with the live probe on legacy branches. Use
`--allow-complain` only to inspect a deliberately complain-mode environment;
it cannot establish enforcement. Do not enable AppArmor or change the mode
just to make a probe pass. An older image may lack Glycin/PyGObject or Bubblewrap;
that limits the live check and is not a reason to change its image version.

Run `python3 scripts/test_glycin_policy.py` with Helm and PyYAML. Overlay tests
execute the actual host script against temporary fixtures and a mocked parser:
they check preservation of restrictions/modes/source, repeat-call idempotence,
recovery after operator reload, and refusal of missing/unexpected profiles.
Also render the app-of-apps with environment values and validate the inline
security values. For an overlay rollout, verify DaemonSet readiness on every
node and run the live probe; Argo Synced alone does not prove policy installation.
Play Australia's running AAF notebook passed the sandbox and SVG probe and
both RDP/VNC views after commit e6a10bb9, with notebook enforced and zero
notebook restarts. Other branches require their own live checks.
