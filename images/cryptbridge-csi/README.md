# CryptBridge CSI image

Our own build of [CryptBridge CSI](https://github.com/cryptbridge-csi/cryptbridge-csi),
the base for encrypting the TRE volumes. [The proposal](../../docs/tre-volume-encryption.md)
explains why, and lists the six patches it needs.

**Do not deploy this image yet.** It has patches 1 to 5 and the driver part of 6,
but nobody has tested it on Magnum and Cinder. The proposal lists the required tests.

| Path | Origin |
| --- | --- |
| `src/` | Upstream tree at commit `c0b3e12c2359f05d762b8b294258a3405a2f235e` |
| `DEVIATIONS` | Files in `src/` that differ from upstream on purpose |
| `verify_upstream.py` | Compares `src/` with the upstream commit |
| `smoke.sh` | Checks a built image |
| `verify_policies.py` | Checks the chart's rules and policies on a real API server |
| `NOTICE` | Origin and license |

## Verify the source

```bash
images/cryptbridge-csi/verify_upstream.py
```

The script fetches the commit from GitHub and compares every file at `HEAD` by
git blob ID and mode. It prints each missing, extra or differing file and fails.
It also fails if `src/` on disk is not what `HEAD` holds, so commit a change
before you run it. CI runs it on every pull request.

## When a volume is formatted

The driver formats a volume once, in the stage call of its first use. All of it is
in `src/internal/driver/format.go`. The proof that nothing else formats is a review of
the callers of that file. `TestOnlyTheGateFormats` is only a tripwire: it searches the
other files for the obvious ways to format, and does not find every one.

`luksFormat` runs only if all of these hold in the same call:

1. `blkid` finds no signature on the backing device, and `status.init` and
   `status.fsInit` of the `CryptVolume` are empty.
2. The staging request is read-write.
3. The passphrase has at least 32 characters, not counting whitespace around it,
   and at least 8 different ones.
4. **Every byte of the whole backing device was read and is zero**, and the device
   is not smaller than its record says. A short read or a read error refuses.
5. No expansion is pending, and neither the device nor the sizes in the record
   changed during the read. A larger device can show blocks that were not read.
6. This call changed the empty status fields to `started`, and the API server
   confirmed it by returning the changed record. A request that is interrupted
   confirms nothing, even if the API server stored the change.

`mkfs` runs only in a call whose own `luksFormat` just created the LUKS volume. The
volume has a new key then, so nothing older can be read through it. The driver never
runs `mkfs` behind a LUKS header that already existed.

So a format destroys nothing, because the disk holds nothing. This assumes that the
disk does not grow during the format, see "What the rule does not catch". The rule does not
depend on the record: a restored control plane can bring back a record with empty
fields for a disk with data. A flag or a generation number would live in the same
control plane and could be restored with it. Checking only a part of the disk is not
enough, since data can follow any range that reads as zeros.

If the filesystem exists, the driver only checks it with `fsck -a` and mounts it. It
mounts a filesystem that is clean or repaired, and refuses it if errors are left or
the check did not work. After the mount, it grows the filesystem if the volume has
become larger. With the mount flag `ro` it mounts without the check, because the check
writes.

Mount options must be a plain name or `name=value`, made of letters, digits and
`_ . : -`. The driver rejects all others before it touches the volume, because a quoted
value can hide a comma, and the driver would then see another mode than the mount. So
quoted values are not supported, for example the SELinux option `context="..."`. The
nodes of SciGet Cloud do not use SELinux. The driver also rejects `ro` together with
`rw`, and a value such as `ro=vfs`.

32 characters hold 128 bits if they are random hex. The driver cannot measure
randomness, so generate the key, for example with `openssl rand -base64 32`.
Unlocking an existing volume never checks the strength.

### What this costs

- The first mount reads the whole volume. At 200 MiB/s, 20 GiB take about 2 minutes
  and 80 GiB about 7. Later mounts do not read it.
- Kubernetes waits about 2 minutes for one attempt. Until the driver is done, the pod
  shows `FailedMount` with `DeadlineExceeded`. The driver continues, and the next
  attempt finds the volume mounted. If the pod is deleted meanwhile, for example by
  the start timeout of JupyterHub, the driver also continues, and the next pod mounts
  the volume without the long read. A restart of the node plugin starts the read again.
- An interrupted first format is not resumed. See below.

### Notes for operators

- A full `fsck` of a large ext4 volume can also take longer than one attempt. It
  shows the same events and resolves in the same way. Do not restart the node plugin
  meanwhile, because that stops the repair.
- `fsck.xfs -a` does nothing. XFS replays its log at the mount, and `xfs_repair` is a
  manual step.
- Keep discards off for the mapping: no `--allow-discards`, also not as a persistent
  flag. With discards, ciphertext can turn into zeros, and zeros are what the driver
  takes as proof that a disk is empty.

The driver compares the disk with the record before all of this, and keeps it open
until the call ends. See [Which disk is opened](#which-disk-is-opened).

### What the rule does not catch

- A storage backend that wrongly returns zeros for data. The record must also be
  empty for this to end in a format.
- Another writer on the backing volume during the check or the format. The sections
  below say who can reach it.
- An expansion that begins after the last size check. The driver compares the size
  again right before `luksFormat` and `mkfs`, but the controller does not wait for the
  node. `cryptsetup` can then erase signatures in the new blocks, which nobody read.
  The rule therefore assumes that the capacity of the backing volume is stable during
  the first format. Do not expand a volume before its first mount is done. If the
  driver notices the change after `status.init` is `started`, the volume counts as
  interrupted and must be discarded.
- An older image of the same volume with a valid header and filesystem. The driver
  mounts it. LUKS2 does not detect a rollback.
- A swapped volume that is really empty, if the swap also passes the check of its
  identity below.
- What a pod does to a volume that it uses as a raw block device.

## If a volume is refused

The driver has no override. **The same messages protect a volume with data after
damage or a restore, so first find out which volume it is.** Compare the ID of the
backing volume with the inventory and the backups, not with the `CryptVolume`. If it
may hold data, change nothing and recover it from a copy. The rest of this section is
only for a volume that is proven to hold nothing.

| Message | Meaning for an empty volume | What to do |
| --- | --- | --- |
| `backing device is not empty` | The storage backend handed out old blocks. Every new volume will fail. | Set the backend to hand out zeros, then [dispose of the volume](#dispose-of-a-volume). |
| `LUKS initialization is incomplete` or `no filesystem found on an initialized volume` | The first format was interrupted. | [Dispose of the volume](#dispose-of-a-volume). Overwriting it does not help, because the record stays. |

A backend hands out zeros if it is thinly provisioned, or if it clears whole volumes
when they are deleted. For Cinder on thick LVM that is `volume_clear = zero` with
`volume_clear_size = 0`.

Afterwards, create the claim again and start the workload.

### Stop a long read

If the driver still reads the device, the volume is detached only after the rest of
that read. To stop it, restart the node plugin on that node. This is safe for the
volume that you discard if its `status.init` is empty, because the driver has written
nothing yet. The restart also stops the work on every other volume of that node. So
first make sure that no other `CryptVolume` with this `status.node` has
`status.stage: staging`: an interrupted first format means that this volume must be
discarded too, and an interrupted `fsck` stops a repair. Volumes that are already
mounted stay mounted.

### Last resort: overwrite the volume

Use this only for `backing device is not empty`, if the backend cannot be fixed and
the volume is proven to hold nothing. Do steps 1 to 3 of
[Dispose of a volume](#dispose-of-a-volume). Then attach the backing volume to a host
where nothing else uses it, overwrite **all** of it with zeros, detach it, and start the
workload. **This destroys the LUKS header, and with it all data on the volume.**

## Dispose of a volume

The driver never deletes a backing claim, a backing volume or a record. Its account
has no right to do so. An operator does it with the steps below. **This destroys the
data of the volume.**

If the outer class or the outer PV says `Delete`, deleting the claim still deletes
nothing. The outer PV then stays `Released`, and the provisioner tries again and again and
reports `VolumeFailedDelete`.

Run the commands in one shell that you start with `sh -eu`, so that it ends when a
check fails. If it ends, find out why before you continue.

1. Stop the workload, and remove its claim from Git if ArgoCD manages it. Otherwise
   ArgoCD creates the claim again.

2. Find the names, and check that they belong together and that the volume is
   detached. Detaching can take several minutes.

   ```bash
   namespace=<namespace of the driver>
   claim_namespace=<namespace of the claim>
   claim=<name of the claim>

   outer=$(kubectl -n "$claim_namespace" get pvc "$claim" -o jsonpath='{.spec.volumeName}')
   id=$(kubectl get pv "$outer" -o jsonpath='{.spec.csi.volumeHandle}')
   record() { kubectl -n "$namespace" get cryptvolume "$id" -o jsonpath="$1"; }
   detached() {
     state=$(record '{.status.node}{.status.stage}')
     test -z "$state"
     attached=$(kubectl get volumeattachments -o jsonpath='{range .items[*]}{.spec.source.persistentVolumeName}{"\n"}{end}')
     ! echo "$attached" | grep -Fx -e "$outer" -e "$backing" || exit 1
   }
   backing=$(record '{.status.pv}')
   pv_uid=$(kubectl get pv "$backing" -o jsonpath='{.metadata.uid}')
   pvc_uid=$(kubectl -n "$namespace" get pvc "$id" -o jsonpath='{.metadata.uid}')
   test "$pv_uid" = "$(record '{.status.pvUID}')"
   test "$pvc_uid" = "$(record '{.status.pvcUID}')"
   detached
   kubectl get pv "$outer" "$backing"
   echo "volume at the provider: $(record '{.status.handle}')"
   ```

   If the claim is already gone, set `outer` to the name of the outer PV, and leave out
   the commands that use `$claim` here and in step 4. If the outer PV is gone too, set
   `outer` to `none` and `id` to the name of the `CryptVolume`, and also leave out the
   commands that use the outer PV. If `status.pv` is empty, the volume was never
   provisioned and these steps do not fit.

3. Make sure that nobody needs the data. Compare the ID at the provider with the
   inventory and the backups. The inventory can be older than the volume, so also
   compare the creation times of both PVs and of the provider's volume with the first
   use of the volume. If you discard a volume because its first mount failed, it must
   not be older than that mount. If in doubt, stop here. Until now nothing has changed.

4. Delete the claim and both PVs. The first command keeps the outer PV from waiting for
   a driver that deletes nothing. The backing PV gets `Delete`, so that its own driver
   deletes the volume at the provider.

   ```bash
   kubectl patch pv "$outer" --type=merge -p '{"spec":{"persistentVolumeReclaimPolicy":"Retain"}}'
   kubectl -n "$claim_namespace" delete pvc "$claim"
   detached
   kubectl delete pv "$outer"

   kubectl patch pv "$backing" --type=merge -p '{"spec":{"persistentVolumeReclaimPolicy":"Delete"}}'
   kubectl -n "$namespace" annotate --overwrite pvc "$id" \
     cryptbridge.csi.local/allow-delete="$pvc_uid"
   kubectl -n "$namespace" delete pvc "$id"
   kubectl wait --for=delete "pv/$backing" --timeout=10m
   ```

5. Confirm with the provider that its volume is gone, for example with
   `openstack volume show <ID>`. The PV can disappear before that. As long as the
   volume exists, keep the record, because it holds the ID and the LUKS UUID.

6. Remove the record.

   ```bash
   kubectl -n "$namespace" patch cryptvolume "$id" --type=merge -p '{"metadata":{"finalizers":null}}'
   kubectl -n "$namespace" delete --ignore-not-found cryptvolume "$id"
   ```

## Which disk is opened

The controller records the CSI driver and the volume handle of the backing PV in
`status.driver` and `status.handle`. Before each stage and each expansion, the node
asks the kernel which volume the block device is, and compares.

| Backing driver | What must match the handle |
| --- | --- |
| `cinder.csi.openstack.org` on virtio-blk | `serial` is the first 20 characters of the volume ID, and exactly one disk of the node reports it |
| `cinder.csi.openstack.org` on virtio-scsi | SCSI page 0x80 is the whole volume ID |
| `hostpath.csi.k8s.io` (k3s proof) | Full path of the file behind the loop device |

- For Cinder, the handle must be a UUID in its usual form.
- Any other driver is refused. To use one anyway, add its CSI name to
  `unverifiedBackingDrivers` in the chart values. This turns the check off for it.
- The node reads the serial number from `/sys`. The links in `/dev/disk/by-id` hold
  the same number, but udev may update them late.
- A disk without a serial number is refused.

**The disk stays open** from before the check until the call ends, and the host tools
get a path to that open descriptor. The number of a virtio-blk or SCSI disk is free for
another disk only after the last descriptor is closed, and a removed disk cannot be
opened again. So the check, the read of the disk and `luksFormat` use the same disk. We
read this in the source of Linux 6.8 (`virtblk_free_disk`, `scsi_disk_free_disk` and
`del_gendisk`). `TestDevicePin` shows it on a loop device. We have not tried it on a
virtio-blk disk that is detached at that moment.

The backing volume must also be new. The controller accepts a PV only if
external-provisioner made it for the UID of this PVC, and a PVC only without a data
source. An imported PV, a pre-bound PV and a clone stay unused, and the volume stays
`Pending`.

### What the check does not catch

- **The number comes from the hypervisor.** It shows that OpenStack attached the
  volume we asked for. It does not stop a hypervisor that lies.
- Two volumes with the same first 20 characters are refused only if both are attached
  to the node. If only the wrong one is, it looks right. By chance this does not happen.
- After the call, the encrypted mapping holds the disk. If the disk is detached under
  it, I/O fails, but does not go to another disk.
- With `unverifiedBackingDrivers`, nothing in this section is checked, and the kernel
  driver may reuse a number that is still open.
- Somebody who can create PVs can name one after a new PVC and copy the
  annotation. That takes cluster-wide rights on PVs.

## Who may change what

| Layer | What it guarantees on its own | What it does not |
| --- | --- | --- |
| RBAC | The controller cannot delete a PVC, a PV or a record. The node account cannot change the `spec` or the metadata of a record, a PVC or a PV. | All nodes share one account, so any node may write the status of any record. |
| Status subresource | A write to the status changes neither `spec` nor finalizers. | It does not ask who writes. |
| CRD rules | The recorded backing volume never changes. `init`, `fsInit` and the attachment generation never go back. This binds everybody. | A node can move `init` forward. A record that is deleted and created again starts empty. |
| Admission policies | A node changes only `stage`, `path`, `init` and `fsInit`, and only of a volume that is assigned to it. Only the controller creates records, assigns volumes and ties a PVC to a record. Backing PVCs and helper pods are not deleted by accident. | They do nothing while a policy or its binding is absent, and nothing against a cluster administrator. |
| Format gate | Only a disk that reads as zeros is formatted, whatever the record says. | It does not know whose empty disk it is. |
| Identity check | Only the recorded disk is opened or formatted. | It believes the hypervisor and the record. |

`verify_policies.py` tests the first four rows with real requests. It needs Docker
and Helm, but no privileges.

The admission policies apply to the namespace of the driver. They take the node from
the token of the calling pod (`authentication.kubernetes.io/node-name`), and refuse a
token without it. An administrator can still change `stage`, `path`, `detaching` and
`helperLost`, which the recovery steps below need.

### What stays open

- **While a policy or its binding is absent, one node can disturb the volumes of
  another.** Root on any node can then mark a volume as unstaged while it is in use, so
  that it gets detached, or mark it as initialized before its first use, so that it is
  never formatted. It can also assign a detached volume to itself. The controller then
  attaches the encrypted disk to that node. Even then, a node cannot change a `spec`, a
  finalizer, a PVC or a PV, move `init` back, get a disk with data formatted, or read
  data without the passphrase.
- **On a first install, Helm creates the policies last.** No volume exists yet. An
  upgrade leaves them in place. If you uninstall and install again, detach all volumes
  before. In ArgoCD, sync waves put the policies first. A new policy needs some seconds
  until it works, and nothing waits for that.
- **Who can create pods in the driver namespace is the controller.** Such a pod can
  use the controller's service account. The same holds for anybody who can request
  its tokens. Give nobody else rights in this namespace.
- **Root on the node that runs the controller is the controller**, because the
  kubelet there can get its token. The chart has one `nodeSelector` for the
  controller and the node plugin, so it cannot yet pin the controller to a
  protected node.
- **Root on a node can do anything to the volumes assigned to it**: read them, write
  them, and mark them as unstaged while they are still open. The controller then
  detaches them, and another node can attach them.
- **A cluster administrator can go around all of it**, for example by acting as the
  controller with `kubectl --as`. The confirmation annotation stops accidents, not
  somebody who wants to delete the PVC.

The documents in `src/docs/` describe upstream. Where they differ, this file is
right. For example, `kubectl edit cryptvolume` needs `--subresource=status` to
change the status.

## Helper pods

One helper pod per attached volume keeps the backing disk on the node. If it goes
away while the volume is open, the disk can be detached under the running pods.

- It has the priority class `system-node-critical`. The kubelet evicts it last when the
  node runs out of memory or disk, and pods of lower priority cannot displace it.
- The admission policy refuses that anybody but the controller deletes it.
- Its PodDisruptionBudget exists before the pod and until the pod is gone.
- An attachment gets one helper pod. The controller never replaces it.

### Drain a node

`kubectl drain` evicts the helper pods too, but their budget makes it wait. It
continues when the workload pods are gone and the volumes are detached. Do not use
`--disable-eviction`: it deletes pods, and the policy refuses that for helper pods. The
cluster autoscaler does not remove a node while a helper pod is on it.

- A helper pod that is still `Pending` can be evicted despite the budget. No volume is
  open on top of it then. Delete the workload pod, so that the volume is detached and
  attached again.
- The controller restores a deleted budget within seconds. Before that, anybody who
  may evict pods in this namespace can evict the helper.

### When the helper pod is lost

If the API server says that the helper pod of a staged volume does not exist, the
controller sets `status.helperLost`, creates the event `HelperPodLost` on the
`CryptVolume`, and logs `helper pod is lost`. Alert on one of them. The controller looks
every 5 seconds. From then on the driver refuses to stage, publish or expand this
volume. **It does not touch the volume that is open.** The pods keep writing for as long
as the disk is there.

1. Stop the workload: scale it down, so that no new pod starts. The node then unmounts
   the volume, and the controller detaches it.
2. Wait until `status.node` and `status.stage` are empty. If the unmount hangs because
   the disk is already gone, restart the node. After a restart nothing is mapped any
   more, so if `status.stage` stays set then, do steps 3 and 5 of
   [When a node is dead](#when-a-node-is-dead). If the node does not come back, do all
   of them.
3. Find out who deleted the pod. If the log of the node shows I/O errors for the
   volume, check the filesystem on a copy first. Writes that were not synced can be lost.
4. Clear the mark, and start the workload.

   ```bash
   kubectl -n <namespace> patch cryptvolume <volume ID> --subresource=status \
     --type=merge -p '{"status":{"helperLost":null}}'
   ```

Not reported: a pod that still exists but does not run, for example because the kubelet
evicted it, a pod that somebody replaced, and any loss while the controller is down.
For the first two, `kubectl get pods` shows a helper that is not `Ready` or too young.
Recover in the same way. If the volume does not detach, delete the pod as below.

### Delete a helper pod by hand

Only do this if no pod uses the volume, or if the node is fenced. The policy asks for
the UID of the pod as a confirmation.

```bash
uid=$(kubectl -n <namespace> get pod <helper pod> -o jsonpath='{.metadata.uid}')
kubectl -n <namespace> annotate --overwrite pod <helper pod> cryptbridge.csi.local/allow-delete="$uid"
kubectl -n <namespace> delete pod <helper pod>
```

You need it if a pod with the name of the helper has another UID than
`status.helperUID`. The driver refuses to use it, and refuses to detach the volume.
Stop the workload, wait until `status.stage` is empty, and delete that pod. The detach
then finishes.

### When a node is dead

These steps replace `src/docs/recovery.md`.

1. **Fence the node.** Shut its instance down at the provider, and check there that it
   is off. A node that only lost its network keeps writing, and Kubernetes cannot stop
   it. Two nodes that write to one volume destroy it.
2. Delete the workload pods of that node with `--force --grace-period=0`. Its kubelet
   cannot confirm a normal deletion.
3. Do this for every `CryptVolume` whose `status.node` is that node. It releases the
   volume and keeps the driver from using it until it is detached.

   ```bash
   kubectl -n <namespace> patch cryptvolume <volume ID> --subresource=status \
     --type=merge -p '{"status":{"stage":null,"path":null,"detaching":true}}'
   ```

4. Delete the helper pod as above, but with `--force --grace-period=0` in the last
   command.
5. Wait until `status.node` is empty. Kubernetes waits about 6 minutes before it
   detaches a volume from a dead node, and the attacher can wait up to 5 minutes between
   two attempts. Do not delete a `VolumeAttachment` by hand.
6. Start the workload.

If you use the taint `node.kubernetes.io/out-of-service` instead of deleting pods, still
do steps 1, 3 and 4. The policy also refuses Kubernetes to delete a helper pod without
the confirmation.

## Install and remove

- **Fresh installs only.** There is no upgrade from the unpatched upstream driver. Its
  records do not name the backing volume, and this driver refuses to attach them.
- **Set `node.maxVolumes` per cluster.** The default of 16 fits no particular cloud. The
  bound is the number of disks that the hypervisor allows per instance, minus the disks
  that the busiest node already has. For virtio-blk that is about 25 in all.
- **Set `Retain` on the backing class.** The driver does not delete a backing PVC, but
  somebody else can.
- `helm upgrade` does not update CRDs. Apply `crds/` yourself when it changes.
- **Deleting the ArgoCD Application or the Helm release** removes the driver and the
  policies. The CRD, the records, the backing volumes and the helper pods stay. Open
  volumes keep working, but nobody can unmount or detach them until the driver is back.
- **Deleting the namespace of the driver** hangs while a record, a helper pod or a
  backing PVC exists. The records keep their finalizer, and the policy refuses Kubernetes
  to delete the pods and PVCs. If the policies are gone, the PVCs are deleted, and with
  `Delete` on the backing PVs the data too. A deletion of a namespace cannot be taken
  back, so protect it in ArgoCD with `Prune=false,Delete=false`.
- **Deleting a record or the CRD** cannot be taken back either. The finalizer keeps the
  record, but the volume can no longer be attached. We have not tested how to restore a
  record. Recover the data offline as in the proposal.
- When the node plugin is stopped, it finishes running calls for up to 30 seconds.
  Then Kubernetes kills it. A first format that needs longer is interrupted.

## Change the source

1. Edit the file in `src/`.
2. Add its path, relative to `src/`, to `DEVIATIONS`. The script fails on a
   difference that is not listed, and on a listed file that does not differ.
3. State in the file itself that SciGet changed it. Apache-2.0 section 4(b) asks
   for this notice in each modified file.

## Build and publish

`.github/workflows/cryptbridge-csi-image.yml` compares the source, runs
`verify_policies.py`, runs `go vet` and `go test -race` in the build stage, builds
the image and runs `smoke.sh`. It
uses the upstream `src/Dockerfile`, which already pins both base images by
digest. The Debian packages are not pinned to a version. The workflow runs on
every pull request and every push to `main`, whichever files change.

On `main` it also publishes
`ghcr.io/scigetorg/sciget-cloud/cryptbridge-csi:<commit>`, prints the digest in
the run summary, and signs a build provenance attestation. To check an image:

```bash
gh attestation verify oci://ghcr.io/scigetorg/sciget-cloud/cryptbridge-csi@sha256:<digest> \
  --repo scigetorg/sciget-cloud
```

Upstream's `src/.github/`, `src/Makefile` and `src/charts/` are kept for the
comparison. Nothing here deploys them. The chart defaults to the upstream
development image, which must not be used.
