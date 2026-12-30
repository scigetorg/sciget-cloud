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
   The device is still the recorded backing volume.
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
| `backing device is not empty` | The storage backend handed out old blocks. Every new volume will fail. | Set the backend to hand out zeros, then discard the volume. |
| `LUKS initialization is incomplete` or `no filesystem found on an initialized volume` | The first format was interrupted. | Discard the volume. Overwriting it does not help, because the record stays. |

A backend hands out zeros if it is thinly provisioned, or if it clears whole volumes
when they are deleted. For Cinder on thick LVM that is `volume_clear = zero` with
`volume_clear_size = 0`.

### Discard a volume and start again

1. Stop the workload, so that the kubelet stops trying to mount the volume.
2. Wait until it is detached: `status.node` and `status.stage` of the `CryptVolume`
   are empty, and no `VolumeAttachment` names the outer or the backing PV. If the
   driver still reads the device, this can take as long as the rest of that read. See
   below for how to stop it.
3. Write down the names. `spec.csi.volumeHandle` of the outer PV is the name of the
   `CryptVolume`, its `status.pv` is the backing PV, and `spec.csi.volumeHandle` of
   that PV is the volume at the storage provider.
4. Make sure again that it holds nothing. Compare the ID at the provider with the
   inventory and the backups. The inventory can be older than the volume, so also
   compare the creation times of both PVs and of the provider's volume with the time
   of the first, failed mount. If the volume existed before that and may have been in
   use, stop here.
5. Read `persistentVolumeReclaimPolicy` of both PVs. Only if both are `Delete`, the
   provider's volume goes away with the claim. For a volume that passed step 4, set
   `Delete` on the backing PV and on the outer PV, and read both again before step 6.
   If the outer PV is reclaimed while the backing PV still has `Retain`, only the outer
   PV goes away. The `CryptVolume`, the backing claim, the backing PV and the provider's
   volume stay behind. See [Deletion](#deletion) for how to remove them then.
   Change the backing PV first as a precaution: an outer PV that is already released
   is reclaimed as soon as its policy is `Delete`.
6. Delete the claim. Wait until the outer PV, the `CryptVolume` and the backing PV are
   gone, and confirm with the provider that its volume is gone.
7. Create the claim again and start the workload.

To stop a long read, restart the node plugin on that node. This is safe for the volume
that you discard if its `status.init` is empty, because the driver has written nothing
yet. The restart also stops the work on every other volume of that node. So first make
sure that no other `CryptVolume` with this `status.node` has `status.stage: staging`:
an interrupted first format means that this volume must be discarded too, and an
interrupted `fsck` stops a repair. Volumes that are already mounted stay mounted.

### Last resort: overwrite the volume

Use this only for `backing device is not empty`, if the backend cannot be fixed and
the volume is proven to hold nothing. Do steps 1 to 4 above. Then attach the backing
volume to a host where nothing else uses it, overwrite **all** of it with zeros,
detach it, and start the workload. **This destroys the LUKS header, and with it all
data on the volume.**

## Which disk is opened

The controller records the CSI driver and the volume handle of the backing PV in
`status.driver` and `status.handle`. Before the node opens or formats a block
device, it asks the kernel which volume the device is and compares.

| Backing driver | What must match the handle |
| --- | --- |
| `cinder.csi.openstack.org` | Serial number of the disk: `serial` for virtio-blk, SCSI page 0x80 for virtio-scsi |
| `hostpath.csi.k8s.io` (k3s proof) | Name of the file behind the loop device |

- Any other driver is refused. To use one anyway, add its CSI name to
  `unverifiedBackingDrivers` in the chart values. This turns the check off for it.
- The node reads the serial number from `/sys`. The links in `/dev/disk/by-id` hold
  the same number, but udev may update them late.
- A disk without a serial number is refused.

The backing volume must also be new. The controller accepts a PV only if
external-provisioner made it for the UID of this PVC, and a PVC only without a data
source. An imported PV, a pre-bound PV and a clone stay unused, and the volume stays
`Pending`. The driver does not delete them either.

### What the check does not catch

- **The number comes from the hypervisor.** It shows that OpenStack attached the
  volume we asked for. It does not stop a hypervisor that lies.
- virtio-blk shows only the first 20 characters of the volume ID. Two volumes with
  the same 20 characters look the same. By chance this does not happen.
- **It is a check at one moment.** The node checks before each stage and expansion,
  and again after it has read a new disk and before it formats. If the disk goes away
  right after a check and another disk gets the same device number, the node uses the
  other disk. When it opens a disk, the LUKS UUID still guards against that. When it
  formats, nothing does.
- Somebody who can create PVs can name one after a new PVC and copy the
  annotation. That takes cluster-wide rights on PVs.
- We have not yet seen the serial number of a real Cinder volume on Magnum. If the
  cloud does not set it, every volume is refused.

## Who may change what

The chart installs CRD rules, RBAC and two `ValidatingAdmissionPolicy` objects.
`verify_policies.py` sends real requests against them. It needs Docker and Helm,
but no privileges.

| Account | What it may write |
| --- | --- |
| `cryptbridge-controller` | Everything in a `CryptVolume`, and the backing PVCs |
| `cryptbridge-node` | `stage`, `path`, `init` and `fsInit` in the status of a volume that is assigned to the node of the calling pod |
| Anybody else | What their RBAC allows, except the `spec` of a `CryptVolume` and the tie between a backing PVC and its record |

- **Which node calls.** All node pods share one service account. Kubernetes puts
  the node of the pod into the token, and the API server passes it on as
  `authentication.kubernetes.io/node-name`. A token without it is refused.
- **Who assigns a volume.** Only the controller writes `status.node`, when the
  attacher asks for it. A node cannot claim a volume, and it loses its access when
  the controller detaches the volume.
- **What nobody can do.** The API server refuses to change the recorded identity
  of the backing volume, to move `init` or `fsInit` back, to lower the attachment
  generation, to drop the status, or to take a deletion back. This also binds
  administrators, so a volume with a wrong record needs a new record.
- **Backing PVC.** It carries the UID of its record in the annotation
  `cryptbridge.csi.local/volume-uid` instead of an owner reference. Once the record
  holds the UID of the PVC, that UID decides.

### Deletion

`spec.deleting` holds the deletion intent. The controller reads the reclaim policy
of the backing PV before it records the intent, and again before it deletes.

- With `Delete`, it deletes the backing PVC, waits until the PV is gone, and then
  removes the record.
- With any other policy, it deletes nothing: PV, PVC and record all stay, and the
  outer PV goes away. The record keeps the LUKS UUID and the backing volume.
- If it cannot tell, for example because the PV is missing or is not the recorded
  one, it reports an error and deletes nothing.

Set `Retain` on the backing class as well as on the outer one. The chart's default
for the outer class is `Retain`.

As long as the outer PV exists, dispose of a volume as in
[Discard a volume and start again](#discard-a-volume-and-start-again). If the outer PV
is already gone, first make sure that the volume is not attached and that nobody needs
its data. This deletes the record and lets the backing driver act on
the reclaim policy that you set:

```bash
kubectl patch pv <backing PV> --type=merge -p '{"spec":{"persistentVolumeReclaimPolicy":"Delete"}}'
uid=$(kubectl -n <namespace> get pvc <volume ID> -o jsonpath='{.metadata.uid}')
kubectl -n <namespace> annotate pvc <volume ID> cryptbridge.csi.local/allow-delete="$uid"
kubectl -n <namespace> delete pvc <volume ID>
kubectl -n <namespace> patch cryptvolume <volume ID> --type=merge -p '{"metadata":{"finalizers":null}}'
kubectl -n <namespace> delete cryptvolume <volume ID>
```

### What stays open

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
- **A cluster administrator can remove the policies and the CRD rules**, or change
  the reclaim policy of a PV. The confirmation annotation stops accidents and
  controllers, not somebody who wants to delete the PVC.
- **A policy is checked when a request arrives.** Without the policies, for example
  between their removal and the next sync, the annotation can be forged by anybody
  who can create a PVC in the driver namespace. This matters only until the record
  holds the UID of the PVC.
- `helm upgrade` does not update CRDs. Apply `crds/` yourself when it changes.

The documents in `src/docs/` describe upstream. Where they differ, this file is
right. For example, `kubectl edit cryptvolume` needs `--subresource=status` to
change the status.

## When the helper pod is lost

One helper pod per attached volume keeps the backing disk on the node. If it goes
away while the volume is open, the disk can be detached under the running pods.

To make a loss less likely:

- The helper has the priority class `system-node-critical`. The kubelet does not
  evict it when the node runs out of memory or disk, and no other pod preempts it.
- Only the controller deletes a helper pod. The admission policy refuses everybody
  else, including an administrator. Its PodDisruptionBudget blocks evictions, so
  `kubectl drain` waits until the volume is detached.
- A node reports `node.maxVolumes` (16) to the scheduler. This limit does not know
  about volumes that pods use directly from the backing driver. Leave room for them.

If it is lost anyway, the node plugin notices within about 10 seconds and replaces the
encrypted device by one that fails every read and write. The same happens if the record
assigns the volume to another node. Writes that were not yet synced are lost. The
plugin sets `status.stage` to `failed` and logs `stopped all I/O of a volume`. Alert on
both. An unreachable API server is not a loss, because then the node cannot know.

**To recover**, delete all pods that use the volume. The node then closes it, the
controller detaches it, and the next pod gets a new helper. Data that was synced
before the loss is still there.

**To delete a helper pod by hand**, first stop the pods that use the volume, or fence
the node if it is unreachable. Then confirm with the UID of the pod:

```bash
uid=$(kubectl -n <namespace> get pod <helper pod> -o jsonpath='{.metadata.uid}')
kubectl -n <namespace> annotate pod <helper pod> cryptbridge.csi.local/allow-delete="$uid"
kubectl -n <namespace> delete pod <helper pod>
```

After a node loss, follow `src/docs/recovery.md`. Its step 4 needs this command:

```bash
kubectl -n <namespace> patch cryptvolume <volume ID> --subresource=status \
  --type=merge -p '{"status":{"stage":null,"path":null}}'
```

### What stays open

- **Up to about 10 seconds of writes** can go to a disk that is on its way out. It is
  longer if the helper is lost while the node still stages the volume, for example
  during a long `fsck`.
- **A node without the API server keeps writing.** If you detach its volumes by force,
  fence it first. Kubernetes cannot do this for you.
- The confirmation stops accidents. Somebody who may change pods in the driver
  namespace can set it, or can break a helper pod in another way.
- The kubelet can still lose the helper in a crash, and root on the node can kill it.
- Deleting the driver namespace gets stuck while helper pods or backing PVCs exist.
  Kubernetes needs the same confirmation for them.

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
