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

The driver runs `luksFormat` and `mkfs` once each, on the first use of a volume.
Both need all of the following. Otherwise the volume stays unmounted and the pod
reports `FailedMount`.

- `blkid` finds no signature.
- The backing device reads as zeros. `luksFormat` needs the first 32 MiB: the
  16 MiB LUKS area and the first 16 MiB of ciphertext. `mkfs` needs those 16 MiB
  of ciphertext. A byte that is not zero, or that cannot be read, refuses.
- This call itself changed `status.init` or `status.fsInit` of the `CryptVolume`
  from empty to `started`, and the API server confirmed it.
- For `mkfs`, the mount is not read-only.

An existing filesystem is only checked with `fsck -a` and mounted.

The check of the disk is there because the record can be wrong. A restored
control plane can bring back a record with empty fields for a disk that holds
data. We chose it over a quarantine flag or a cluster generation number, because
those live in the same control plane and can be restored or forgotten with it.

`luksFormat` also refuses a weak `passphrase`: one with fewer than 32 characters
without surrounding whitespace, or with fewer than 8 different characters. 32
characters hold 128 bits if they are random hex. The driver cannot measure
randomness, so generate the key, for example with `openssl rand -base64 32`.
Unlocking an existing volume never checks the strength.

### What the check does not catch

- Data on a disk whose first 32 MiB are all zeros, for example after somebody
  wiped the start of the disk, or if the storage backend wrongly returns zeros.
  The record must also be empty for this to end in a format.
- A volume used as a raw block device, once it has its LUKS header. What a
  pod does to such a volume is up to the pod.
- An older image of the same volume with a valid header and filesystem. The
  driver mounts it. LUKS2 does not detect a rollback.
- A swapped volume that is really empty, if the swap also passes the check of its
  identity below.

### If a new volume is refused

The storage backend must hand out volumes that read as zeros. A backend that
returns old blocks, such as thick LVM, makes every first use fail with `backing
device is not empty`. An interrupted first format also stays refused, with
`initialization is incomplete`.

The driver has no override. First prove that the volume holds no data: compare
its ID with the inventory and the backups, not with the `CryptVolume`. Then
delete the claim and create a new one. If the backend never returns zeros,
overwrite the first 32 MiB of the backing volume with zeros instead. **This
destroys the LUKS header, and with it all data on the volume.**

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
- **It is a check at one moment.** The node compares the device number before each
  stage and expansion. If the disk goes away right after and another disk gets the
  same device number before `cryptsetup` opens it, the node opens the other disk.
  The LUKS UUID, or the test for zeros on a first use, is then the only guard.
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

To dispose of a retained volume, first make sure that it is not attached and that
nobody needs its data. This deletes the record and lets the backing driver act on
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

- **Up to about 10 seconds of writes** can go to a disk that is on its way out.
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
