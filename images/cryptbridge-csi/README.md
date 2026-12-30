# CryptBridge CSI image

Our own build of [CryptBridge CSI](https://github.com/cryptbridge-csi/cryptbridge-csi),
the base for encrypting the TRE volumes. [The proposal](../../docs/tre-volume-encryption.md)
explains why, and lists the six patches it needs.

**`charts/tre-storage` deploys the driver, and only by the digest pinned there.** Do not use
it before it has passed [the trial](../../docs/tre-volume-encryption.md#trial-with-throwaway-claims),
except for the trial itself. It has patches 1 to 5 and the driver part of 6. It was tried once on
Magnum and Cinder, see [the record](../../docs/tre-volume-encryption.md#record-of-the-first-run),
which also lists the tests that are still open.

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

The driver deletes no backing claim, backing volume or record
(`TestDeleteVolumeDeletesNothing`), and its account may not (`verify_policies.py`). If the
outer PV says `Delete`, it stays `Released` and reports `VolumeFailedDelete`. An operator
disposes of a volume with these steps, which the k3s proof runs as they stand here.
**They destroy the data of the volume.**

**From step 1 to the end, you need exclusive control** of the claim, the backing PVC, both
PVs and the record: nobody else creates, deletes or replaces one of them. The commands
check the UIDs again before each change, but a check and a deletion are two requests, and
`kubectl delete` goes by name. Only the exclusive control makes this safe.

Run all commands in one shell that you start with `sh -eu`. It ends when a check fails.
Then stop, and find out why.

1. Stop the workload, and everything that can create or delete the claim: remove it from
   Git if ArgoCD manages it, stop a hub or operator that makes claims, and tell the other
   administrators.

2. Read the names, and check that they all mean the same volume and that it is detached.
   This changes nothing. If the chart value `driverName` is not the default, use yours.

   ```bash
   namespace=<namespace of the driver>
   claim_namespace=<namespace of the claim>
   claim=<name of the claim>

   claim_uid=$(kubectl -n "$claim_namespace" get pvc "$claim" -o jsonpath='{.metadata.uid}')
   test -n "$claim_uid"
   outer=$(kubectl -n "$claim_namespace" get pvc "$claim" -o jsonpath='{.spec.volumeName}')
   outer_uid=$(kubectl get pv "$outer" -o jsonpath='{.metadata.uid}')
   test -n "$outer_uid"
   outer_claim=$(kubectl get pv "$outer" -o jsonpath='{.spec.claimRef.uid}')
   test "$outer_claim" = "$claim_uid"
   outer_driver=$(kubectl get pv "$outer" -o jsonpath='{.spec.csi.driver}')
   test "$outer_driver" = cryptbridge.csi.local
   id=$(kubectl get pv "$outer" -o jsonpath='{.spec.csi.volumeHandle}')

   record() { kubectl -n "$namespace" get cryptvolume "$id" -o jsonpath="$1"; }
   detached() {
     state=$(record '{.status.node}{.status.stage}')
     test -z "$state"
     attached=$(kubectl get volumeattachments -o jsonpath='{.items[*].spec.source.persistentVolumeName}')
     case " $attached " in *" $outer "*|*" $backing "*) echo "still attached"; exit 1;; esac
   }
   # Stops if the object has another UID than before. A patch with $match fails if the
   # object was replaced or changed after this check.
   same() {
     wanted=$1; shift
     found=$(kubectl get "$@" -o jsonpath='{.metadata.uid} {.metadata.resourceVersion}')
     test "${found% *}" = "$wanted"
     match="\"uid\":\"$wanted\",\"resourceVersion\":\"${found#* }\""
   }
   backing_same() {
     same "$record_uid" -n "$namespace" cryptvolume "$id"
     same "$pvc_uid" -n "$namespace" pvc "$id"
     same "$pv_uid" pv "$backing"
   }

   record_uid=$(record '{.metadata.uid}')
   made_for=$(record '{.spec.name}')
   test "$made_for" = "$outer"
   backing=$(record '{.status.pv}')
   recorded=$(record '{.status.pvcUID} {.status.pvUID} {.status.driver} {.status.handle}')
   pvc_uid=$(kubectl -n "$namespace" get pvc "$id" -o jsonpath='{.metadata.uid}')
   pvc_pv=$(kubectl -n "$namespace" get pvc "$id" -o jsonpath='{.spec.volumeName}')
   pv_uid=$(kubectl get pv "$backing" -o jsonpath='{.metadata.uid}')
   pv_claim=$(kubectl get pv "$backing" -o jsonpath='{.spec.claimRef.uid}')
   driver=$(kubectl get pv "$backing" -o jsonpath='{.spec.csi.driver}')
   handle=$(kubectl get pv "$backing" -o jsonpath='{.spec.csi.volumeHandle}')
   for value in "$id" "$record_uid" "$backing" "$pvc_uid" "$pv_uid" "$driver" "$handle"; do
     test -n "$value"
   done
   test "$pvc_pv" = "$backing"
   test "$pv_claim" = "$pvc_uid"
   test "$recorded" = "$pvc_uid $pv_uid $driver $handle"
   detached
   kubectl get pv "$backing"
   echo "volume at the provider: $handle"
   ```

   - If the claim is gone, set `outer` by hand to the outer PV, which must be `Released`.
     Leave out all lines with `$claim` or `$claim_uid`, also in step 4.
   - If the outer PV is gone too, set `outer=none` and `id` to the name of the
     `CryptVolume`. Also leave out all lines with `$outer`, except in `detached`.
   - If `status.pv` is empty, these steps do not fit. The provider may or may not have a
     volume. Look at the backing claim, which has the name of the `CryptVolume`, at every
     PV whose `claimRef` names it, and at the inventory of the provider.

3. Make sure that nobody needs the data of the volume `$handle`. Compare it with your
   inventory and the backups. These can be older than the volume, so also compare the
   creation times of the PVs and of the provider's volume with its first use. If you
   discard a volume because its first mount failed, it must not be older than that mount.
   If in doubt, stop.

4. Delete the claim, both PVs and the volume at the provider.

   ```bash
   backing_same
   detached
   same "$claim_uid" -n "$claim_namespace" pvc "$claim"
   same "$outer_uid" pv "$outer"
   kubectl patch pv "$outer" --type=merge -p "{\"metadata\":{$match},\"spec\":{\"persistentVolumeReclaimPolicy\":\"Retain\"}}"
   same "$outer_uid" pv "$outer"
   same "$claim_uid" -n "$claim_namespace" pvc "$claim"
   kubectl -n "$claim_namespace" delete pvc "$claim"

   backing_same
   detached
   same "$outer_uid" pv "$outer"
   kubectl delete pv "$outer"

   backing_same
   kubectl patch pv "$backing" --type=merge \
     -p "{\"metadata\":{$match},\"spec\":{\"persistentVolumeReclaimPolicy\":\"Delete\"}}"
   same "$pvc_uid" -n "$namespace" pvc "$id"
   kubectl -n "$namespace" patch pvc "$id" --type=merge \
     -p "{\"metadata\":{$match,\"annotations\":{\"cryptbridge.csi.local/allow-delete\":\"$pvc_uid\"}}}"
   backing_same
   kubectl -n "$namespace" delete pvc "$id"
   kubectl wait --for=delete "pv/$backing" --timeout=10m
   ```

5. Ask the provider whether the volume `$handle` is gone. The PV can disappear before it.
   Until then, keep the record, because it holds the ID and the LUKS UUID.

6. Remove the record.

   ```bash
   detached
   same "$record_uid" -n "$namespace" cryptvolume "$id"
   kubectl -n "$namespace" delete --wait=false cryptvolume "$id"
   same "$record_uid" -n "$namespace" cryptvolume "$id"
   kubectl -n "$namespace" patch cryptvolume "$id" --type=merge -p "{\"metadata\":{$match,\"finalizers\":null}}"
   ```

## Which disk is opened

The controller records the CSI driver and the volume handle of the backing PV. Before each
stage and each expansion on the node, the node plugin compares them with what the kernel
says about the block device (`TestStageChecksIdentity`, `TestExpandChecksIdentity`).
`TestBackingIdentity` covers the rules. **For every backing driver in the chart value
`unverifiedBackingDrivers`, also for the two named here, nothing is checked.** The list is
empty by default.

| Backing driver | What the block device must show |
| --- | --- |
| `cinder.csi.openstack.org`, SCSI disk | The whole volume ID in SCSI page 0x80 |
| `cinder.csi.openstack.org`, virtio-blk disk | The first 20 characters of the volume ID as `serial`. No other disk of the node may have an ID that starts with them. |
| `hostpath.csi.k8s.io` (k3s proof) | The full path of the file behind the loop device |
| Any other | Refused |

The plugin keeps the device open from before the check until the call ends, and the host
tools use the open device. In Linux 6.8, the number of a virtio-blk or SCSI disk is free
for another disk only after the last close. We read that in its source (`virtblk_free_disk`,
`scsi_disk_free_disk`, `del_gendisk`) and tested it only with a loop device
(`TestDevicePin`).

The backing volume must also be new. The controller refuses a PV that external-provisioner
did not make for this PVC, and a PVC with a data source (`TestImportedPVIsRefused`,
`TestBackingPVCAssociation`).

What this does not catch:

- A hypervisor that lies about the volume.
- A wrong volume with the same first 20 characters, if the right one is not attached.
- A PV that somebody with cluster-wide rights made to look like a new one.

## Who may change what

| Layer | What it does on its own | What it does not do | Tested by |
| --- | --- | --- | --- |
| RBAC | The controller may not delete a PVC, a PV or a record. The node account may only read records and pods and write the status of records. | All nodes share one account, so it does not tell them apart. | `verify_policies.py` |
| Status subresource | A write to the status changes neither `spec` nor finalizers. | It does not ask who writes. | `verify_policies.py` |
| CRD rules | Nobody can change the recorded backing volume once it is set, or move `init`, `fsInit` or the attachment generation back. | Fields that are still empty can be set. | `verify_policies.py` |
| Admission policies | A node needs a token that names the node to which the volume is assigned, and can change only `stage`, `path`, `init` and `fsInit`. Only the controller creates records, changes their `spec` and the other status fields, and ties a PVC to a record. | See below. | `verify_policies.py` |
| Format gate | It formats only a disk that reads as zeros, whatever the record says. | It does not know whose empty disk it is. | `format_test.go` |
| Identity check | It refuses a disk that is not the recorded one. | It believes the hypervisor and the record, and skips the drivers in `unverifiedBackingDrivers`. | `identity_test.go` |

An administrator can change `stage`, `path`, `detaching` and `helperLost`, for the recovery
steps below. To delete a backing PVC or a helper pod, everybody but the controller must first
confirm it with an annotation that holds its UID, unless it is already being deleted.

### What stays open

- **While a policy or its binding is absent, any node can change the status of every
  record**, within the CRD rules:
  - It can clear `stage` of a volume in use. That defeats the check at detach. The next
    detach request then takes the disk away from the pods.
  - It can set `node` of a detached volume. The controller then attaches the encrypted disk
    to that node.
  - It can set `init` before the first use. The volume is then never formatted.
  - It can clear `helperLost` and `helperUID`, and set identity fields that are empty.

  Nothing undoes such a change when the policy is back. The other layers still hold.
- **Helm creates the policies after the workloads.** Before you uninstall and install
  again, detach all volumes. In ArgoCD, the CRD and the policies have earlier sync waves
  than the workloads. The API server still needs some seconds to apply a new policy.
- **Whoever can create pods or request tokens in the driver namespace is the controller.**
  So is root on the node where the controller runs. The chart has one `nodeSelector` for
  the controller and the node plugin, so it cannot pin the controller to a protected node.
- **Root on a node controls the volumes that are assigned to it.** It can read and write
  them, and clear their `stage` while they are open.
- **A cluster administrator can go around all of it**, for example with `kubectl --as`.

The documents in `src/docs/` describe upstream. Where they differ, this file is right.

## Helper pods

One helper pod per attached volume keeps the backing disk on the node. If it goes away
while the volume is open, the disk can be detached under the running pods.

- Its priority class `system-node-critical` exempts it from the kubelet's eviction under
  memory or disk pressure.
- Once its UID is recorded, the controller does not replace it
  (`TestAttachmentGetsOneHelper`).
- The controller creates its PodDisruptionBudget before the pod, and deletes it after the
  pod is gone (`TestDrainWaitsForHelper`).

### Drain a node

`kubectl drain` waits for the budget of each helper pod, and continues when the workload
is gone and the volume is detached. The k3s proof shows it. `--disable-eviction` fails,
because the policy refuses to delete helper pods.

The budget does not protect a helper pod that is still `Pending`. If that pod was evicted
and the volume does not attach any more, delete the workload pod.

### When the helper pod is lost

The controller looks at the attached volumes on a 5-second ticker, and skips a volume that
another call is working on. If the API server says that the recorded helper pod does not
exist while `status.stage` is set, the controller logs `helper pod is lost`, tries to create
the event `HelperPodLost`, and sets the mark `status.helperLost`
(`TestControllerFindsLostHelper`). If the mark is not stored, a later round tries again
(`TestLossIsMarkedLater`). The event is best effort. Alert on the mark or the log.

Only the stored mark makes the driver refuse to stage, publish or expand the volume
(`TestMarkedVolumeStaysClosed`, `TestMarkedVolumeDoesNotGrow`). Until then, a pod can still
get it. The controller's response to a loss does not touch the open volume, so the pods keep
writing for as long as the disk is there.

1. Scale the workload down, and wait until `status.node` and `status.stage` are empty. If
   the unmount hangs because the disk is gone, restart the node. If the node comes back
   and `status.stage` stays set,
   [release this one volume](#release-one-volume-after-a-restart-of-its-node). If it does
   not come back, see [When a node is dead](#when-a-node-is-dead).
2. Find out who deleted the pod. If the log of the node shows I/O errors for the volume,
   check the filesystem on a copy first. Writes that were not synced can be lost.
3. Clear the mark, and start the workload.

   ```bash
   kubectl -n <namespace> patch cryptvolume <volume ID> --subresource=status \
     --type=merge -p '{"status":{"helperLost":null}}'
   ```

There is no mark if the helper pod exists but does not run or was replaced, or if the volume
is unstaged before the mark is stored.

### Release one volume after a restart of its node

Other volumes of the node can be in use again, so this changes only one record. Run it with
`sh -eu`. It stops if the claim, the PV and the record do not belong together, if a pod uses
the claim, or if the node still has the volume open. Then find out why, and change nothing.
If the chart value `driverName` is not the default, use yours in the comparison with
`$outer_driver`.

```bash
namespace=<namespace of the driver>
claim_namespace=<namespace of the claim>
claim=<name of the claim>

claim_uid=$(kubectl -n "$claim_namespace" get pvc "$claim" -o jsonpath='{.metadata.uid}')
test -n "$claim_uid"
outer=$(kubectl -n "$claim_namespace" get pvc "$claim" -o jsonpath='{.spec.volumeName}')
outer_claim=$(kubectl get pv "$outer" -o jsonpath='{.spec.claimRef.uid}')
test "$outer_claim" = "$claim_uid"
outer_driver=$(kubectl get pv "$outer" -o jsonpath='{.spec.csi.driver}')
test "$outer_driver" = cryptbridge.csi.local
id=$(kubectl get pv "$outer" -o jsonpath='{.spec.csi.volumeHandle}')

record() { kubectl -n "$namespace" get cryptvolume "$id" -o jsonpath="$1"; }
# The version comes first, so that the patch fails if the record changes after this.
version=$(record '{.metadata.resourceVersion}')
test -n "$version"
made_for=$(record '{.spec.name}')
test "$made_for" = "$outer"
node=$(record '{.status.node}')
stage=$(record '{.status.stage}')
path=$(record '{.status.path}')
if test -z "$node" || test -z "$stage"; then echo "nothing to release"; exit 1; fi
test -n "$path"

claims=$(kubectl -n "$claim_namespace" get pods -o jsonpath='{.items[*].spec.volumes[*].persistentVolumeClaim.claimName}')
case " $claims " in *" $claim "*) echo "a pod uses the claim"; exit 1;; esac
plugin=$(kubectl -n "$namespace" get pods -l app=cryptbridge-node \
  --field-selector "spec.nodeName=$node" -o jsonpath='{.items[*].metadata.name}')
kubectl -n "$namespace" exec "$plugin" -c driver -- sh -ec '
  maps=$(dmsetup ls)
  mounts=$(cat /proc/self/mountinfo)
  case "$maps $mounts" in *"$1"*|*"$2"*) echo "the volume is open"; exit 1;; esac
' sh "$id" "$path"

kubectl -n "$namespace" patch cryptvolume "$id" --subresource=status --type=merge \
  -p "{\"metadata\":{\"resourceVersion\":\"$version\"},\"status\":{\"stage\":null,\"path\":null,\"detaching\":true}}"
```

If the patch fails with `Conflict`, the record changed during the checks. Run all of it
again. `nothing to release` means that the volume is unstaged already. At the end, wait until
`status.node` is empty.

### Delete a helper pod by hand

Do this only if no pod uses the volume, or if its node is fenced now. You need it for a dead
node, and for a pod that has the name of the helper but another UID than `status.helperUID`.
The driver does not use such a pod, and does not detach the volume before it is gone.

```bash
uid=$(kubectl -n <namespace> get pod <helper pod> -o jsonpath='{.metadata.uid}')
kubectl -n <namespace> annotate --overwrite pod <helper pod> cryptbridge.csi.local/allow-delete="$uid"
kubectl -n <namespace> delete pod <helper pod>
```

### When a node is dead

These steps replace `src/docs/recovery.md`. They are tested only in parts
(`TestDeadNodeRecovery`, `verify_policies.py`), not with a real dead node.

1. **Fence the node.** Shut its instance down at the provider, and check there that it is
   off. It must stay off until step 5 is done. A node that only lost its network keeps
   writing, and a second node that writes to the same volume destroys it.
2. Delete the workload pods of that node with `--force --grace-period=0`.
3. Only while the node is fenced, do this for every `CryptVolume` whose `status.node` is that
   node and whose `status.stage` is set. The others detach without it.

   ```bash
   kubectl -n <namespace> patch cryptvolume <volume ID> --subresource=status \
     --type=merge -p '{"status":{"stage":null,"path":null,"detaching":true}}'
   ```

4. Delete the helper pods as above, with `--force --grace-period=0` in the last command.
5. Wait until `status.node` is empty. Kubernetes waits about 6 minutes before it detaches a
   volume from a dead node. Do not delete a `VolumeAttachment` by hand.
6. Start the workload.

## Install and remove

- **Fresh installs only.** The driver refuses to attach a volume whose record was made by
  the unpatched driver (`TestRecordOfOlderDriverIsRefused`).
- **Set `node.maxVolumes` per cluster**: the number of disks that the hypervisor allows per
  instance, minus the disks that the busiest node already has. The default of 16 fits no
  particular cloud.
- **Set `Retain` on the backing class**, because somebody else can delete a backing PVC.
- `helm upgrade` does not update CRDs. Apply `crds/` yourself when it changes.
- **Before you remove the driver, detach all volumes.** Without it, nothing unmounts or
  detaches them. The CRD is annotated so that Helm and ArgoCD keep it.
- **Protect the driver namespace** in ArgoCD with `Prune=false,Delete=false`. If it is
  deleted, it stays `Terminating` while records, helper pods or backing PVCs exist. If the
  policies are gone too, Kubernetes deletes the backing PVCs.
- **Do not delete a record or the CRD.** That cannot be taken back, and the volume cannot be
  attached any more. We have not tested how to restore a record.

## Change the source

1. Edit the file in `src/`.
2. Add its path, relative to `src/`, to `DEVIATIONS`. The script fails on a
   difference that is not listed, and on a listed file that does not differ.
3. State in the file itself that SciGet changed it. Apache-2.0 section 4(b) asks
   for this notice in each modified file.

## Build and publish

`.github/workflows/cryptbridge-csi-image.yml` compares the source, runs
`verify_policies.py`, `go vet` and `go test -race`, builds the image and runs
`smoke.sh`. The base images are pinned by digest, the Debian packages are not pinned. The
workflow runs on every pull request and every push to `main`.

On `main` it also publishes
`ghcr.io/scigetorg/sciget-cloud/cryptbridge-csi:<commit>`, prints the digest in
the run summary, and signs a build provenance attestation. To check an image:

```bash
gh attestation verify oci://ghcr.io/scigetorg/sciget-cloud/cryptbridge-csi@sha256:<digest> \
  --repo scigetorg/sciget-cloud
```

Upstream's `src/.github/` and `src/Makefile` are kept for the comparison.
`charts/tre-storage` deploys the chart in `src/charts/`, with the digest pinned there. On its
own, that chart defaults to the upstream development image, which must not be used.
