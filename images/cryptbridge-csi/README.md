# CryptBridge CSI image

Our own build of [CryptBridge CSI](https://github.com/cryptbridge-csi/cryptbridge-csi),
the base for encrypting the TRE volumes. [The proposal](../../docs/tre-volume-encryption.md)
explains why, and lists the six patches it needs.

**Do not deploy this image yet.** It has patches 1 and 2 and the driver part of 6
only, and is not fit for confidential data without the others.

| Path | Origin |
| --- | --- |
| `src/` | Upstream tree at commit `c0b3e12c2359f05d762b8b294258a3405a2f235e` |
| `DEVIATIONS` | Files in `src/` that differ from upstream on purpose |
| `verify_upstream.py` | Compares `src/` with the upstream commit |
| `smoke.sh` | Checks a built image |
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
- Another writer on the backing volume during the check or the format. Patches 3 to 5
  are about who can reach it.
- An expansion that begins after the last size check. The driver compares the size
  again right before `luksFormat` and `mkfs`, but the controller does not wait for the
  node. `cryptsetup` can then erase signatures in the new blocks, which nobody read.
  The rule therefore assumes that the capacity of the backing volume is stable during
  the first format. Do not expand a volume before its first mount is done. If the
  driver notices the change after `status.init` is `started`, the volume counts as
  interrupted and must be discarded.
- An older image of the same volume with a valid header and filesystem. The driver
  mounts it. LUKS2 does not detect a rollback.
- A swapped volume that is really empty. The driver formats it. Patch 4 is about the
  identity of the backing volume.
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
   If the outer PV is reclaimed while the backing PV still has `Retain`, the driver
   removes its record and leaves the backing PV and the provider's volume behind.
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

## Change the source

1. Edit the file in `src/`.
2. Add its path, relative to `src/`, to `DEVIATIONS`. The script fails on a
   difference that is not listed, and on a listed file that does not differ.
3. State in the file itself that SciGet changed it. Apache-2.0 section 4(b) asks
   for this notice in each modified file.

## Build and publish

`.github/workflows/cryptbridge-csi-image.yml` compares the source, runs `go vet`
and `go test -race` in the build stage, builds the image and runs `smoke.sh`. It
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
comparison. Nothing here runs them. The chart defaults to the upstream
development image, which must not be used.
