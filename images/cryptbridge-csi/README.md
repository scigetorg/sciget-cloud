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
- A swapped volume that is really empty. The driver formats it. Patch 4 is about
  the identity of the backing volume.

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
