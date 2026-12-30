# CryptBridge CSI image

Our own build of [CryptBridge CSI](https://github.com/cryptbridge-csi/cryptbridge-csi),
the base for encrypting the TRE volumes. [The proposal](../../docs/tre-volume-encryption.md)
explains why, and lists the six patches it needs.

**Do not deploy this image yet.** It is the unpatched upstream source, which is
not fit for confidential data.

| Path | Origin |
| --- | --- |
| `src/` | Upstream tree at commit `c0b3e12c2359f05d762b8b294258a3405a2f235e` |
| `DEVIATIONS` | Files in `src/` that differ from upstream on purpose, now none |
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

While `DEVIATIONS` is empty, you can check the same thing without the script.
Both commands must print the same tree ID:

```bash
git rev-parse HEAD:images/cryptbridge-csi/src
gh api repos/cryptbridge-csi/cryptbridge-csi/commits/c0b3e12c2359f05d762b8b294258a3405a2f235e --jq .commit.tree.sha
```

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
