# ArgoCD Custom Image (ghcr.io/neurodesk/argo)

## Purpose

`charts/argo/Dockerfile` builds a custom ArgoCD image that adds the tools the repo-server needs to render our charts:

- `sops` — decrypting SOPS-encrypted `$config/<clusterPath>/secrets/*.yaml` files via `helm-secrets` wrapper mode
- `helm-secrets` plugin — invoking `sops` during `helm template`
- `kubectl` — occasionally used by chart hooks

The image is published to `ghcr.io/neurodesk/argo:latest` (and `:<sha>`) by `.github/workflows/argo-image.yml` on pushes to `main` that touch the Dockerfile.

## Known failure mode (2026-02-25 incident)

After the chart-dependency bump (commit 74c8e02), the custom image started crashing the repo-server silently. Three things went wrong together:

1. **`curl` without `--fail`.** The `kubectl` URL `https://dl.k8s.io/release/${KCVer}/bin/linux/amd64/kubectl` is missing a leading `v` in front of the version. It 404s, but `curl -L -o` happily writes the error page (246 bytes) to `/usr/local/bin/kubectl` and returns 0. `chmod +x` succeeds on the junk file, so the build passes.
2. **`USER 1000` on a v3.3.x base image.** The argocd base image switched its runtime UID from 1000 (v2.x) to 999 (v3.x). The Dockerfile kept `USER 1000`, so the repo-server container had no write access to `/app/config/gpg/keys`, exited with a `permission denied` fatal, and returned exit code 0 — producing silent crashloops with no logs reaching kubelet beyond the init container.
3. **Build workflow blocked.** The GitHub Actions build failed in 3s with "recent account payments have failed or your spending limit needs to be increased." The `:latest` tag in ghcr was stuck on the broken image. Any node that evicted the cached image and re-pulled got the broken build.

The repo-server happened to be running for months because the node still had a pre-2026-02-25 image cached locally (`imagePullPolicy: IfNotPresent` + `:latest` tag). A pod restart on 2026-04-17 finally forced a re-pull of the broken image and the crashloop surfaced.

## Dockerfile guardrails

`charts/argo/Dockerfile` now uses:

- `curl -fsSL` so HTTP errors fail the build.
- `v${KCVer}` in the kubectl release URL.
- `USER 999` to match the v3.3.x base image.
- Base image pinned to `quay.io/argoproj/argocd:v3.3.7` (the argocd version bundled in the `argo-cd 9.5.x` chart).
- `kubectl` pinned to `v1.35.3`, `sops` pinned to `v3.12.2`, and `helm-secrets` pinned to `v4.7.6`.

## Manual rebuild and push

If the GitHub Actions workflow is unavailable (billing, outage, etc.), build locally:

```bash
# Needs docker buildx + a PAT with write:packages scope
echo "$GHCR_TOKEN" | docker login ghcr.io -u "$GITHUB_USER" --password-stdin

docker buildx build \
  --platform linux/amd64 \
  -t ghcr.io/neurodesk/argo:latest \
  -t ghcr.io/neurodesk/argo:"$(git rev-parse HEAD)" \
  charts/argo \
  --push
```

Smoke-test the image before rolling it out:

```bash
docker run --rm --platform linux/amd64 --entrypoint sh ghcr.io/neurodesk/argo:latest -c '
  /usr/local/bin/kubectl version --client &&
  /usr/local/bin/sops --version &&
  /usr/local/bin/argocd-repo-server --help | head -1
'
```

All three should print their version / help. If `kubectl version` shows a byte count instead of a version string, the curl download failed silently — rebuild.

## Rolling the deployment onto a new image

`charts/argo/values.yaml` points the repo-server at `ghcr.io/neurodesk/argo:latest` with `imagePullPolicy: IfNotPresent`. To force nodes to pull a freshly built image, pin the tag to the commit SHA in `values.yaml` for one sync, then flip back to `latest` afterwards if desired.

```yaml
argo-cd:
  repoServer:
    image:
      repository: ghcr.io/neurodesk/argo
      tag: <commit-sha>
```

Commit to the branch the target cluster tracks (see `config/server.yaml: repo.branch`).
