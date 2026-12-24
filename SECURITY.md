# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report security issues privately via GitHub Security Advisories for
`scigetorg/sciget-cloud` or email [mail.neurodesk@gmail.com](mailto:mail.neurodesk@gmail.com)
or [scigetorg@gmail.com](mailto:scigetorg@gmail.com).

Include:
- Affected chart, image, or script path
- Steps to reproduce or minimal manifest/config snippet
- Potential impact and any suggested mitigation

## Security Architecture Notes

- **Secrets management:** Production cluster secrets must never be committed to
  this repository. Keep per-cluster configuration and SOPS-encrypted secrets in
  a separate private fleet repository (`sciget-deployments`), encrypted with a
  unique `age` key per cluster, and bootstrap the cluster's SOPS decryption key
  out-of-band.
- **Default-closed posture:** Chart defaults disable public ArgoCD ingress,
  disable unapproved JupyterHub `allow_all`, enforce SOPS decryption guards,
  restrict CVMFS Squid proxy ACLs against `CONNECT` and RFC1918/link-local
  destinations, and pin container images by immutable `@sha256:` digests.
