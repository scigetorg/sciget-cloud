# Security policy

## Report a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/cryptbridge-csi/cryptbridge-csi/security/advisories/new)
to contact the maintainers privately. Avoid posting vulnerability details in a
public issue or pull request before a fix and disclosure have been coordinated.
If the reporting form is unavailable, open an issue requesting a private contact
channel without including vulnerability details.

Include the affected image tag and digest or commit, Kubernetes and backing CSI
versions, reproduction steps, expected and observed behavior, and potential
impact. Use disposable test volumes and redact keys, credentials, kubeconfigs,
and workload data. Maintainers will work with the reporter to investigate,
prepare a fix, and coordinate public disclosure.

## Supported versions

CryptBridge CSI is under active development. Security fixes target `master`;
there are currently no separately maintained backport branches. Reports about
any release or development image are welcome. Include the exact version so the
maintainers can determine whether current code is affected.

## Security boundary

CryptBridge encrypts the backing block device. Workloads using an attached
volume, privileged containers, and node administrators can access its decrypted
data. Cluster administrators and the node plugin must be trusted. Protect the
Kubernetes API and encryption Secrets, and preserve the keys and volume metadata
needed for recovery.

See [Keys and data](README.md#keys-and-data) and [Recovery](docs/recovery.md) for
key handling, the encryption boundary, and recovery requirements.
