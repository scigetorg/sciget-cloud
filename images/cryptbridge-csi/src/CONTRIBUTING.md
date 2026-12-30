# Contributing

Contributions to CryptBridge CSI are welcome, including bug reports, design
discussions, documentation, tests, and code. See [Maintainers](MAINTAINERS.md)
for project ownership and responsibilities.

## Discuss and propose changes

For substantial changes, open an issue first to discuss the problem, intended
behavior, and compatibility with existing volumes. Include the driver version,
Kubernetes version, backing CSI driver, and reproduction steps when reporting a
bug. Remove keys, credentials, and private workload data from logs and examples.
Report vulnerabilities privately using [Security](SECURITY.md).

Fork the repository, create a focused branch, and open a pull request against
`master`. Explain the problem, resulting behavior, and validation performed.
Call out changes to on-disk data, the CryptVolume schema, chart permissions,
topology, or recovery behavior. Maintainers review and merge contributions.

## Develop and test

Use the Go version in [go.mod](go.mod) and install Helm. From the repository root:

```sh
make test lint build chart
```

These checks run the race-enabled Go tests, vet, formatting checks, Helm lint,
and build the binary and chart. CI also builds the Docker image and checks its
version command. For image changes, run:

```sh
make image VERSION=dev-local
docker run --rm docker.io/webberhuang/cryptbridge-csi:dev-local version
```

Add regression coverage for behavior changes. Storage lifecycle changes should
also be validated in a disposable cluster with a compatible backing driver;
see [Build and test](README.md#build-and-test) for integration, topology, and
privileged device tests. State which checks ran and which were not available.

Follow [the implementation rules](AGENTS.md). Reuse suitable helpers, use concise
names, keep functions focused and at most 150 lines when practical, and prefer
guard clauses over nested control flow. Preserve device identity, initialization,
and attachment ownership checks. Never log keys or full CSI request bodies.
The [implementation guide](docs/implementation/README.md) explains these flows.

## License and sign-off

Contributions use the project's [Apache License 2.0](LICENSE). Sign off each
commit to certify the [Developer Certificate of Origin](https://developercertificate.org/):

```sh
git commit -s
```

This adds a `Signed-off-by: Your Name <you@example.com>` trailer using your Git
identity. Use your own identity and retain existing authorship and sign-offs
when building on another contributor's work.
