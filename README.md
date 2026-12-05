# Apostille by IFF

[English](README.md) · [日本語](README.ja.md) · [繁體中文](README.zh-hant.md) · [简体中文](README.zh-hans.md)

[Website](https://ifandonlyif.io/apostille) · [Downloads and installation](https://ifandonlyif.io/apostille/downloads) · [Alpha release](https://github.com/ifandonlyif-io/iff-apostille/releases/tag/v0.4.0-alpha.1)

Post-quantum origin signatures for files and agent artifacts: portable,
issuer-neutral, verifiable offline. An agent signs a file manifest, an
administrator delegates its key, and an issuer records the checks it performed.
A recipient can verify the resulting bundle locally, without an IFF account or an
Internet connection. You can use the SDK or implement the published specification
and conformance vectors yourself.

## Try it in a minute

```sh
go install github.com/ifandonlyif-io/iff-apostille/cmd/apostille@v0.4.0-alpha.1
git clone https://github.com/ifandonlyif-io/iff-apostille
cd iff-apostille
sh examples/quickstart/run.sh
```

The script creates throwaway keys in a temporary directory, signs a sample file
with ML-DSA-65 (Core 0.3), verifies it offline, then shows that a changed copy
of the file is rejected (exit code 4). It needs Go 1.27 and git; once
installed it makes no network request.

## Pick your path

- **Evaluating post-quantum signatures:**
  [docs/apostille/EVALUATING.md](docs/apostille/EVALUATING.md).
- **Signing releases in CI:** [examples/ci/](examples/ci/README.md).
- **Regulated compute leasing evidence:**
  [examples/compute-leasing/](examples/compute-leasing/README.md).
- **Verifying a bundle you received:** see [Who uses what](#who-uses-what).

## Release status

**Alpha.** Core protocol `0.1`, the Go module release `v0.4.0-alpha.1` and the
SDK package `0.1.0-alpha.1` are different version namespaces. The Go root module
(packages `apostille`, `apostille/client`, `util`) is released as
`v0.4.0-alpha.1`, and the CLI and ZK modules carry the tags
`cmd/apostille/v0.4.0-alpha.1` and `apostille/zkbudget/v0.4.0-alpha.1`. Go 1.27
is required for module consumers. No npm package and no CLI binaries are
published.
Core 0.2 and Core 0.3 are released in `v0.4.0-alpha.1`, which contains Core 0.1,
0.2 and 0.3; see the [roadmap](#roadmap).

This release includes a conformance case file per Core version (215 cases for
0.1, 647 for 0.2, 676 for 0.3), Go/JavaScript differential tests with no
divergence at 0.2 and 0.3, and fuzz tests. The hosted IFF service consumes a
pinned public Go release.

## Who uses what

- **Recipients of a bundle** verify it in the browser verifier served by the
  hosted service or from this repository, or with the local CLI. Neither needs
  an IFF account, a key lookup or a network connection. With a Go toolchain:

  ```sh
  go install github.com/ifandonlyif-io/iff-apostille/cmd/apostille@v0.4.0-alpha.1
  ```

  Add `GOBIN` (or `GOPATH/bin` when unset) to `PATH`. Follow the
  [CLI verification guide](docs/apostille/CLI.md) with your independently chosen
  issuer/key pins; use `--require-trusted` when a trust mismatch must fail.
- **Go developers** import the released module:

  ```sh
  go get github.com/ifandonlyif-io/iff-apostille@v0.4.0-alpha.1
  ```

  API reference: [pkg.go.dev](https://pkg.go.dev/github.com/ifandonlyif-io/iff-apostille@v0.4.0-alpha.1/apostille).
  Integration guide: [docs/apostille/SDK.md](docs/apostille/SDK.md).
- **JavaScript developers** pack the SDK from this checkout (see below); a
  registry release is planned separately.
- **Reviewers and independent implementers** start from the specification,
  schema and conformance cases, and from the tagged source on GitHub.

| Component | Source | What it provides |
| --- | --- | --- |
| Core 0.1 | [spec](docs/apostille/spec/core-0.1.md), [schema](web/apostille-0.1.schema.json), [vectors](testdata/apostille/core-0.1.json), [cases](testdata/apostille/core-0.1-cases.json) | Exact bytes and positive/negative verification cases |
| Core 0.2 | [spec](docs/apostille/spec/core-0.2.md), [schema](web/apostille-0.2.schema.json), [vectors](testdata/apostille/core-0.2.json), [cases](testdata/apostille/core-0.2-cases.json) | Exact identifier grammar and strict Ed25519; released in `v0.3.0-alpha.1` |
| Core 0.3 | [spec](docs/apostille/spec/core-0.3.md), [schema](web/apostille-0.3.schema.json), [vectors](testdata/apostille/core-0.3.json), [cases](testdata/apostille/core-0.3-cases.json) | ML-DSA-65 (FIPS 204) signatures; released in `v0.3.0-alpha.1` |
| Go | [core](apostille/), [API client](apostille/client/) | Offline signing/verification; explicitly invoked hosted calls |
| JavaScript / TypeScript | [SDK](sdk/apostille-js/) | Offline default import and separate `/client` entry |
| Local CLI | [commands](docs/apostille/CLI.md) | Key generation, signing, local issuance and verification |
| Browser verifier | [source](web/), `make verifier` | Four-language local verification; no key lookup, RPC or telemetry |
| ERC-8004 profile | [0.1](docs/apostille/spec/erc8004-binding-0.1.md), [0.3](docs/apostille/spec/erc8004-binding-0.3.md), [0.3 vector](testdata/apostille/erc8004-binding-0.3.json) | Detached issuer-checked historical ownership evidence; 0.3 signs with ML-DSA-65 for Core 0.3 registrations |
| Experimental ZK | [guide](docs/apostille/ZK.md), [module](apostille/zkbudget/) | Local committed-budget predicate, Go/CLI only |

## Try the source

Prerequisites: Go toolchain `go1.27.2` (module language minima are in `go.mod`),
Node.js 22+, npm, Python 3 and make. The initial build downloads public
dependencies; signing and offline verification do not need the network.

```sh
make check
make apostille-build
make verifier
python3 -m http.server 8080 --bind 127.0.0.1 --directory dist/verifier
```

Open `http://127.0.0.1:8080/`. Browser ES modules need an HTTP origin, so `file://`
is unsupported. The page uses only local assets and `connect-src 'none'`.
Import a bundle (Core 0.1, 0.2 or 0.3) and independently obtained issuer/key pins. The browser does not
generate or verify ZK proofs; use the separate CLI/Go module.

Pack the JS SDK without publishing:

```sh
make sdk
mkdir -p dist
npm pack ./sdk/apostille-js --pack-destination ./dist
```

See [SDK examples](sdk/apostille-js/README.md), [Go integration](docs/apostille/SDK.md)
and [release instructions](docs/apostille/RELEASE.md). The CLI and ZK modules
pin the released root module rather than this checkout; a root change reaches
them at the next root tag (see RELEASE.md for the local development workaround).

<a id="roadmap"></a>

## Roadmap

Core 0.2 ([specification](docs/apostille/spec/core-0.2.md),
[schema](web/apostille-0.2.schema.json)) adds an exact identifier grammar, strict
Ed25519 verification and a versioned namespace. Core 0.3
([specification](docs/apostille/spec/core-0.3.md),
[schema](web/apostille-0.3.schema.json)) keeps that grammar and signs with
ML-DSA-65 (FIPS 204). Go and JavaScript reference implementations, vectors and
conformance cases are in this source tree and released in `v0.4.0-alpha.1`; the
browser verifier checks all three versions, and the CLI supports them
(`--protocol 0.1|0.2|0.3`, `keygen --algorithm ml-dsa-65`, `verify
--accept-protocol`). Starting with `v0.4.0-alpha.1` (to be tagged
after merge), new keys are ML-DSA-65 (Core 0.3) by default: `keygen`, the Go
version-less signing helpers, the JavaScript SDK and the browser page sign the
version of the key they hold (Ed25519 keys keep signing Core 0.1, byte for
byte). Ed25519 and Core 0.1 remain supported for existing keys, verification and
explicit choices; Core 0.2 is an explicit option. The hosted service issues
Core 0.1 and 0.3 (never 0.2); see [API.md](docs/apostille/API.md). The
[0.2](docs/apostille/proposals/core-0.2-implementation-plan.md) and
[0.3](docs/apostille/proposals/core-0.3-implementation-plan.md) implementation
plans track their status. An npm release of the JS SDK and prebuilt CLI binaries
are also planned; neither is part of `v0.4.0-alpha.1`.

## What verification means

A valid signature establishes integrity and key possession. Accepting an issuer
requires your own exact issuer/key pin. It does not establish content truth,
complete bot history, organization identity, current non-revocation, payment
safety or legal effect. This project is not a Hague Apostille or government
certification. Hashes can still identify/link records; hashing is not anonymization.
Core 0.3 makes the signatures post-quantum; it does not make the system
quantum-safe. SHA-256 digests still bound attacks that need a collision at NIST
category 2, and trust, privacy and everything else are unchanged (see the
[specification's security level](docs/apostille/spec/core-0.3.md#security-level-receiver-policy-and-versioning)).

ERC-8004 bindings report `issuer_checked` historical observations; current
ownership remains unknown. ZK proves a predicate about the committed input vector,
not that upstream data is complete or truthful. Its single-party development setup
is experimental, has no external audit and is not a production trust ceremony.
Coinbase verification, LEI/vLEI and Cloudflare Wallets remain planned integrations.

The hosted API implementation, tenant database, issuer credentials and production
deployment configuration are outside this source release. The [API contract](docs/apostille/API.md)
documents the client integration surface; it is not a self-hosting package.
These producer records do not feed IFF's x402 monitor, transparency log or reputation.

## Related IFF projects

[iff-x402-transparency](https://github.com/ifandonlyif-io/iff-x402-transparency)
provides the public verification surface for x402 observations, transparency logs
and Service Receipts. [IFF Monitor](https://ifandonlyif.io/monitor) is the hosted
endpoint monitoring service. Apostille signs producer artifacts; the claims and
trust policies of these products remain separate.

## Participate

[Contributing](CONTRIBUTING.md) · [Governance](GOVERNANCE.md) ·
[Security](SECURITY.md) · [Conformance](docs/apostille/CONFORMANCE.md)

MIT for original code/specification/schema/vectors; retain the existing copyright
and [third-party notices](docs/apostille/NOTICES.md). Synthetic fixture keys are
public test material: never deploy or trust them. Source publication does not
prove which binary runs on a hosted server.
