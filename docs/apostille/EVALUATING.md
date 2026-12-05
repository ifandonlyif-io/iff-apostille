# Evaluating Apostille for post-quantum signatures

This page is for an engineer or reviewer deciding whether Apostille fits a
need. It states what exists in the `v0.4.0-alpha.1` source release, what has been
measured, and what is not claimed. Verify the claims against the linked
specification and the code.

## 1. What it is and is not

Apostille is a signature and evidence format for new files and artifacts. An
agent signs the SHA-256 and size of a file, an administrator delegates the agent
key, and an issuer records the checks it performed. A recipient verifies the
resulting bundle locally, without an account or a network connection.

It does not migrate or replace existing X.509 certificates, TLS, code-signing or
other deployed signature systems. It does not change what those systems sign. A
valid signature establishes integrity and key possession. Accepting an issuer
needs your own exact issuer/key pin. It does not establish content truth,
organization identity or current non-revocation (see
[What verification means](../../README.md#what-verification-means)).

## 2. Algorithms and security level

Core 0.3 signs with ML-DSA-65 as specified in NIST FIPS 204. See
[ML-DSA-65 signatures](spec/core-0.3.md#ml-dsa-65-signatures),
[Keys](spec/core-0.3.md#keys) and
[Security level, receiver policy and versioning](spec/core-0.3.md#security-level-receiver-policy-and-versioning).

- ML-DSA-65 is the FIPS 204 parameter set with 1952-byte public keys and
  3309-byte signatures. Forging a Core 0.3 signature on a new message requires
  breaking ML-DSA-65 (NIST category 3).
- Signing is the pure form with an empty context, not HashML-DSA, and uses the
  hedged variant with fresh randomness. The deterministic variant is permitted
  only to generate published test vectors.
- SHA-256 stays in use for payload digests, artifact digests and key IDs.
  Attacks that need a SHA-256 collision remain bounded at NIST category 2. A
  change of digest would need a new version namespace.
- A receiver that requires post-quantum signatures must accept only Core 0.3
  (`--accept-protocol 0.3`). Without that restriction a forged Core 0.1 or 0.2
  artifact can still report a valid artifact integrity.
- The signatures become post-quantum. Trust, privacy and everything else are
  unchanged. In the detached ERC-8004 profile, the wallet owner's consent is
  secp256k1 and is not post-quantum.

## 3. Implementations and assurance

- **Go.** The CLI and the Go packages use the standard library `crypto/mldsa`.
  No third-party ML-DSA code is involved.
- **JavaScript and browser.** The SDK and the browser verifier use a vendored
  copy of `@noble/post-quantum`. It has not been independently audited, and this
  project makes no constant-time signing claim for it.
- **Conformance.** The source tree has a conformance case file per Core version:
  215 cases for Core 0.1, 647 for 0.2 and 676 for 0.3. Go and JavaScript are
  compared in differential tests, with no divergence at 0.2 and 0.3, and the Go
  core has four fuzz targets (`make fuzz`). See [CONFORMANCE.md](CONFORMANCE.md).
- **What is not claimed.** There is no external security audit. There is no FIPS
  140-3 validated-module claim and no CNSA 2.0 claim. There are no hybrid
  (classical plus post-quantum) signatures; a bundle carries one algorithm. There
  is no support SLA or bounty. See [SECURITY.md](../../SECURITY.md).

The release is an alpha. Review upgrades before you adopt them, and keep your own
trust pins.

## 4. Cost of post-quantum signatures

Indicative measurement, one machine, one run of the procedure below. Do not treat
it as a benchmark.

Machine: Apple M4, macOS 27.0.1, arm64, Go 1.27.2, CLI built from this checkout
with `make apostille-build`. Artifact: a 16-byte JSON file. Times are the median
of 300 runs of the whole process, including process start and file I/O, for
`sign` (agent key, registration) and `verify --offline --bundle ... --artifact`.

| | Core 0.1 (Ed25519) | Core 0.3 (ML-DSA-65) |
| --- | --- | --- |
| Public key in a bundle | 32 bytes | 1952 bytes |
| Signature | 64 bytes | 3309 bytes |
| Bundle for the 16-byte file | 5,564 bytes | 36,529 bytes |
| `sign`, median | 9.0 ms | 10.0 ms |
| `verify`, median | 4.3 ms | 7.0 ms |

The bundle grows about 6.6 times because each envelope carries its public key and
signature as base64url text. The times include starting a process, so they say
little about the cost of one signature inside a long-running service. On your
hardware, with large files, or through the Go or JavaScript library the numbers
will differ; measure your own workload.

## 5. Moving from Ed25519 (Core 0.1) to ML-DSA-65 (Core 0.3)

Versions never mix, and old artifacts are never re-signed.

1. **Find.** Run `verify` on what you hold and read the `protocol` member of the
   JSON result. It names the Core version of each bundle.
2. **Issue new under Core 0.3.** Create new ML-DSA-65 keys (`keygen` defaults to
   them) and a new delegation with `delegate`; a Core 0.1 registration cannot be
   reused. Sign new artifacts with the new keys. Existing Core 0.1 and 0.2
   bundles stay verifiable under their own rules indefinitely and are not
   re-signed.
3. **Enforce at receivers.** Verify with `--accept-protocol 0.3` so that Core 0.1
   and 0.2 bundles are refused, and pin an ML-DSA-65 issuer key (`--issuer` and
   `--key-id`, with `--require-trusted`). A receiver that pins only ML-DSA-65
   keys never accepts a Core 0.1 or 0.2 certificate by policy.

A mixed period is normal: accept more than one version with repeated
`--accept-protocol` flags while old and new bundles coexist.

## 6. Validity windows and verifying later

A delegation and a certificate each carry a validity interval. With the CLI a
delegation lasts 24 hours by default (`delegate --days30` makes it 30 days), and
a certificate from the reference issuer lasts at most 24 hours and no longer than
its delegation. The interval says for how long the issuer's statement is offered
as current. It does not un-sign anything.

- After the interval, `verify` still checks every signature and the file digest.
  The result reports `freshness: "expired"`; `valid` and `artifact_matches` are
  unaffected.
- `--require-trusted` on `verify` checks the issuer URI and key ID pins only. It
  does not fail an expired bundle. If you need a certificate that is valid now,
  read `freshness` yourself; the [CI helper](../../examples/ci/README.md) has a
  switch for it.
- `--at` evaluates freshness at a time you choose. You supply that time, and the
  times inside a bundle are claimed by the signer and the issuer. Neither is an
  independent timestamp.
- Offline verification cannot show a revocation made after the bundle was
  created.

A bundle kept for years therefore verifies as: signatures valid, issuer accepted
by your pin, freshness expired. Whether that is acceptable is the receiver's
policy.

## 7. Running without IFF

Local signing and verification need no IFF account and no network. You create the
administrator, agent and local-issuer keys yourself, with `keygen`. A local
issuer reports `self_asserted_local`: holding an issuer key does not make it an
IFF key or give third-party trust. The receiver decides which issuer URIs and key
IDs to accept. The hosted service is optional and separate; this repository
contains clients and tools, not the hosted server.

## 8. Context

As of 5 December 2026:

- U.S. Executive Order 14412, published in the Federal Register on 25 June 2026,
  directs federal agencies to move high value assets and high impact systems to
  post-quantum cryptography for key establishment by 31 December 2030 and for
  digital signatures by 31 December 2031:
  <https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks>
- On 2 December 2026 nine large technology companies published a joint statement
  supporting U.S. government guidance to move to the NIST post-quantum standards
  as soon as possible:
  <https://www.anthropic.com/news/joint-statement-post-quantum-cryptography>

This project is not affiliated with or endorsed by any of those parties. Those
documents set no deadline for other organizations. Nothing here is compliance
advice.

## 9. Try it

- [Quickstart](../../examples/quickstart/README.md): sign a file and verify it
  offline in a minute.
- [Signing releases in CI](../../examples/ci/README.md): helper scripts and
  GitHub Actions examples.
- [Regulated compute leasing](../../examples/compute-leasing/README.md): a
  three-party evidence example.
