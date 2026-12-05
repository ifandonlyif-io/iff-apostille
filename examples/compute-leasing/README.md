# Regulated compute leasing: a three-party evidence example

An example of who signed which bytes under which delegation when one party
leases compute to another and a third party later checks the paperwork. It uses
Core 0.3 (ML-DSA-65) signatures that verify offline. The names, URIs and values
are illustrations.

```sh
APOSTILLE=bin/apostille sh examples/compute-leasing/run.sh
```

Needs the `apostille` CLI (see the [quickstart](../quickstart/README.md)) and a
POSIX shell. `run.sh` works in a fresh temporary directory, uses throwaway keys,
makes no network request and exits non-zero if any expectation fails.

## Roles

| Party | Holds | Signs |
| --- | --- | --- |
| Renter (`https://renter.example/apostille`) | Its own administrator, agent and local-issuer keys | The workload manifest |
| Provider (`https://provider.example/apostille`) | Its own administrator, agent and local-issuer keys | The access authorization, the output file and the job record |
| Auditor | No keys. A pins file with one issuer URI and issuer key ID per party | Nothing. It verifies. |

Each signing party delegates its own agent key with its own administrator key
and issues with its own local issuer key. The two parties share no key.

## What each signature covers

Each bundle covers the SHA-256 and size of exactly one file, plus the delegation
under which the agent signed and the issuer's recorded checks.

| File | Signed by | Content |
| --- | --- | --- |
| `workload-manifest.json` | Renter | Job ID, container image digest, command, dataset digest, requested accelerator-hours. |
| `authorization.json` | Provider | The manifest's SHA-256, a quota and a validity window. |
| `output.txt` | Provider | A sample output file. |
| `job-record.json` | Provider | SHA-256 of the manifest, the authorization and the output, plus claimed start and end times. |

The auditor does two kinds of check, and prints a pass or fail line for each:

1. **Signature and pin.** Each of the four bundles verifies offline with
   `--require-trusted --accept-protocol 0.3 --artifact` against the pins file.
   The files and the pins file are all the auditor needs.
2. **Digest links.** The SHA-256 values written inside the signed documents are
   compared with the actual files. This is what ties the job record to the
   manifest, the authorization and the output. It is a plain digest comparison
   by the script, outside the Apostille bundle format.

Then two expected failures: a provider bundle checked against the renter's pin
exits 3, and a changed output file exits 4 and no longer matches the digest in
the job record.

In the demo the auditor's pins are read from key files on the same machine, so
they show the mechanics only. A real auditor obtains each party's issuer URI and
key fingerprint from a source independent of the bundles.

## Adapting the templates

`templates/` holds three small JSON documents. The `REPLACE_WITH_...` values are
filled by `run.sh` with real SHA-256 values; do the same with `shasum -a 256` or
`sha256sum` in your own process. Change the fields to what your process records,
sign each file with `sign` and `issue` as in the [CLI guide](../../docs/apostille/CLI.md),
and keep the documents small and stable: the bundle commits to the exact bytes.
Do not edit a signed file afterwards, not even whitespace.

The templates are illustrations. They are not part of the Apostille Core
specification, and nothing in Apostille interprets their fields.

## Boundary

The example shows who signed which bytes under which delegation, verifiable
offline with ML-DSA-65. It does not show that the workload ran as declared, where
the hardware is or what it is, or that any policy was followed. It does not
provide independent time: the start and end times in the job record are claimed
by the signer, and the bundle's own times are claimed by the issuer.

Hardware attestation, site audits, independent timestamping and organization
identity are separate mechanisms, and this project does not provide them. A valid
signature means integrity and key possession for the signed bytes, nothing more.
Nothing here is a legal or regulatory compliance determination, including for
export controls.
