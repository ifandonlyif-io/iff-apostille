# Quickstart: sign a file and verify it offline

`run.sh` signs a file with ML-DSA-65 (Core 0.3), verifies the result with
issuer pins, then shows that a changed copy of the file is rejected. It uses
only local files and makes no network request.

Prerequisites: the `apostille` CLI on `PATH` (or `APOSTILLE=/path/to/apostille`)
and a POSIX shell. No `jq` or Python is needed.

```sh
go install github.com/ifandonlyif-io/iff-apostille/cmd/apostille@v0.4.0-alpha.1
git clone https://github.com/ifandonlyif-io/iff-apostille
cd iff-apostille
sh examples/quickstart/run.sh            # signs a small sample JSON file
sh examples/quickstart/run.sh my-file    # or any file you choose
```

From a checkout, `make apostille-build` writes `bin/apostille`; then run
`APOSTILLE=bin/apostille sh examples/quickstart/run.sh`.

The script works in a fresh temporary directory, never inside the repository.
It keeps the three private keys in a `0700` subdirectory and prints that
directory at the end. The keys are throwaway: delete the directory when you are
done. The script exits non-zero if any expectation below fails.

## The seven commands

The script prints each command before it runs it.

| # | Command | What it does |
| --- | --- | --- |
| 1-3 | `keygen --out KEY --role administrator\|agent\|local-issuer` | Creates three separate ML-DSA-65 keys (the default algorithm). |
| 4 | `delegate --admin-key --agent-key --audience URI --out registration.json` | The administrator delegates the agent key and the agent proves possession of it. The audience is the exact issuer URI. |
| 5 | `sign --key AGENT --file FILE --registration registration.json --out statement.json` | The agent signs the SHA-256 and size of the file. The file itself is not copied into the statement. |
| 6 | `issue --key ISSUER --issuer URI --statement --registration --out bundle.json` | The local issuer records its checks and produces the bundle. |
| 7 | `verify --offline --bundle bundle.json --artifact FILE --accept-protocol 0.3 --issuer URI --key-id sha256:... --require-trusted` | Verifies the bundle, compares the file and applies the issuer/key pin. |

## Reading the result

`verify` prints one JSON object. Three members matter first:

- `valid: true` means the signatures and binding checks passed. It says nothing
  about whether you should trust the issuer.
- `trusted: true` means the issuer URI and issuer key ID in the bundle equal the
  pins you passed. Without pins `trusted` is `false`.
- `artifact_matches` compares the file you supplied with the signed SHA-256 and
  size. It is present only when you pass `--artifact`.

The other members state what was not established, for example
`content_truth: "not_established"`, `organization_binding: "unproven"` and
`authorization_policy: "current_revocation_unknown"`.

| Exit code | Meaning |
| --- | --- |
| 0 | Cryptographic and binding checks passed. Inspect `trusted`; with `--require-trusted` a mismatch would not exit 0. |
| 2 | Invalid command, input, signature or bundle. Also a Core 0.3 bundle checked with `--accept-protocol 0.1`, and `--require-trusted` without both pins. |
| 3 | `--require-trusted` was set and the issuer/key pin did not match. |
| 4 | The supplied file does not match the signed digest and size. |

## What the demo does not show

In this demo the issuer URI and key ID are read from a key file on the same
machine, so the pin proves nothing about who you are talking to. It only shows
the mechanics. Real trust needs the issuer URI and key fingerprint from a source
independent of the bundle, such as the issuer's published documentation checked
through a channel you already trust. A valid signature establishes integrity and
key possession, not content truth, organization identity or current
non-revocation.

Next steps: [CLI reference](../../docs/apostille/CLI.md),
[signing releases in CI](../ci/README.md),
[a three-party example](../compute-leasing/README.md) and
[evaluating Apostille](../../docs/apostille/EVALUATING.md).
