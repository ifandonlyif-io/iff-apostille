# Signing releases in CI

Two shell helpers and two GitHub Actions workflow examples. The helpers hold all
the logic, so you can test them on your own machine before any pipeline runs.

| File | Purpose |
| --- | --- |
| `sign.sh` | Signs files with the agent key and a local issuer key; writes `<file>.apostille.json` next to each. |
| `verify.sh` | Verifies a file and its bundle offline with `--accept-protocol 0.3 --require-trusted` and your issuer pins; exits with the CLI's code. |
| `roundtrip.sh` | Local test: throwaway keys, `sign.sh`, then `verify.sh` for the pass, wrong-pin and changed-file cases. |
| `sign-release.yml` | Workflow example: build, sign, upload files and bundles. |
| `verify-before-use.yml` | Workflow example: download a file and bundle, verify against pinned issuer values. |

The workflow files live here as examples. They are not run by this repository's
CI and are not in `.github/workflows/`. Copy them into your own repository.

Try the helpers locally (needs the `apostille` CLI, see the
[quickstart](../quickstart/README.md)):

```sh
APOSTILLE=bin/apostille sh examples/ci/roundtrip.sh
```

## Setup

1. **Create the keys and the registration offline.** On a machine you control,
   run `keygen` for an administrator key, an agent key and a local-issuer key,
   then `delegate --admin-key ... --agent-key ... --audience <issuer URI>
   --out registration.json` (see the [CLI guide](../../docs/apostille/CLI.md)).
   The audience is the exact issuer URI that `sign.sh` will later pass as
   `ISSUER_URI`; a different URI is refused at issuance.
2. **Commit only the public registration**, for example as
   `.apostille/registration.json`, together with `sign.sh` and `verify.sh`.
3. **Store the two private key files as secrets**: `APOSTILLE_AGENT_KEY` and
   `APOSTILLE_ISSUER_KEY`, each holding the whole key file JSON. The workflow
   writes them with `umask 077` into a `0700` directory under `$RUNNER_TEMP`,
   removes that directory when the step ends and again in a final cleanup step,
   and never prints them.
4. **Set repository variables**: `APOSTILLE_ISSUER_URI` for the signing side and,
   for consumers, `APOSTILLE_ISSUER_URI` and `APOSTILLE_ISSUER_KEY_ID`
   (`sha256:...`). Take the consumer values from the issuer by a route that does
   not depend on the bundle you are checking; the demo values printed by the
   quickstart are not such a route.
5. **Pin the actions to commit SHAs** and keep the CLI version pinned
   (`APOSTILLE_CLI_VERSION`). The workflows install Go 1.27.x with
   `actions/setup-go` and run `go install` for the pinned CLI, which is compiled
   locally. No binary is downloaded.

## Exit codes of `verify.sh`

| Exit code | Meaning |
| --- | --- |
| 0 | Checks passed and the issuer URI and key ID match your pins. |
| 2 | Invalid input, signature or bundle; also a bundle that is not Core 0.3, or a missing argument. |
| 3 | The issuer URI or issuer key ID does not match your pins. |
| 4 | The file does not match the digest and size the bundle signs. |
| 5 | Only with `APOSTILLE_REQUIRE_FRESH=1`: the bundle is not valid at the evaluation time. |

Exit code 0 does not mean the bundle is still within its validity period. The
JSON result has a `freshness` member (`valid_at_evaluation_time`, `expired` or
`not_yet_valid`), and `verify.sh` prints a warning to stderr when it is not
`valid_at_evaluation_time`. This was checked by running the CLI with `--at`
after the expiry: the result reported `freshness: "expired"` and still exited 0.
A certificate from the reference issuer lasts at most 24 hours, so a release
verified a day later normally reports `expired` while its signatures still
verify. Set `APOSTILLE_REQUIRE_FRESH=1` only where a currently valid certificate
is your policy; `verify.sh` then exits 5 instead of warning.
Set `APOSTILLE_AT` to an RFC3339 time to evaluate at a time you choose; that
choice is your policy, and a time claimed by the signer is not independent
evidence of when something happened.

## Things to decide before you use this

**The administrator key stays out of CI.** The administrator key authorizes new
agents. Create the registration offline and commit only the public result. A
pipeline that holds the administrator key can delegate to any agent key it likes.

**One pipeline holding both keys adds no independent check.** `sign.sh` needs the
agent key and the issuer key. If both live in the same pipeline, anyone who
controls that pipeline can produce a bundle that verifies, and the issuer
signature records no check that the pipeline itself did not make. A separate job
or environment with required reviewers for the issuer step, or an issuer
operated by a different party, gives the issuer a meaning of its own.

**Registrations carry an audience and an expiry.** Both are inside the signed
delegation. `delegate` prints `expires_at`; the default lifetime is 24 hours and
`--days30` makes it 30 days. In a run of this example, the certificate in the
bundle carried the same `expires_at` as the registration, and evaluating the
bundle after that time gave `freshness: "expired"`. The CLI guide does not
describe a renewal command. What was verified is that running `delegate` again
creates a new registration, with the same agent key and, if you pass the old
UUID in `--agent-id`, the same agent ID; `delegate` refuses to overwrite an
existing `--out` file. To renew, repeat step 1 offline, commit the new
`registration.json`, and sign again. Bundles already issued keep the expiry they
were signed with and are not changed by a renewal.

## What this does not do

It does not make the artifact true, safe or approved. A valid, pinned bundle
means the holder of the agent key, delegated by the administrator key, signed
those exact bytes and your pinned issuer key vouched for it. A compromised
pipeline can sign false content, and a compromised issuer key can falsely
describe checks.
