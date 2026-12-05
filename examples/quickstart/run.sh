#!/bin/sh
# Apostille quickstart: sign a file with ML-DSA-65 (Core 0.3) and verify it
# offline, using only local files. Throwaway keys, no network.
#
# Usage: sh examples/quickstart/run.sh [FILE]
#   APOSTILLE  path of the CLI binary (default: apostille from PATH)
#   FILE       file to sign (default: a small sample JSON document)
#
# Exit status: 0 when every expectation held, 1 otherwise.
set -eu

APOSTILLE="${APOSTILLE:-apostille}"
ISSUER="https://issuer.example/apostille"

fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

if ! command -v "$APOSTILLE" >/dev/null 2>&1; then
	printf 'apostille CLI not found (looked for: %s).\n' "$APOSTILLE" >&2
	printf 'Install it with a Go 1.27 toolchain:\n' >&2
	printf '  go install github.com/ifandonlyif-io/iff-apostille/cmd/apostille@v0.4.0-alpha.1\n' >&2
	printf 'then put GOBIN (or GOPATH/bin) on PATH, or set APOSTILLE=/path/to/apostille.\n' >&2
	exit 1
fi
# The script changes directory below, so make a relative binary path absolute.
case "$APOSTILLE" in
*/*)
	case "$APOSTILLE" in
	/*) ;;
	*) APOSTILLE="$PWD/$APOSTILLE" ;;
	esac
	;;
esac

# Echo a command (to the terminal, even when the command's own output is
# redirected), then run it.
exec 3>&1
step() {
	printf '\n$ apostille' >&3
	for arg in "$@"; do
		printf ' %s' "$arg" >&3
	done
	printf '\n' >&3
	"$APOSTILLE" "$@"
}

# Print the value of a top-level string/boolean member of a JSON result.
field() {
	sed -n "s/^  \"$1\": *\"\{0,1\}\([^\",]*\)\"\{0,1\},\{0,1\}\$/\1/p" "$2" | head -n 1
}

# The key ID stored in a private key file.
key_id_of() {
	sed -n 's/.*"key_id": *"\([^"]*\)".*/\1/p' "$1" | head -n 1
}

# Resolve the optional input file before changing directory.
artifact=
if [ "$#" -ge 1 ]; then
	[ -f "$1" ] || fail "not a regular file: $1"
	case "$1" in
	/*) artifact=$1 ;;
	*) artifact="$PWD/$1" ;;
	esac
fi

umask 077
tmp=${TMPDIR:-/tmp}
work=$(mktemp -d "${tmp%/}/apostille-quickstart.XXXXXX")
cd "$work"
mkdir -m 0700 keys

if [ -z "$artifact" ]; then
	artifact="$work/sample.json"
	printf '{"example":"apostille quickstart"}\n' >"$artifact"
fi

printf 'Working directory: %s\n' "$work"
printf 'Keys are throwaway and stay in %s/keys (mode 0700).\n' "$work"

# 1-3. Three separate keys. keygen prints public data only; keep it quiet.
for role in administrator agent local-issuer; do
	step keygen --out "keys/$role.json" --role "$role" >"keygen-$role.out"
	printf 'created %s key %s\n' "$role" "$(key_id_of "keys/$role.json")"
done

# 4. The administrator delegates the agent key to this issuer URI.
step delegate --admin-key keys/administrator.json --agent-key keys/agent.json \
	--audience "$ISSUER" --out registration.json

# 5. The agent signs the file's SHA-256 and size.
step sign --key keys/agent.json --file "$artifact" \
	--registration registration.json --out statement.json

# 6. The local issuer records the checks it performed.
step issue --key keys/local-issuer.json --issuer "$ISSUER" \
	--statement statement.json --registration registration.json --out bundle.json

# 7. Verify offline with an issuer URI and issuer key ID pin.
# DEMO ONLY: the pin is read from the key file on this machine. A real
# receiver obtains the issuer URI and key fingerprint from an independent source.
pin_key_id=$(key_id_of keys/local-issuer.json)
[ -n "$pin_key_id" ] || fail "no key_id in the issuer key file"

rc=0
step verify --offline --bundle bundle.json --artifact "$artifact" \
	--accept-protocol 0.3 --issuer "$ISSUER" --key-id "$pin_key_id" \
	--require-trusted >verify.json || rc=$?
grep '^  "[a-z_]*": ' verify.json | grep -v '{$' || true
[ "$rc" -eq 0 ] || fail "verify exited $rc, expected 0"

protocol=$(field protocol verify.json)
valid=$(field valid verify.json)
trusted=$(field trusted verify.json)
matches=$(field artifact_matches verify.json)
[ "$valid" = "true" ] || fail "valid is '$valid', expected true"
[ "$trusted" = "true" ] || fail "trusted is '$trusted', expected true"
[ "$matches" = "true" ] || fail "artifact_matches is '$matches', expected true"

# Tamper with a copy of the file: verification must now exit 4.
tampered="tampered-$(basename "$artifact")"
cp "$artifact" "$tampered"
printf 'x' >>"$tampered"

printf '\nNow verify a tampered copy of the file (exit code 4 expected).\n'
rc=0
step verify --offline --bundle bundle.json --artifact "$tampered" \
	--accept-protocol 0.3 --issuer "$ISSUER" --key-id "$pin_key_id" \
	--require-trusted >verify-tampered.json 2>verify-tampered.err || rc=$?
cat verify-tampered.err
[ "$rc" -eq 4 ] || fail "tampered verify exited $rc, expected 4"
[ "$(field artifact_matches verify-tampered.json)" = "false" ] ||
	fail "tampered verify did not report artifact_matches false"

size=$(wc -c <bundle.json | tr -d ' ')
printf '\nSummary\n'
printf 'protocol: %s\n' "$protocol"
printf 'valid: %s  trusted: %s  artifact_matches: %s\n' "$valid" "$trusted" "$matches"
printf 'bundle size: %s bytes\n' "$size"
printf 'tampered copy: exit 4, artifact_matches false\n'
printf 'output directory: %s\n' "$work"
