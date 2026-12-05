#!/bin/sh
# Sign one or more files and write <file>.apostille.json next to each.
#
# Usage: sign.sh FILE...
# Environment (all required except APOSTILLE):
#   APOSTILLE          CLI binary (default: apostille from PATH)
#   AGENT_KEY_FILE     private ML-DSA-65 agent key file
#   ISSUER_KEY_FILE    private ML-DSA-65 local-issuer key file
#   REGISTRATION_FILE  public registration.json made offline by the administrator
#   ISSUER_URI         exact issuer URI; must equal the registration's audience
#
# The administrator key is never needed here. Existing bundles are not
# overwritten: the CLI refuses to replace an output file.
set -eu

APOSTILLE="${APOSTILLE:-apostille}"

fail() {
	printf 'sign.sh: %s\n' "$*" >&2
	exit 1
}

[ "$#" -ge 1 ] || fail "usage: sign.sh FILE..."
command -v "$APOSTILLE" >/dev/null 2>&1 || fail "apostille CLI not found: $APOSTILLE"
for var in AGENT_KEY_FILE ISSUER_KEY_FILE REGISTRATION_FILE ISSUER_URI; do
	eval "value=\${$var:-}"
	[ -n "$value" ] || fail "$var is not set"
done
[ -f "$AGENT_KEY_FILE" ] || fail "agent key file not found"
[ -f "$ISSUER_KEY_FILE" ] || fail "issuer key file not found"
[ -f "$REGISTRATION_FILE" ] || fail "registration file not found: $REGISTRATION_FILE"

umask 077
scratch=$(mktemp -d "${TMPDIR:-/tmp}/apostille-sign.XXXXXX")
trap 'rm -rf "$scratch"' EXIT HUP INT TERM

for artifact in "$@"; do
	[ -f "$artifact" ] || fail "not a regular file: $artifact"
	bundle="$artifact.apostille.json"
	statement="$scratch/statement.json"
	rm -f "$statement"
	"$APOSTILLE" sign --key "$AGENT_KEY_FILE" --file "$artifact" \
		--registration "$REGISTRATION_FILE" --out "$statement" >/dev/null
	"$APOSTILLE" issue --key "$ISSUER_KEY_FILE" --issuer "$ISSUER_URI" \
		--statement "$statement" --registration "$REGISTRATION_FILE" \
		--out "$bundle" >/dev/null
	printf 'signed %s -> %s\n' "$artifact" "$bundle"
done
