#!/bin/sh
# Local test of sign.sh and verify.sh with throwaway keys. Needs no network.
#
# Usage: sh examples/ci/roundtrip.sh
#   APOSTILLE  CLI binary (default: apostille from PATH)
#
# Exit status: 0 when every expectation held, 1 otherwise.
set -eu

APOSTILLE="${APOSTILLE:-apostille}"
ISSUER_URI="https://ci.example/apostille"
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

command -v "$APOSTILLE" >/dev/null 2>&1 || fail "apostille CLI not found: $APOSTILLE (set APOSTILLE=)"
case "$APOSTILLE" in
*/*)
	case "$APOSTILLE" in
	/*) ;;
	*) APOSTILLE="$PWD/$APOSTILLE" ;;
	esac
	;;
esac
export APOSTILLE

umask 077
tmp=${TMPDIR:-/tmp}
work=$(mktemp -d "${tmp%/}/apostille-ci-roundtrip.XXXXXX")
cd "$work"
mkdir -m 0700 keys

# Offline (administrator): keys and the public registration.
for role in administrator agent local-issuer; do
	"$APOSTILLE" keygen --out "keys/$role.json" --role "$role" >/dev/null
done
"$APOSTILLE" delegate --admin-key keys/administrator.json --agent-key keys/agent.json \
	--audience "$ISSUER_URI" --days30 --out registration.json >/dev/null
key_id=$(sed -n 's/.*"key_id": *"\([^"]*\)".*/\1/p' keys/local-issuer.json | head -n 1)
[ -n "$key_id" ] || fail "no key_id in the issuer key file"

# CI (sign.sh): needs the agent key, issuer key and the public registration only.
mkdir dist
printf 'first release file\n' >dist/one.txt
printf 'second release file\n' >dist/two.txt
AGENT_KEY_FILE=keys/agent.json ISSUER_KEY_FILE=keys/local-issuer.json \
	REGISTRATION_FILE=registration.json ISSUER_URI="$ISSUER_URI" \
	sh "$here/sign.sh" dist/one.txt dist/two.txt
[ -f dist/one.txt.apostille.json ] || fail "bundle for one.txt missing"
[ -f dist/two.txt.apostille.json ] || fail "bundle for two.txt missing"

# Consumer (verify.sh).
check() {
	expected=$1
	shift
	rc=0
	sh "$here/verify.sh" "$@" >verify.out 2>verify.err || rc=$?
	if [ "$rc" -ne "$expected" ]; then
		cat verify.out verify.err >&2
		fail "verify.sh $* exited $rc, expected $expected"
	fi
	printf 'ok: exit %s as expected\n' "$rc"
}

printf '\n== verify both files with the right pins (exit 0)\n'
check 0 dist/one.txt dist/one.txt.apostille.json "$ISSUER_URI" "$key_id"
check 0 dist/two.txt dist/two.txt.apostille.json "$ISSUER_URI" "$key_id"

printf '\n== wrong issuer key pin (exit 3)\n'
check 3 dist/one.txt dist/one.txt.apostille.json "$ISSUER_URI" \
	"sha256:0000000000000000000000000000000000000000000000000000000000000000"

printf '\n== changed file (exit 4)\n'
printf 'x' >>dist/one.txt
check 4 dist/one.txt dist/one.txt.apostille.json "$ISSUER_URI" "$key_id"

printf '\n== bundle of another file (exit 4)\n'
check 4 dist/two.txt dist/one.txt.apostille.json "$ISSUER_URI" "$key_id"

printf '\n== evaluated after expiry: warning and exit 0, or exit 5 when freshness is required\n'
APOSTILLE_AT=2099-01-01T00:00:00Z
export APOSTILLE_AT
check 0 dist/two.txt dist/two.txt.apostille.json "$ISSUER_URI" "$key_id"
grep -q 'not valid at the evaluation time' verify.err || fail "no freshness warning after expiry"
APOSTILLE_REQUIRE_FRESH=1
export APOSTILLE_REQUIRE_FRESH
check 5 dist/two.txt dist/two.txt.apostille.json "$ISSUER_URI" "$key_id"
unset APOSTILLE_AT APOSTILLE_REQUIRE_FRESH

printf '\nround trip passed; output directory: %s\n' "$work"
