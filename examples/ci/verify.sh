#!/bin/sh
# Verify a file against its Apostille bundle, offline, with issuer pins.
#
# Usage: verify.sh ARTIFACT BUNDLE ISSUER_URI ISSUER_KEY_ID
#   ISSUER_URI     exact issuer URI you pinned (from an independent source)
#   ISSUER_KEY_ID sha256:... fingerprint of the issuer key you pinned
# Environment:
#   APOSTILLE      CLI binary (default: apostille from PATH)
#   APOSTILLE_AT   optional RFC3339 evaluation time passed as --at
#   APOSTILLE_REQUIRE_FRESH  set to 1 to exit 5 when the bundle is not valid at
#                  the evaluation time (default: warn on stderr and exit 0)
#
# Exit status is the CLI's: 0 checks passed and pins matched, 2 invalid input or
# bundle (or a bundle that is not Core 0.3), 3 pin mismatch, 4 file does not
# match the signed digest. The CLI's exit 0 does not check freshness; this
# script adds 5 for that, only when APOSTILLE_REQUIRE_FRESH=1.
set -eu

APOSTILLE="${APOSTILLE:-apostille}"

fail() {
	printf 'verify.sh: %s\n' "$*" >&2
	exit 2
}

[ "$#" -eq 4 ] || fail "usage: verify.sh ARTIFACT BUNDLE ISSUER_URI ISSUER_KEY_ID"
artifact=$1
bundle=$2
issuer=$3
key_id=$4
command -v "$APOSTILLE" >/dev/null 2>&1 || fail "apostille CLI not found: $APOSTILLE"
[ -n "$issuer" ] || fail "issuer URI is empty"
[ -n "$key_id" ] || fail "issuer key ID is empty"

umask 077
scratch=$(mktemp -d "${TMPDIR:-/tmp}/apostille-verify.XXXXXX")
trap 'rm -rf "$scratch"' EXIT HUP INT TERM

if [ -n "${APOSTILLE_AT:-}" ]; then
	set -- --at "$APOSTILLE_AT"
else
	set --
fi

rc=0
"$APOSTILLE" verify --offline --accept-protocol 0.3 --require-trusted \
	--bundle "$bundle" --artifact "$artifact" \
	--issuer "$issuer" --key-id "$key_id" "$@" >"$scratch/result.json" || rc=$?

# Top-level members only (two-space indent); the nested statement is skipped.
grep '^  "[a-z_]*": ' "$scratch/result.json" | grep -v '{$' || true

if [ "$rc" -eq 0 ] && ! grep -q '^  "freshness": "valid_at_evaluation_time"' "$scratch/result.json"; then
	if [ "${APOSTILLE_REQUIRE_FRESH:-0}" = "1" ]; then
		printf 'verify.sh: bundle is not valid at the evaluation time (see freshness) and APOSTILLE_REQUIRE_FRESH=1\n' >&2
		exit 5
	fi
	printf 'verify.sh: warning: bundle is not valid at the evaluation time (see freshness); exit status stays 0\n' >&2
fi
exit "$rc"
