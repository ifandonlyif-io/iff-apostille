#!/bin/sh
# Regulated compute leasing: a three-party evidence example.
#
# Two signing parties (renter, provider) each have their own administrator,
# agent and local-issuer keys and their own issuer URI. A third party, the
# auditor, holds no keys: it has a pins file and verifies four bundles offline.
# All keys are throwaway; nothing here uses the network.
#
# Usage: sh examples/compute-leasing/run.sh
#   APOSTILLE  path of the CLI binary (default: apostille from PATH)
#
# Exit status: 0 when every expectation held, 1 otherwise.
set -eu

APOSTILLE="${APOSTILLE:-apostille}"
RENTER_URI="https://renter.example/apostille"
PROVIDER_URI="https://provider.example/apostille"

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
case "$APOSTILLE" in
*/*)
	case "$APOSTILLE" in
	/*) ;;
	*) APOSTILLE="$PWD/$APOSTILLE" ;;
	esac
	;;
esac

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
templates="$here/templates"
[ -d "$templates" ] || fail "templates directory not found: $templates"

exec 3>&1
# Echo a command (to the terminal), then run it; its stdout is discarded.
quiet() {
	printf '$ apostille' >&3
	for arg in "$@"; do
		printf ' %s' "$arg" >&3
	done
	printf '\n' >&3
	"$APOSTILLE" "$@" >/dev/null
}

sha256_of() {
	if command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d ' ' -f 1
	else
		sha256sum "$1" | cut -d ' ' -f 1
	fi
}

key_id_of() {
	sed -n 's/.*"key_id": *"\([^"]*\)".*/\1/p' "$1" | head -n 1
}

# Value of a string member in a one-member-per-line JSON document.
json_string() {
	sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p" "$2" | head -n 1
}

umask 077
tmp=${TMPDIR:-/tmp}
work=$(mktemp -d "${tmp%/}/apostille-compute-leasing.XXXXXX")
cd "$work"
mkdir -m 0700 keys
mkdir signers auditor

printf 'Working directory: %s\n' "$work"
printf 'All keys are throwaway and stay under %s/keys (mode 0700).\n' "$work"

# setup_party NAME URI: three keys and one delegation for one signing party.
setup_party() {
	party=$1
	uri=$2
	printf '\n== %s: three keys and a delegation to %s\n' "$party" "$uri"
	for role in administrator agent local-issuer; do
		quiet keygen --out "keys/$party-$role.json" --role "$role"
	done
	quiet delegate --admin-key "keys/$party-administrator.json" \
		--agent-key "keys/$party-agent.json" --audience "$uri" \
		--out "signers/$party-registration.json"
}

# sign_as PARTY URI FILE: write FILE.apostille.json (agent signs, local issuer issues).
sign_as() {
	party=$1
	uri=$2
	file=$3
	quiet sign --key "keys/$party-agent.json" --file "$file" \
		--registration "signers/$party-registration.json" --out "signers/$party-statement.json"
	quiet issue --key "keys/$party-local-issuer.json" --issuer "$uri" \
		--statement "signers/$party-statement.json" \
		--registration "signers/$party-registration.json" --out "$file.apostille.json"
	rm -f "signers/$party-statement.json"
}

setup_party renter "$RENTER_URI"
setup_party provider "$PROVIDER_URI"

# The auditor's pins file. DEMO ONLY: the values are read from key files on this
# machine. A real auditor obtains each party's issuer URI and key fingerprint
# from a source independent of the bundles.
{
	printf 'renter %s %s\n' "$RENTER_URI" "$(key_id_of keys/renter-local-issuer.json)"
	printf 'provider %s %s\n' "$PROVIDER_URI" "$(key_id_of keys/provider-local-issuer.json)"
} >auditor/pins.txt

printf '\n== renter signs the workload manifest\n'
mkdir files
cp "$templates/workload-manifest.json" files/workload-manifest.json
sign_as renter "$RENTER_URI" files/workload-manifest.json
manifest_sha=$(sha256_of files/workload-manifest.json)

printf '\n== provider signs the authorization, the output and the job record\n'
sed "s/REPLACE_WITH_MANIFEST_SHA256/$manifest_sha/" \
	"$templates/authorization.json" >files/authorization.json
sign_as provider "$PROVIDER_URI" files/authorization.json
authorization_sha=$(sha256_of files/authorization.json)

printf 'sample output of the job\nresult: 42\n' >files/output.txt
sign_as provider "$PROVIDER_URI" files/output.txt
output_sha=$(sha256_of files/output.txt)

sed -e "s/REPLACE_WITH_MANIFEST_SHA256/$manifest_sha/" \
	-e "s/REPLACE_WITH_AUTHORIZATION_SHA256/$authorization_sha/" \
	-e "s/REPLACE_WITH_OUTPUT_SHA256/$output_sha/" \
	"$templates/job-record.json" >files/job-record.json
sign_as provider "$PROVIDER_URI" files/job-record.json

# Hand over files and bundles. The auditor directory holds no key files.
cp files/* auditor/
cd auditor
printf '\n== auditor works in %s: pins.txt, files and bundles, no key files\n' "$PWD"

failures=0
pass() { printf 'PASS  %s\n' "$*"; }
miss() {
	printf 'FAIL  %s\n' "$*"
	failures=$((failures + 1))
}

# verify_file FILE PARTY EXPECTED_EXIT: verify FILE's bundle against PARTY's pins.
verify_file() {
	file=$1
	party=$2
	expected=$3
	line=$(grep "^$party " pins.txt) || fail "no pin for $party"
	uri=$(printf '%s' "$line" | cut -d ' ' -f 2)
	kid=$(printf '%s' "$line" | cut -d ' ' -f 3)
	rc=0
	"$APOSTILLE" verify --offline --bundle "$file.apostille.json" --artifact "$file" \
		--accept-protocol 0.3 --issuer "$uri" --key-id "$kid" --require-trusted \
		>verify.out 2>verify.err || rc=$?
	if [ "$rc" -eq "$expected" ]; then
		return 0
	fi
	return 1
}

printf '\n== auditor: verify four bundles offline against the pins (exit 0 expected)\n'
for entry in workload-manifest.json:renter authorization.json:provider \
	output.txt:provider job-record.json:provider; do
	file=${entry%%:*}
	party=${entry##*:}
	if verify_file "$file" "$party" 0; then
		pass "$file signed under the $party pin ($(json_string issuer verify.out))"
	else
		miss "$file did not verify under the $party pin"
	fi
done

printf '\n== auditor: do the digests in the signed documents equal the actual files?\n'
check_digest() {
	label=$1
	listed=$2
	actual=$3
	if [ -n "$listed" ] && [ "$listed" = "$actual" ]; then
		pass "$label"
	else
		miss "$label (listed '$listed', actual '$actual')"
	fi
}
check_digest "authorization.json lists the manifest SHA-256" \
	"$(json_string manifest_sha256 authorization.json)" "$(sha256_of workload-manifest.json)"
check_digest "job-record.json lists the manifest SHA-256" \
	"$(json_string manifest_sha256 job-record.json)" "$(sha256_of workload-manifest.json)"
check_digest "job-record.json lists the authorization SHA-256" \
	"$(json_string authorization_sha256 job-record.json)" "$(sha256_of authorization.json)"
check_digest "job-record.json lists the output SHA-256" \
	"$(json_string output_sha256 job-record.json)" "$(sha256_of output.txt)"

printf '\n== expected failures\n'
# A provider bundle checked against the renter's pin must not be accepted.
if verify_file output.txt renter 3; then
	pass "output.txt under the renter pin: exit 3, wrong issuer"
else
	miss "output.txt under the renter pin did not exit 3"
fi
# Changed output: the bundle no longer matches, and so does the job record.
cp output.txt output.txt.original
printf 'result: 43\n' >output.txt
if verify_file output.txt provider 4; then
	pass "changed output.txt: exit 4, artifact does not match the signed digest"
else
	miss "changed output.txt did not exit 4"
fi
if [ "$(json_string output_sha256 job-record.json)" != "$(sha256_of output.txt)" ]; then
	pass "changed output.txt: the digest listed in job-record.json no longer matches the file"
else
	miss "changed output.txt unexpectedly still matches job-record.json"
fi
mv output.txt.original output.txt

printf '\n'
if [ "$failures" -ne 0 ]; then
	printf '%s expectation(s) failed. Output directory: %s\n' "$failures" "$work"
	exit 1
fi
printf 'All checks passed. Output directory: %s\n' "$work"
