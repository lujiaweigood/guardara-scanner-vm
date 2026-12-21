#!/bin/bash
# Tests for scanner/setup.sh and the update.sh it writes. No cloud and no Guardara AI: fake curl,
# systemctl and guardara-node, under a throwaway root (GUARDARA_ROOT).
#
#   tests/setup_test.sh
#
# Each check is a string that `check` evals, so its $variables are meant to expand there.
# shellcheck disable=SC2016,SC2034
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
# tests/check_templates.py runs them again on the AWS template's copy (setup.sh without comments).
SETUP="${GUARDARA_SETUP_SCRIPT:-$HERE/../scanner/setup.sh}"
CODE=gsv_TESTtestTESTtestTESTtestTESTtest
CODE2=gsv_NEWcodeNEWcodeNEWcodeNEWcode0000
TOKEN=gas_tokenTOKENtokenTOKENtokenTOKENxy
TOKEN2=gas_secondSECONDsecondSECONDsecondSE
passed=0
failed=0

# Guardara's release key verifies the real releases; the tests sign theirs with a key of their own,
# put in its place in a copy of the setup script.
KEYS=$(mktemp -d)
trap 'rm -rf "$KEYS"' EXIT
REAL_KEY=MCowBQYDK2VwAyEACRD3lhVbdgPCUo1K65U/yzXBc6y8aRJHEgN5OX344jY=
openssl genpkey -algorithm ed25519 -out "$KEYS/release.pem" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$KEYS/other.pem" 2>/dev/null
TEST_KEY=$(openssl pkey -in "$KEYS/release.pem" -pubout -outform DER | base64 -w0)
[ "$(grep -c "$REAL_KEY" "$SETUP")" = 1 ] || { echo "FAIL: $SETUP does not carry Guardara's release key once"; exit 1; }
sed "s#$REAL_KEY#$TEST_KEY#" "$SETUP" >"$KEYS/setup.sh"
SETUP="$KEYS/setup.sh"

# A fresh fake world: $T/root is the VM's /, $T/bin holds the fakes, $T/fake their settings and logs.
world() {
  T=$(mktemp -d)
  mkdir -p "$T/root" "$T/bin" "$T/fake/release"
  cat >"$T/bin/curl" <<'FAKE'
#!/bin/bash
# Fake curl: answers the metadata services, Guardara AI's registration and its downloads.
F="$FAKE_DIR"
printf '%s\n' "$*" >>"$F/argv.log"
out="" write="" url="" headers=() data=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -w) write="$2"; shift 2 ;;
    -H) headers+=("$2"); shift 2 ;;
    --data-binary) data="$2"; shift 2 ;;
    -X | --retry | --retry-delay | --max-time) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
emit() { if [ -n "$out" ]; then cat >"$out"; else cat; fi; }
case "$url" in
  http://169.254.169.254/latest/api/token) printf 'imds-token' ;;
  http://169.254.169.254/latest/dynamic/instance-identity/document)
    printf '{"accountId":"111122223333","region":"us-west-2","instanceId":"i-0abc"}' ;;
  http://169.254.169.254/metadata/instance/compute*)
    printf '{"subscriptionId":"00000000-1111-2222-3333-444444444444","location":"WestEurope","name":"guardara-scanner-vm"}' ;;
  http://metadata.google.internal/computeMetadata/v1/project/project-id) printf 'demo-project' ;;
  http://metadata.google.internal/computeMetadata/v1/instance/zone) printf 'projects/123/zones/us-central1-b' ;;
  http://metadata.google.internal/computeMetadata/v1/instance/name) printf 'guardara-scanner-vm' ;;
  */api/scanner/register)
    cp "${data#@}" "$F/body.$(date +%s%N)"
    status=$(head -n 1 "$F/statuses" 2>/dev/null)
    sed -i '1d' "$F/statuses" 2>/dev/null
    status="${status:-200}"
    case "$status" in
      200) cat "$F/token" | emit ;;
      000) exit 7 ;;
      *) printf '{"error":"refused for the test"}' | emit ;;
    esac
    printf '%s' "$status" ;;
  */api/scanner/instance)
    for h in "${headers[@]}"; do [ "${h#@}" != "$h" ] && cat "${h#@}" >>"$F/instance-headers.log"; done
    cp "${data#@}" "$F/instance-body"
    printf '%s' "$(cat "$F/instance-status" 2>/dev/null || echo 200)" ;;
  */api/downloads/node/*/*)
    # $F/release is the latest release, under "latest" and its own tag; $F/tags/<tag> any other.
    name="${url##*/}" tag="${url%/*}" tag="${tag##*/}" dir="$F/release"
    [ "$tag" = latest ] || [ "$tag" = "$(cat "$F/release-version")" ] || dir="$F/tags/$tag"
    for h in "${headers[@]}"; do [ "${h#@}" != "$h" ] && cat "${h#@}" >>"$F/download-headers.log"; done
    [ -f "$dir/$name" ] || exit 22
    emit <"$dir/$name" ;;
  *) echo "fake curl: unexpected URL $url" >&2; exit 6 ;;
esac
FAKE
  cat >"$T/bin/systemctl" <<'FAKE'
#!/bin/sh
echo "$*" >>"$FAKE_DIR/systemctl.log"
FAKE
  cat >"$T/bin/aws" <<'FAKE'
#!/bin/bash
# Fake AWS CLI: the stack's token secret, kept in $FAKE_DIR/secret; the instance's Auto Scaling
# group, in $FAKE_DIR/group; ending the instance. $FAKE_DIR/aws-fail makes every call fail.
F="$FAKE_DIR"
printf '%s\n' "$*" >>"$F/argv.log"
if [ -f "$F/aws-fail" ]; then
  echo "An error occurred (AccessDeniedException): not allowed for the test" >&2
  exit 254
fi
op="$1 $2"
shift 2
id="" value="" region="" query="" output="" decrement=""
while [ $# -gt 0 ]; do
  case "$1" in
    --region) region="$2"; shift 2 ;;
    --secret-id | --instance-ids | --instance-id) id="$2"; shift 2 ;;
    --should-decrement-desired-capacity | --no-should-decrement-desired-capacity) decrement="$1"; shift ;;
    --secret-string) value="$2"; shift 2 ;;
    --query) query="$2"; shift 2 ;;
    --output) output="$2"; shift 2 ;;
    *) echo "fake aws: unexpected $1" >&2; exit 2 ;;
  esac
done
echo "$op $region $id${decrement:+ $decrement}" >>"$F/aws.log"
case "$op" in
  "secretsmanager get-secret-value")
    [ "$query $output" = "SecretString text" ] || { echo "fake aws: query the SecretString as text" >&2; exit 2; }
    cat "$F/secret"
    echo ;;
  "secretsmanager put-secret-value")
    case "$value" in
      file://*)
        # $F/put-drops: that many writes are answered but not kept.
        drops=$(cat "$F/put-drops" 2>/dev/null || echo 0)
        if [ "$drops" -gt 0 ]; then echo $((drops - 1)) >"$F/put-drops"; else cp "${value#file://}" "$F/secret"; fi ;;
      *) echo "fake aws: the value must come from a file" >&2; exit 2 ;;
    esac
    echo '{"Name": "TokenSecret-test"}' ;;
  "ec2 describe-instances")
    [ "$query" = "Reservations[0].Instances[0].Tags[?Key=='aws:autoscaling:groupName'].Value | [0]" ] && [ "$output" = text ] ||
      { echo "fake aws: query the group tag as text" >&2; exit 2; }
    cat "$F/group" 2>/dev/null || echo None ;;
  "autoscaling terminate-instance-in-auto-scaling-group")
    [ ! -f "$F/terminate-fail" ] || { echo "An error occurred (AccessDenied): not allowed for the test" >&2; exit 254; }
    echo '{"Activity": {}}' ;;
  *) echo "fake aws: unexpected $op" >&2; exit 2 ;;
esac
FAKE
  printf 'none' >"$T/fake/secret"
  chmod +x "$T/bin/curl" "$T/bin/systemctl" "$T/bin/aws"
  printf '%s\n' "$TOKEN" >"$T/fake/token"
  release
}

# A fake Guardara Sensor release, the latest: the plain package for this machine, other flavours
# beside it, and SHA256SUMS signed as Guardara's releases are (guardara-standalone internal/release).
release() { # [version]
  local v="${1:-v9.9.9}" arch pkg
  case "$(uname -m)" in aarch64 | arm64) arch=arm64 ;; *) arch=x64 ;; esac
  pkg="guardara-node-$v-linux-$arch"
  rm -rf "${T:?}/fake/build" "$T/fake/release" && mkdir -p "$T/fake/build/$pkg" "$T/fake/release"
  cat >"$T/fake/build/$pkg/guardara-node" <<'FAKE'
#!/bin/sh
echo "$*" >>"$FAKE_DIR/guardara-node.log"
FAKE
  chmod +x "$T/fake/build/$pkg/guardara-node"
  tar -czf "$T/fake/release/$pkg.tar.gz" -C "$T/fake/build" "$pkg"
  printf 'not a package' >"$T/fake/release/$pkg-ebpf.tar.gz"
  (cd "$T/fake/release" && sha256sum "$pkg-ebpf.tar.gz" "$pkg.tar.gz" >SHA256SUMS)
  echo "$v" >"$T/fake/release-version"
  sign "$v"
  PKG="$pkg.tar.gz"
}

# Signs the latest release's SHA256SUMS for a version (the release's own, or another), with the
# tests' release key or another.
sign() { # version [key]
  local sig
  # pkeyutl signs Ed25519 in one go, so it reads the message from a file, not a pipe.
  printf 'guardara-release-signature-v1\n%s\n' "$1" | cat - "$T/fake/release/SHA256SUMS" >"$T/fake/signed"
  sig=$(openssl pkeyutl -sign -inkey "${2:-$KEYS/release.pem}" -rawin -in "$T/fake/signed" | base64 -w0)
  printf '{\n  "format": "guardara-release-signature-v1",\n  "version": "%s",\n  "key": "test",\n  "signature": "%s"\n}\n' "$1" "$sig" >"$T/fake/release/SHA256SUMS.sig"
}

run_setup() { # cloud code [url]
  env -i PATH="$T/bin:$PATH" HOME="$T" FAKE_DIR="$T/fake" GUARDARA_ROOT="$T/root" GUARDARA_RETRY_SECONDS=0 \
    GUARDARA_CLOUD="$1" GUARDARA_REGISTRATION_CODE="$2" GUARDARA_URL="${3:-https://guardara.example}" \
    GUARDARA_SCAN_DATA="${SCAN_DATA:-}" GUARDARA_SCAN_IMAGES="${SCAN_IMAGES:-}" \
    GUARDARA_TOKEN_SECRET="${TOKEN_SECRET:-}" GUARDARA_ON_DEMAND="${ON_DEMAND:-}" \
    bash "$SETUP" >"$T/out" 2>&1
  rc=$?
}

ok() { passed=$((passed + 1)); }
no() {
  failed=$((failed + 1))
  echo "FAIL [$name]: $*"
  sed 's/^/    | /' "$T/out" 2>/dev/null | tail -n 15
}
check() { if eval "$1"; then ok; else no "$1"; fi; }
has() { grep -q -- "$2" "$1" 2>/dev/null; }
mode() { stat -c %a "$1"; }
bodies() { cat "$T"/fake/body.* 2>/dev/null; }
attempts() { for b in "$T"/fake/body.*; do python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["attempt"])' "$b"; done; }
update() {
  env -i PATH="$T/bin:$PATH" FAKE_DIR="$T/fake" GUARDARA_ROOT="$T/root" "$T/root/usr/local/lib/guardara/update.sh" >"$T/out" 2>&1
  rc=$?
}

for cloud in aws azure gcp; do
  name="registers and installs on $cloud"
  world
  run_setup "$cloud" "$CODE"
  check '[ $rc -eq 0 ]'
  check 'has "$T/out" "set up: the guardara-scanner service"'
  check '[ "$(cat "$T/root/etc/guardara/scanner-token")" = "$TOKEN" ]'
  check '[ "$(mode "$T/root/etc/guardara/scanner-token")" = 600 ]'
  check 'bodies | python3 -c "import json,sys; b=json.load(sys.stdin); assert \"onDemand\" not in b and \"group\" not in b, b"' # says nothing of on demand
  check '! has "$T/fake/systemctl.log" limit && ! has "$T/root/etc/guardara/scanner.env" HOSTED_SCAN_UNTIL_IDLE'
  check 'has "$T/out" "; it keeps running"'
  check '! has "$T/fake/argv.log" "$CODE"'          # the code is never on a command line
  check '! has "$T/fake/argv.log" "$TOKEN"'         # nor the token
  check '! has "$T/out" "$CODE" && ! has "$T/out" "$TOKEN"'
  check 'bodies | python3 -c "import json,sys; b=json.load(sys.stdin); assert b[\"code\"]==\"$CODE\" and b[\"cloud\"]==\"$cloud\", b"'
  check 'attempts | grep -Eqx "[A-Za-z0-9_-]{24}"'   # names its registration attempt
  check '[ ! -e "$T/root/etc/guardara/registration-attempt" ]' # and forgets it once registered
  check 'has "$T/fake/download-headers.log" "Authorization: Bearer $TOKEN"'
  check '[ -x "$T/root/usr/local/bin/guardara-node" ]'
  check 'has "$T/root/var/lib/guardara/package" "$PKG"'
  check '[ "$(cat "$T/root/var/lib/guardara/version")" = v9.9.9 ]'
  check 'has "$T/fake/guardara-node.log" "sync-vulndb $T/root/var/lib/guardara/osv Ubuntu"'
  check 'has "$T/root/etc/guardara/scanner.env" "GUARDARA_HOSTED_DISK_CLOUD=$cloud"'
  check 'has "$T/root/etc/guardara/scanner.env" "GUARDARA_SCANNER_API_URL=https://guardara.example/api/scanner"'
  check '! has "$T/root/etc/guardara/scanner.env" "gas_"'
  check 'has "$T/fake/systemctl.log" "enable guardara-scanner.service guardara-scanner-update.timer"'
  check 'has "$T/fake/systemctl.log" "start guardara-scanner.service"'
  check 'has "$T/root/etc/guardara/scanner.env" "GUARDARA_HOSTED_DATA=0"'   # S3 and ECR are off by default
  check 'has "$T/root/etc/guardara/scanner.env" "GUARDARA_HOSTED_IMAGES=0"'
  case "$cloud" in
    aws)
      check 'bodies | grep -q "\"account\": \"111122223333\", \"region\": \"us-west-2\", \"instance\": \"i-0abc\""'
      check 'has "$T/root/etc/guardara/scanner.env" "AWS_REGION=us-west-2"'
      check '! has "$T/root/etc/guardara/scanner.env" "IN_PLACE"' ;;
    azure)
      check 'bodies | grep -q "\"region\": \"westeurope\""'
      check 'has "$T/root/etc/guardara/scanner.env" "GUARDARA_HOSTED_DISK_IN_PLACE=1"' ;;
    gcp)
      check 'bodies | grep -q "\"account\": \"demo-project\", \"region\": \"us-central1\""'
      check 'has "$T/root/etc/guardara/scanner.env" "GUARDARA_HOSTED_DISK_IN_PLACE=1"' ;;
  esac
  rm -rf "$T"
done

name="S3 and ECR scans on AWS when the template turns them on"
world
SCAN_DATA=true SCAN_IMAGES=true run_setup aws "$CODE"
check '[ $rc -eq 0 ]'
check 'has "$T/root/etc/guardara/scanner.env" "GUARDARA_HOSTED_DATA=1"'
check 'has "$T/root/etc/guardara/scanner.env" "GUARDARA_HOSTED_IMAGES=1"'
check 'has "$T/root/etc/guardara/scanner.env" "GUARDARA_HOSTED_DISKS=1"'
check 'has "$T/out" "scans (disk, S3, ECR) in us-west-2"'
rm -rf "$T"
name="S3 only"
world
SCAN_DATA=true SCAN_IMAGES=false run_setup aws "$CODE"
check '[ $rc -eq 0 ]'
check 'has "$T/root/etc/guardara/scanner.env" "GUARDARA_HOSTED_DATA=1"'
check 'has "$T/root/etc/guardara/scanner.env" "GUARDARA_HOSTED_IMAGES=0"'
rm -rf "$T"
name="S3 and ECR scans are AWS only"
world
SCAN_DATA=true run_setup gcp "$CODE"
check '[ $rc -ne 0 ] && has "$T/out" "S3 and ECR scans run on AWS only"'
check '[ ! -e "$T/root/etc/guardara/scanner-token" ]'
rm -rf "$T"
name="a bad S3 or ECR setting stops setup before it registers"
world
SCAN_IMAGES=yes run_setup aws "$CODE"
check '[ $rc -ne 0 ] && has "$T/out" "must be true or false"'
check '[ -z "$(bodies)" ]'
rm -rf "$T"

name="the generated scripts start the scanner with the token"
world
run_setup aws "$CODE"
env -i PATH="$T/bin:$PATH" FAKE_DIR="$T/fake" GUARDARA_ROOT="$T/root" sh -c '
  cat >"$GUARDARA_ROOT/usr/local/bin/guardara-node" <<X
#!/bin/sh
echo "\$* token=\$GUARDARA_SCANNER_TOKEN" >>"$FAKE_DIR/run.log"
X
  "$GUARDARA_ROOT/usr/local/lib/guardara/run.sh"'
check 'has "$T/fake/run.log" "hosted-scan token=$TOKEN"'
check 'has "$T/root/etc/systemd/system/guardara-scanner.service" "ExecStart=/usr/local/lib/guardara/run.sh"'
if command -v shellcheck >/dev/null; then
  name="the generated scripts pass shellcheck"
  shellcheck -s sh -e SC1091 "$T/root/usr/local/lib/guardara/run.sh" "$T/root/usr/local/lib/guardara/update.sh" "$T/root/usr/local/lib/guardara/sleep.sh" >"$T/out" 2>&1
  rc=$?
  check '[ $rc -eq 0 ]'
else
  echo "skipped: shellcheck of the generated scripts (shellcheck not installed)"
fi
rm -rf "$T"

name="keeps its token when run again with the same code"
world
run_setup gcp "$CODE"
first=$(attempts)
printf '%s\n' "$TOKEN2" >"$T/fake/token"
rm -f "$T"/fake/body.*
run_setup gcp "$CODE"
check '[ $rc -eq 0 ]'
check 'has "$T/out" "already registered"'
check '[ -z "$(bodies)" ]'
check '[ "$(cat "$T/root/etc/guardara/scanner-token")" = "$TOKEN" ]'
name="keeps its token when run again without a code"
run_setup gcp ""
check '[ $rc -eq 0 ] && has "$T/out" "already registered"'
name="registers again with a new code"
run_setup gcp "$CODE2"
check '[ $rc -eq 0 ]'
check 'bodies | grep -q "$CODE2"'
check '[ "$(cat "$T/root/etc/guardara/scanner-token")" = "$TOKEN2" ]'
check '[ -n "$(attempts)" ] && [ "$(attempts)" != "$first" ]' # a new registration, a new attempt
rm -rf "$T"

name="a refused registration leaves no token and says why"
world
echo 409 >"$T/fake/statuses"
run_setup azure "$CODE"
check '[ $rc -ne 0 ]'
check 'has "$T/out" "refused the registration (HTTP 409): refused for the test"'
check '[ ! -e "$T/root/etc/guardara/scanner-token" ]'
check '! has "$T/fake/systemctl.log" "enable"'
rm -rf "$T"

name="a used or expired code (410) stops at once"
world
echo 410 >"$T/fake/statuses"
run_setup aws "$CODE"
check '[ $rc -ne 0 ] && [ "$(grep -c /api/scanner/register "$T/fake/argv.log")" = 1 ]'
rm -rf "$T"

name="retries while Guardara AI is unreachable or busy"
world
printf '000\n503\n429\n200\n' >"$T/fake/statuses"
run_setup aws "$CODE"
check '[ $rc -eq 0 ]'
check '[ "$(grep -c /api/scanner/register "$T/fake/argv.log")" = 4 ]'
check '[ "$(cat "$T/root/etc/guardara/scanner-token")" = "$TOKEN" ]'
rm -rf "$T"

name="a registration whose reply never came is tried again as the same attempt"
world
for _ in $(seq 1 60); do echo 000; done >"$T/fake/statuses"
run_setup aws "$CODE"
check '[ $rc -ne 0 ] && has "$T/out" "could not reach Guardara AI to register"'
check '[ "$(mode "$T/root/etc/guardara/registration-attempt")" = 600 ]'
run_setup aws "$CODE"
check '[ $rc -eq 0 ] && [ "$(cat "$T/root/etc/guardara/scanner-token")" = "$TOKEN" ]'
check '[ "$(attempts | wc -l)" = 61 ] && [ "$(attempts | sort -u | wc -l)" = 1 ]'
rm -rf "$T"

name="a reply that is not a token is not kept"
world
echo "<html>proxy login</html>" >"$T/fake/token"
run_setup aws "$CODE"
check '[ $rc -ne 0 ] && [ ! -e "$T/root/etc/guardara/scanner-token" ]'
rm -rf "$T"

name="bad settings stop before anything happens"
for bad in "nope|$CODE|https://guardara.example" "aws|$CODE|http://guardara.example" "aws|$CODE|https://guardara.example/path" \
  "aws|gsv_short|https://guardara.example" "aws||https://guardara.example"; do
  world
  IFS='|' read -r c k u <<<"$bad"
  run_setup "$c" "$k" "$u"
  check '[ $rc -ne 0 ]'
  check '! has "$T/fake/argv.log" /api/scanner/register'
  check '[ ! -e "$T/root/etc/guardara/scanner-token" ]'
  rm -rf "$T"
done

name="a package that does not match SHA256SUMS is not installed"
world
printf 'tampered' >>"$T/fake/release/$PKG"
run_setup gcp "$CODE"
check '[ $rc -eq 0 ]' # setup finishes; the timer tries again later
check '[ ! -e "$T/root/usr/local/bin/guardara-node" ]'
check 'has "$T/out" "install attempt 5 failed"'
rm -rf "$T"

for bad in "no signature" "a signature for another version" "a signature by another key" "SHA256SUMS changed after signing"; do
  name="a release with $bad is not installed"
  world
  case "$bad" in
    "no signature") rm "$T/fake/release/SHA256SUMS.sig" ;;
    "a signature for another version") sign v9.9.8 ;;
    "a signature by another key") sign v9.9.9 "$KEYS/other.pem" ;;
    *) echo "0000000000000000000000000000000000000000000000000000000000000000  guardara-node-v9.9.9-linux-x64.zip" >>"$T/fake/release/SHA256SUMS" ;;
  esac
  run_setup gcp "$CODE"
  check '[ $rc -eq 0 ]' # setup finishes; the timer tries again later
  check '[ ! -e "$T/root/usr/local/bin/guardara-node" ] && has "$T/out" "install attempt 5 failed"'
  check '! has "$T/fake/argv.log" "$PKG"' # the package is never downloaded
  rm -rf "$T"
done

name="update.sh does nothing when the package and advisories are current"
world
run_setup aws "$CODE"
: >"$T/fake/guardara-node.log"
: >"$T/fake/systemctl.log"
update
check '[ $rc -eq 0 ]'
check '[ ! -s "$T/fake/guardara-node.log" ]'
check '! has "$T/fake/systemctl.log" restart'
name="update.sh installs a new release, all from that release, and restarts the scanner"
release v9.9.10
: >"$T/fake/argv.log"
update
check '[ $rc -eq 0 ]'
check 'has "$T/out" "installed $PKG"'
check '[ "$(cat "$T/root/var/lib/guardara/version")" = v9.9.10 ] && has "$T/root/var/lib/guardara/package" "$PKG"'
check 'has "$T/fake/argv.log" "/node/latest/SHA256SUMS\$" && has "$T/fake/argv.log" "/node/v9.9.10/SHA256SUMS\$"'
check 'has "$T/fake/argv.log" "/node/v9.9.10/SHA256SUMS.sig\$" && has "$T/fake/argv.log" "/node/v9.9.10/$PKG\$"'
check 'has "$T/fake/guardara-node.log" sync-vulndb'
check 'has "$T/fake/systemctl.log" "restart guardara-scanner.service"'
for bad in "a signature for another version" "a signature by another key" "no signature"; do
  name="update.sh keeps the installed release when the latest has $bad"
  release v9.9.11
  case "$bad" in
    "no signature") rm "$T/fake/release/SHA256SUMS.sig" ;;
    "a signature for another version") sign v9.9.12 ;;
    *) sign v9.9.11 "$KEYS/other.pem" ;;
  esac
  : >"$T/fake/argv.log"
  : >"$T/fake/systemctl.log"
  update
  check '[ $rc -ne 0 ] && [ "$(cat "$T/root/var/lib/guardara/version")" = v9.9.10 ]'
  check '! has "$T/fake/argv.log" "$PKG" && ! has "$T/fake/systemctl.log" restart'
done
name="update.sh does not go back to an older release"
release v9.9.8
: >"$T/fake/argv.log"
: >"$T/fake/systemctl.log"
update
check '[ $rc -eq 0 ] && has "$T/out" "kept v9.9.10; the latest release, v9.9.8, is older"'
check '[ "$(cat "$T/root/var/lib/guardara/version")" = v9.9.10 ]'
check '! has "$T/fake/argv.log" "$PKG" && ! has "$T/fake/systemctl.log" restart'
name="update.sh installs over a VM from before it kept the version"
rm "$T/root/var/lib/guardara/version"
release v9.9.11
update
check '[ $rc -eq 0 ] && [ "$(cat "$T/root/var/lib/guardara/version")" = v9.9.11 ]'
rm -rf "$T"

# Self-healing on AWS: the stack's secret keeps the token for an instance that replaces this one.
SECRET_ARN="arn:aws:secretsmanager:us-west-2:111122223333:secret:TokenSecret-AbCdEf123456-XyZ12a"
code_sha() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }
new_instance() { rm -rf "${T:?}/root" "$T"/fake/body.* && mkdir -p "$T/root" && : >"$T/fake/argv.log"; }

name="keeps its token in the stack's secret on AWS"
world
TOKEN_SECRET="$SECRET_ARN" run_setup aws "$CODE"
check '[ $rc -eq 0 ]'
check '[ "$(cat "$T/fake/secret")" = "$(code_sha "$CODE") $TOKEN" ]'
check 'has "$T/fake/aws.log" "secretsmanager put-secret-value us-west-2 $SECRET_ARN"'
check '! has "$T/fake/argv.log" "$TOKEN" && ! has "$T/fake/argv.log" "$CODE"' # never on a command line
check '! has "$T/out" "$TOKEN"'
check 'has "$T/out" "kept the token in this VM.s stack"'
check '[ "$(cat "$T/root/etc/guardara/scanner-token")" = "$TOKEN" ]'
name="an instance that replaces it takes the kept token, not the used code"
new_instance
echo 410 >"$T/fake/statuses" # the code is used: registering again would fail
TOKEN_SECRET="$SECRET_ARN" run_setup aws "$CODE"
check '[ $rc -eq 0 ]'
check '[ -z "$(bodies)" ]'
check '[ "$(cat "$T/root/etc/guardara/scanner-token")" = "$TOKEN" ]'
check '[ "$(mode "$T/root/etc/guardara/scanner-token")" = 600 ]'
check 'has "$T/out" "this instance replaced one that registered"'
check '! has "$T/out" "$TOKEN" && ! has "$T/fake/argv.log" "$TOKEN"'
check 'has "$T/fake/systemctl.log" "start guardara-scanner.service"'
check 'python3 -c "import json,sys; assert json.load(open(sys.argv[1])) == {\"instance\": \"i-0abc\"}" "$T/fake/instance-body"' # tells Guardara AI
check 'has "$T/fake/instance-headers.log" "Authorization: Bearer $TOKEN"'
check 'has "$T/out" "told Guardara AI it now runs on i-0abc"'
check '[ -z "$(ls "$T"/root/etc/guardara | grep -v -e scanner -e registration-code)" ]' # no auth file left behind
name="a replacement still starts when Guardara AI can't take its new instance"
new_instance
rm -f "$T/fake/instance-body"
echo 404 >"$T/fake/instance-status"
TOKEN_SECRET="$SECRET_ARN" run_setup aws "$CODE"
check '[ $rc -eq 0 ] && [ -e "$T/fake/instance-body" ]'
check 'has "$T/out" "could not tell Guardara AI it now runs on i-0abc (HTTP 404)"'
check 'has "$T/fake/systemctl.log" "start guardara-scanner.service"'
rm -f "$T/fake/instance-status"
name="a new code (Replace it) registers and keeps the new token"
new_instance
: >"$T/fake/statuses"
printf '%s\n' "$TOKEN2" >"$T/fake/token"
TOKEN_SECRET="$SECRET_ARN" run_setup aws "$CODE2"
check '[ $rc -eq 0 ]'
check 'bodies | grep -q "$CODE2"'
check '[ "$(cat "$T/root/etc/guardara/scanner-token")" = "$TOKEN2" ]'
check '[ "$(cat "$T/fake/secret")" = "$(code_sha "$CODE2") $TOKEN2" ]'
name="a replacement with the old code after a new one registers is not given the new token"
new_instance
echo 410 >"$T/fake/statuses"
TOKEN_SECRET="$SECRET_ARN" run_setup aws "$CODE"
check '[ $rc -ne 0 ] && has "$T/out" "refused the registration (HTTP 410)"'
check '[ ! -e "$T/root/etc/guardara/scanner-token" ]'
check '[ "$(cat "$T/fake/secret")" = "$(code_sha "$CODE2") $TOKEN2" ]' # the secret keeps the newer token
rm -rf "$T"

name="a secret it can't read: registers with the code, says it can't keep the token"
world
touch "$T/fake/aws-fail"
TOKEN_SECRET="$SECRET_ARN" run_setup aws "$CODE"
check '[ $rc -eq 0 ]'
check '[ "$(grep -c "secretsmanager" "$T/fake/argv.log")" = 12 ]' # six reads, six writes
check 'has "$T/out" "could not read the token this VM.s stack keeps; registering with the code"'
check 'has "$T/out" "WARNING: could not keep the token in this VM.s stack (An error occurred (AccessDeniedException)"'
check '[ "$(cat "$T/root/etc/guardara/scanner-token")" = "$TOKEN" ]'
rm -rf "$T"

name="a token the secret did not keep is written again until it reads back"
world
echo 2 >"$T/fake/put-drops"
TOKEN_SECRET="$SECRET_ARN" run_setup aws "$CODE"
check '[ $rc -eq 0 ]'
check '[ "$(cat "$T/fake/secret")" = "$(code_sha "$CODE") $TOKEN" ]'
check '[ "$(grep -c "secretsmanager put-secret-value" "$T/fake/argv.log")" = 3 ]'
check 'has "$T/out" "kept the token in this VM.s stack" && ! has "$T/out" WARNING'
check '! has "$T/fake/argv.log" "$TOKEN" && ! has "$T/out" "$TOKEN"'
rm -rf "$T"

name="a kept value that is not a token is ignored"
world
printf '%s not-a-token' "$(code_sha "$CODE")" >"$T/fake/secret"
TOKEN_SECRET="$SECRET_ARN" run_setup aws "$CODE"
check '[ $rc -eq 0 ] && bodies | grep -q "$CODE"'
check '[ "$(cat "$T/root/etc/guardara/scanner-token")" = "$TOKEN" ]'
rm -rf "$T"

name="without a token secret (Azure, Google Cloud, older AWS templates) it never calls AWS"
world
run_setup aws "$CODE"
check '[ $rc -eq 0 ] && [ ! -e "$T/fake/aws.log" ]'
rm -rf "$T"

name="a token secret outside AWS, or one that is not a secret ARN, stops setup"
for bad in "gcp|$SECRET_ARN|AWS only" "aws|arn:aws:ssm:us-west-2:111122223333:parameter/x|secret's ARN" "aws|TokenSecret|secret's ARN"; do
  world
  IFS='|' read -r c s why <<<"$bad"
  TOKEN_SECRET="$s" run_setup "$c" "$CODE"
  check '[ $rc -ne 0 ] && has "$T/out" "$why"'
  check '[ -z "$(bodies)" ]'
  rm -rf "$T"
done

# On demand (AWS, the template's GuardaraRoleName): the VM tells Guardara AI its Auto Scaling group,
# asks to sleep when idle and ends its own instance when Guardara AI lets it.
GROUP=guardara-scanner-vm-ScannerGroup-AbC123dEf456
body_is() { python3 -c "import json,sys; b=json.load(open(sys.argv[1])); assert all(b.get(k) == v for k, v in json.loads(sys.argv[2]).items()) and set(b) >= set(json.loads(sys.argv[2])), b" "$1" "$2"; }

name="on demand: tells Guardara AI its group and sets the scanner to sleep when idle"
world
echo "$GROUP" >"$T/fake/group"
ON_DEMAND=true run_setup aws "$CODE"
check '[ $rc -eq 0 ]'
check 'has "$T/fake/aws.log" "ec2 describe-instances us-west-2 i-0abc"'
check 'body_is "$(ls "$T"/fake/body.*)" "{\"onDemand\": true, \"group\": \"$GROUP\", \"instance\": \"i-0abc\"}"'
check 'has "$T/root/etc/guardara/scanner.env" "^HOSTED_SCAN_UNTIL_IDLE_SECONDS=180$"'
check 'has "$T/root/etc/guardara/scanner.env" "^HOSTED_SCAN_RUN_LIMIT_SECONDS=7200$"'
check 'has "$T/root/etc/guardara/scanner.env" "^GUARDARA_INSTANCE=i-0abc$"'
# What its scans make is tagged with its group, whose instances sweep what an ended one left.
check 'has "$T/root/etc/guardara/scanner.env" "^GUARDARA_SCAN_DEPLOYMENT=$GROUP$"'
check 'has "$T/fake/systemctl.log" "start guardara-scanner-limit.timer"'
check 'has "$T/root/etc/systemd/system/guardara-scanner-limit.timer" "OnBootSec=3h15min"'
check 'has "$T/root/etc/systemd/system/guardara-scanner-limit.service" "ExecStart=/usr/local/lib/guardara/sleep.sh limit"'
check 'has "$T/root/etc/systemd/system/guardara-scanner.service" "TimeoutStopSec=5min"'
check 'has "$T/out" "runs on demand, in the Auto Scaling group $GROUP"'
check 'has "$T/out" "; it runs while Guardara AI has scans for it"'
check '! has "$T/fake/argv.log" "$CODE" && ! has "$T/fake/argv.log" "$TOKEN"'

# run.sh and sleep.sh as the service runs them: the settings from scanner.env, a fake guardara-node
# that exits with $FAKE_DIR/node-status, and the time since boot in $T/uptime.
service() { # uptime [sleep.sh argument]
  local script=run.sh
  [ -z "${2:-}" ] || script=sleep.sh
  printf '%s 99.0\n' "$1" >"$T/uptime"
  # shellcheck source=/dev/null
  (set -a; . "$T/root/etc/guardara/scanner.env"; set +a
   exec env PATH="$T/bin:$PATH" FAKE_DIR="$T/fake" GUARDARA_ROOT="$T/root" GUARDARA_UPTIME="$T/uptime" GUARDARA_SLEEP_WAIT=0 \
     "$T/root/usr/local/lib/guardara/$script" ${2:+"$2"}) >"$T/out" 2>&1
  rc=$?
}
cat >"$T/root/usr/local/bin/guardara-node" <<'X'
#!/bin/sh
echo "$* limit=$HOSTED_SCAN_RUN_LIMIT_SECONDS idle=$HOSTED_SCAN_UNTIL_IDLE_SECONDS" >>"$FAKE_DIR/run.log"
exit "$(cat "$FAKE_DIR/node-status" 2>/dev/null || echo 0)"
X
: >"$T/fake/aws.log"
: >"$T/fake/systemctl.log"
name="on demand: Guardara AI lets it sleep (status 3), so it ends its instance and lowers its group"
echo 3 >"$T/fake/node-status"
service 1000.42
check '[ $rc -eq 0 ]'
check 'has "$T/fake/run.log" "hosted-scan limit=6200 idle=180"' # 2 hours from boot
check 'has "$T/fake/aws.log" "autoscaling terminate-instance-in-auto-scaling-group us-west-2 i-0abc --should-decrement-desired-capacity"'
check 'has "$T/out" "ending instance i-0abc (sleep)"'
name="on demand: started again late in its 2 hours, it gets what is left of them"
: >"$T/fake/run.log"
service 7100
check 'has "$T/fake/run.log" "hosted-scan limit=100 idle=180"'
name="on demand: started again past its 2 hours, it gets 0 (no job, it asks to sleep at once)"
: >"$T/fake/run.log"
service 7300
check 'has "$T/fake/run.log" "hosted-scan limit=0 idle=180"'
name="on demand: any other exit is the service's to restart, with no instance ended"
: >"$T/fake/aws.log"
echo 1 >"$T/fake/node-status"
service 300
check '[ $rc -eq 1 ] && [ ! -s "$T/fake/aws.log" ]'
name="on demand: when it can't end its instance it fails, and the service tries again"
echo 3 >"$T/fake/node-status"
touch "$T/fake/terminate-fail"
service 300
check '[ $rc -ne 0 ] && has "$T/out" "AccessDenied"'
check '! has "$T/fake/systemctl.log" "start guardara-scanner.service"'
name="on demand: at 3 hours 15 minutes it stops the scanner, ends its instance and lowers its group"
rm -f "$T/fake/terminate-fail"
: >"$T/fake/aws.log"
service 11700 limit
check '[ $rc -eq 0 ]'
check 'has "$T/fake/systemctl.log" "stop guardara-scanner.service"'
check 'has "$T/fake/aws.log" "autoscaling terminate-instance-in-auto-scaling-group us-west-2 i-0abc --should-decrement-desired-capacity"'
check 'has "$T/out" "ending instance i-0abc (limit)"'
name="on demand: at its limit, an instance it can't end starts its scanner again"
touch "$T/fake/terminate-fail"
service 11700 limit
check '[ $rc -ne 0 ] && has "$T/fake/systemctl.log" "start guardara-scanner.service"'
rm -rf "$T"

name="on demand: an instance that replaces it tells Guardara AI its group too"
world
echo "$GROUP" >"$T/fake/group"
ON_DEMAND=true TOKEN_SECRET="$SECRET_ARN" run_setup aws "$CODE"
new_instance
echo "guardara-scanner-vm-ScannerGroup-NeW" >"$T/fake/group"
ON_DEMAND=true TOKEN_SECRET="$SECRET_ARN" run_setup aws "$CODE"
check '[ $rc -eq 0 ] && [ -z "$(bodies)" ]'
check 'body_is "$T/fake/instance-body" "{\"instance\": \"i-0abc\", \"onDemand\": true, \"group\": \"guardara-scanner-vm-ScannerGroup-NeW\"}"'
name="kept running (the template without GuardaraRoleName): it says so, and never sleeps"
new_instance
: >"$T/fake/aws.log"
: >"$T/fake/systemctl.log"
ON_DEMAND=false TOKEN_SECRET="$SECRET_ARN" run_setup aws "$CODE"
check '[ $rc -eq 0 ]'
check 'body_is "$T/fake/instance-body" "{\"instance\": \"i-0abc\", \"onDemand\": false}"'
check '! has "$T/fake/instance-body" group'
check '! has "$T/fake/aws.log" describe-instances'
check '! has "$T/root/etc/guardara/scanner.env" HOSTED_SCAN_UNTIL_IDLE && ! has "$T/root/etc/guardara/scanner.env" HOSTED_SCAN_RUN_LIMIT'
check '! has "$T/fake/systemctl.log" limit'
check 'has "$T/out" "; it keeps running"'
rm -rf "$T"

name="on demand without its group (the tag can't be read): it keeps running and says so"
world
touch "$T/fake/aws-fail"
ON_DEMAND=true run_setup aws "$CODE"
check '[ $rc -eq 0 ]'
check '[ "$(grep -c "ec2 describe-instances" "$T/fake/argv.log")" = 6 ]'
check 'has "$T/out" "could not find this instance.s Auto Scaling group; the VM keeps running"'
check 'body_is "$(ls "$T"/fake/body.*)" "{\"onDemand\": false}" && ! bodies | grep -q group'
check '! has "$T/root/etc/guardara/scanner.env" HOSTED_SCAN_UNTIL_IDLE && ! has "$T/fake/systemctl.log" limit'
rm -rf "$T"
name="on demand with no group tag (None): it keeps running"
world
ON_DEMAND=true run_setup aws "$CODE"
check '[ $rc -eq 0 ] && has "$T/out" "keeps running instead of running on demand"'
rm -rf "$T"

name="on demand is AWS only, and true or false"
for bad in "gcp|true|AWS only" "azure|true|AWS only" "aws|yes|must be true or false"; do
  world
  IFS='|' read -r c d why <<<"$bad"
  ON_DEMAND="$d" run_setup "$c" "$CODE"
  check '[ $rc -ne 0 ] && has "$T/out" "$why"'
  check '[ -z "$(bodies)" ]'
  rm -rf "$T"
done

echo "$passed passed, $failed failed"
[ "$failed" -eq 0 ]
