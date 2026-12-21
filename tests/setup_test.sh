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
SETUP="$HERE/../scanner/setup.sh"
CODE=gsv_TESTtestTESTtestTESTtestTESTtest
CODE2=gsv_NEWcodeNEWcodeNEWcodeNEWcode0000
TOKEN=gas_tokenTOKENtokenTOKENtokenTOKENxy
TOKEN2=gas_secondSECONDsecondSECONDsecondSE
passed=0
failed=0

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
  */api/downloads/node/latest/*)
    name="${url##*/}"
    for h in "${headers[@]}"; do [ "${h#@}" != "$h" ] && cat "${h#@}" >>"$F/download-headers.log"; done
    [ -f "$F/release/$name" ] || exit 22
    emit <"$F/release/$name" ;;
  *) echo "fake curl: unexpected URL $url" >&2; exit 6 ;;
esac
FAKE
  cat >"$T/bin/systemctl" <<'FAKE'
#!/bin/sh
echo "$*" >>"$FAKE_DIR/systemctl.log"
FAKE
  chmod +x "$T/bin/curl" "$T/bin/systemctl"
  printf '%s\n' "$TOKEN" >"$T/fake/token"
  release
}

# A fake Guardara Sensor release: the plain package for this machine, other flavours beside it.
release() {
  local v=v9.9.9 arch pkg
  case "$(uname -m)" in aarch64 | arm64) arch=arm64 ;; *) arch=x64 ;; esac
  pkg="guardara-node-$v-linux-$arch"
  rm -rf "$T/fake/build" && mkdir -p "$T/fake/build/$pkg"
  cat >"$T/fake/build/$pkg/guardara-node" <<'FAKE'
#!/bin/sh
echo "$*" >>"$FAKE_DIR/guardara-node.log"
FAKE
  chmod +x "$T/fake/build/$pkg/guardara-node"
  tar -czf "$T/fake/release/$pkg.tar.gz" -C "$T/fake/build" "$pkg"
  printf 'not a package' >"$T/fake/release/$pkg-ebpf.tar.gz"
  (cd "$T/fake/release" && sha256sum "$pkg-ebpf.tar.gz" "$pkg.tar.gz" >SHA256SUMS)
  PKG="$pkg.tar.gz"
}

run_setup() { # cloud code [url]
  env -i PATH="$T/bin:$PATH" HOME="$T" FAKE_DIR="$T/fake" GUARDARA_ROOT="$T/root" GUARDARA_RETRY_SECONDS=0 \
    GUARDARA_CLOUD="$1" GUARDARA_REGISTRATION_CODE="$2" GUARDARA_URL="${3:-https://guardara.example}" \
    GUARDARA_SCAN_DATA="${SCAN_DATA:-}" GUARDARA_SCAN_IMAGES="${SCAN_IMAGES:-}" \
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

for cloud in aws azure gcp; do
  name="registers and installs on $cloud"
  world
  run_setup "$cloud" "$CODE"
  check '[ $rc -eq 0 ]'
  check 'has "$T/out" "set up: the guardara-scanner service"'
  check '[ "$(cat "$T/root/etc/guardara/scanner-token")" = "$TOKEN" ]'
  check '[ "$(mode "$T/root/etc/guardara/scanner-token")" = 600 ]'
  check '! has "$T/fake/argv.log" "$CODE"'          # the code is never on a command line
  check '! has "$T/fake/argv.log" "$TOKEN"'         # nor the token
  check '! has "$T/out" "$CODE" && ! has "$T/out" "$TOKEN"'
  check 'bodies | python3 -c "import json,sys; b=json.load(sys.stdin); assert b[\"code\"]==\"$CODE\" and b[\"cloud\"]==\"$cloud\", b"'
  check 'has "$T/fake/download-headers.log" "Authorization: Bearer $TOKEN"'
  check '[ -x "$T/root/usr/local/bin/guardara-node" ]'
  check 'has "$T/root/var/lib/guardara/package" "$PKG"'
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
  shellcheck -s sh "$T/root/usr/local/lib/guardara/run.sh" "$T/root/usr/local/lib/guardara/update.sh" >"$T/out" 2>&1
  rc=$?
  check '[ $rc -eq 0 ]'
else
  echo "skipped: shellcheck of the generated scripts (shellcheck not installed)"
fi
rm -rf "$T"

name="keeps its token when run again with the same code"
world
run_setup gcp "$CODE"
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

name="update.sh does nothing when the package and advisories are current"
world
run_setup aws "$CODE"
: >"$T/fake/guardara-node.log"
: >"$T/fake/systemctl.log"
env -i PATH="$T/bin:$PATH" FAKE_DIR="$T/fake" GUARDARA_ROOT="$T/root" "$T/root/usr/local/lib/guardara/update.sh" >"$T/out" 2>&1
rc=$?
check '[ $rc -eq 0 ]'
check '[ ! -s "$T/fake/guardara-node.log" ]'
check '! has "$T/fake/systemctl.log" restart'
name="update.sh installs a new release and restarts the scanner"
sed -i 's/v9.9.9/v9.9.10/' "$T/fake/release/SHA256SUMS"
mv "$T/fake/release/$PKG" "$T/fake/release/${PKG/v9.9.9/v9.9.10}"
rm -rf "$T/fake/build" && mkdir -p "$T/fake/build"
pkgdir="${PKG%.tar.gz}"; pkgdir="${pkgdir/v9.9.9/v9.9.10}"
mkdir -p "$T/fake/build/$pkgdir" && printf '#!/bin/sh\necho "$*" >>"$FAKE_DIR/guardara-node.log"\n' >"$T/fake/build/$pkgdir/guardara-node"
chmod +x "$T/fake/build/$pkgdir/guardara-node"
tar -czf "$T/fake/release/$pkgdir.tar.gz" -C "$T/fake/build" "$pkgdir"
(cd "$T/fake/release" && sha256sum "$pkgdir.tar.gz" >SHA256SUMS)
env -i PATH="$T/bin:$PATH" FAKE_DIR="$T/fake" GUARDARA_ROOT="$T/root" "$T/root/usr/local/lib/guardara/update.sh" >"$T/out" 2>&1
rc=$?
check '[ $rc -eq 0 ]'
check 'has "$T/out" "installed $pkgdir.tar.gz"'
check 'has "$T/fake/guardara-node.log" sync-vulndb'
check 'has "$T/fake/systemctl.log" "restart guardara-scanner.service"'
rm -rf "$T"

echo "$passed passed, $failed failed"
[ "$failed" -eq 0 ]
