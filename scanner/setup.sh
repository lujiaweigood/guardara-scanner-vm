#!/bin/bash
# Guardara scanner VM: first-boot setup, the same on AWS, Azure and Google Cloud.
#
# Each cloud's template runs this as root once the VM is up, with three settings before it:
#
#   GUARDARA_CLOUD               aws, azure or gcp
#   GUARDARA_URL                 Guardara AI's address, such as https://www.guardara.ai
#   GUARDARA_REGISTRATION_CODE   the one-time gsv_ code from the account's page in Guardara AI
#
# and on AWS three optional ones, from the template's ScanData and ScanImages (off unless "true")
# and its TokenSecret:
#
#   GUARDARA_SCAN_DATA           true: also sample this region's S3 buckets for sensitive data
#   GUARDARA_SCAN_IMAGES         true: also scan this region's ECR images and Lambda packages
#   GUARDARA_TOKEN_SECRET        the ARN of the stack's Secrets Manager secret that keeps the token
#                                for an instance that replaces this one
#
# It reads where it runs from the cloud's metadata service (account, subscription or project,
# region and instance), trades the code for the scanner's own token at Guardara AI
# (POST /api/scanner/register), and keeps the token in a root-only file. Then it installs
# Guardara Sensor from Guardara AI (checked against the release's SHA256SUMS), downloads the
# vulnerability advisories, and runs `guardara-node hosted-scan` as the guardara-scanner service.
# That service takes this account's disk scans (and on AWS, when they are on, its S3 and ECR
# scans) in this region only, and reads them here with the VM's own permissions.
#
# Running it again is safe: with the same code (or none) it keeps the token it has, and a new code
# registers the VM again. On AWS it also keeps the token in GUARDARA_TOKEN_SECRET, so an instance
# that replaces this one (the template's Auto Scaling group starts one when it fails) takes the
# token from there instead of the code, which works only once. It prints neither the code nor the
# token. Logs: the cloud's setup log
# (README.md), and `journalctl -u guardara-scanner -u guardara-scanner-update`.
set -euo pipefail

R="${GUARDARA_ROOT:-}" # tests only: install under this directory instead of /
ETC="$R/etc/guardara"
LIB="$R/usr/local/lib/guardara"
VAR="$R/var/lib/guardara"
UNITS="$R/etc/systemd/system"
TOKEN_FILE="$ETC/scanner-token"
RETRY_SECONDS="${GUARDARA_RETRY_SECONDS:-30}"
METADATA_TIMEOUT="${GUARDARA_METADATA_TIMEOUT:-5}"

log() { printf 'guardara-scanner-vm: %s\n' "$*"; }
fail() {
  log "$*" >&2
  exit 1
}

cloud="${GUARDARA_CLOUD:-}"
url="${GUARDARA_URL:-}"
code="${GUARDARA_REGISTRATION_CODE:-}"
unset GUARDARA_REGISTRATION_CODE

case "$cloud" in aws | azure | gcp) ;; *) fail "GUARDARA_CLOUD must be aws, azure or gcp" ;; esac
url="${url%/}"
[[ "$url" =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]] || fail "GUARDARA_URL must be Guardara AI's https:// address with no path"
# S3 and ECR scans, AWS only: the template grants the VM read access to them only when they are on.
scan_data="${GUARDARA_SCAN_DATA:-false}"
scan_images="${GUARDARA_SCAN_IMAGES:-false}"
for v in "$scan_data" "$scan_images"; do
  case "$v" in true | false) ;; *) fail "GUARDARA_SCAN_DATA and GUARDARA_SCAN_IMAGES must be true or false" ;; esac
done
if [ "$cloud" != aws ] && { [ "$scan_data" = true ] || [ "$scan_images" = true ]; }; then
  fail "S3 and ECR scans run on AWS only"
fi
# The token kept for a replacement instance, AWS only: the template's own secret.
token_secret="${GUARDARA_TOKEN_SECRET:-}"
if [ -n "$token_secret" ]; then
  [ "$cloud" = aws ] || fail "GUARDARA_TOKEN_SECRET is for AWS only"
  [[ "$token_secret" =~ ^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+$ ]] ||
    fail "GUARDARA_TOKEN_SECRET must be a Secrets Manager secret's ARN"
fi

umask 077
install -d -m 0755 "$ETC" "$LIB" "$VAR" "$VAR/osv" "$UNITS"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

json() { python3 -c 'import json, sys; d = json.load(sys.stdin)
for k in sys.argv[1:]: d = d[k]
print(d)' "$@"; }

# Where this VM runs: account (AWS account, Azure subscription or Google Cloud project), region
# and instance, from the cloud's metadata service.
metadata() {
  local get=(curl -fsS --retry 5 --retry-connrefused --retry-delay 2 --max-time "$METADATA_TIMEOUT")
  case "$cloud" in
    aws)
      local imds_token doc
      imds_token=$("${get[@]}" -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: 300" http://169.254.169.254/latest/api/token)
      doc=$("${get[@]}" -H "X-aws-ec2-metadata-token: $imds_token" http://169.254.169.254/latest/dynamic/instance-identity/document)
      account=$(json accountId <<<"$doc")
      region=$(json region <<<"$doc")
      instance=$(json instanceId <<<"$doc")
      ;;
    azure)
      local doc
      doc=$("${get[@]}" -H "Metadata: true" "http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01")
      account=$(json subscriptionId <<<"$doc")
      region=$(json location <<<"$doc")
      instance=$(json name <<<"$doc")
      ;;
    gcp)
      local base=http://metadata.google.internal/computeMetadata/v1 zone
      account=$("${get[@]}" -H "Metadata-Flavor: Google" "$base/project/project-id")
      zone=$("${get[@]}" -H "Metadata-Flavor: Google" "$base/instance/zone")
      zone="${zone##*/}"     # projects/123/zones/us-central1-a -> us-central1-a
      region="${zone%-*}"    # us-central1-a -> us-central1
      instance=$("${get[@]}" -H "Metadata-Flavor: Google" "$base/instance/name")
      ;;
  esac
  region=$(tr '[:upper:]' '[:lower:]' <<<"$region")
  instance=$(tr -c 'A-Za-z0-9._:/\n-' '-' <<<"$instance" | cut -c1-255)
  [ -n "$account" ] && [ -n "$region" ] || fail "the $cloud metadata service did not say where this VM runs"
}

# Trades the registration code for the scanner's token. A refusal (a wrong, used or expired
# code, or a VM in another account) stops here; a network error or a busy server is retried.
register() {
  [[ "$code" =~ ^gsv_[A-Za-z0-9_-]{32}$ ]] ||
    fail "GUARDARA_REGISTRATION_CODE is missing or malformed: make a registration code on the account's page in Guardara AI and deploy the scanner VM with it"
  CODE="$code" CLOUD="$cloud" ACCOUNT="$account" REGION="$region" INSTANCE="$instance" python3 -c '
import json, os
body = {k.lower(): os.environ[k] for k in ("CODE", "CLOUD", "ACCOUNT", "REGION")}
if os.environ["INSTANCE"]:
    body["instance"] = os.environ["INSTANCE"]
print(json.dumps(body))' >"$WORK/body"
  code=""
  local attempt status
  for attempt in $(seq 1 60); do
    status=$(curl -sS --max-time 30 -o "$WORK/reply" -w '%{http_code}' -X POST \
      -H "Content-Type: application/json" --data-binary @"$WORK/body" "$url/api/scanner/register") || status=000
    case "$status" in
      200)
        if grep -Eqx 'gas_[A-Za-z0-9_-]{32}' "$WORK/reply"; then
          install -m 0600 "$WORK/reply" "$TOKEN_FILE"
          rm -f "$WORK/body" "$WORK/reply"
          log "registered with Guardara AI ($cloud $account, $region)"
          return 0
        fi
        fail "Guardara AI's reply to the registration was not a scanner token"
        ;;
      000 | 429 | 5??) log "registration attempt $attempt: Guardara AI not reachable or busy (HTTP $status); trying again in ${RETRY_SECONDS}s" ;;
      *)
        rm -f "$WORK/body"
        fail "Guardara AI refused the registration (HTTP $status): $(json error <"$WORK/reply" 2>/dev/null || echo "no reason given")"
        ;;
    esac
    sleep "$RETRY_SECONDS"
  done
  fail "could not reach Guardara AI to register; deploy the scanner VM again with a new registration code"
}

# The token the stack's secret keeps, as "<code's sha256> <token>" (the code it came from): this is
# an instance that replaced one that registered. Not when the secret holds nothing yet, or a token
# from another code (a new code registers). Reading is retried: the instance's permissions can take
# a moment to reach a new instance.
restore() {
  [ -n "$token_secret" ] || return 1
  local attempt kept_hash="" kept_token=""
  for attempt in 1 2 3 4 5 6; do
    if aws secretsmanager get-secret-value --region "$region" --secret-id "$token_secret" \
      --query SecretString --output text >"$WORK/kept" 2>"$WORK/kept.err"; then
      read -r kept_hash kept_token <"$WORK/kept" || true
      rm -f "$WORK/kept"
      [[ "$kept_token" =~ ^gas_[A-Za-z0-9_-]{32}$ ]] || return 1
      [ -z "$code_hash" ] || [ "$kept_hash" = "$code_hash" ] || return 1
      printf '%s\n' "$kept_token" >"$WORK/token"
      install -m 0600 "$WORK/token" "$TOKEN_FILE"
      rm -f "$WORK/token"
      echo "$kept_hash" >"$ETC/registration-code.sha256"
      log "took the token this VM's stack keeps (this instance replaced one that registered)"
      return 0
    fi
    log "reading the token this VM's stack keeps, attempt $attempt: $(head -c 300 "$WORK/kept.err" | tr '\n' ' ')"
    sleep "$RETRY_SECONDS"
  done
  log "could not read the token this VM's stack keeps; registering with the code"
  return 1
}

# Keeps the token in the stack's secret for a replacement instance. If that fails, this instance
# still works; a replacement then needs a new code.
keep() {
  [ -n "$token_secret" ] || return 0
  printf '%s %s' "$code_hash" "$(cat "$TOKEN_FILE")" >"$WORK/keep"
  if aws secretsmanager put-secret-value --region "$region" --secret-id "$token_secret" \
    --secret-string "file://$WORK/keep" >/dev/null 2>"$WORK/keep.err"; then
    log "kept the token in this VM's stack (Secrets Manager), for an instance that replaces this one"
  else
    log "could not keep the token in this VM's stack ($(head -c 300 "$WORK/keep.err" | tr '\n' ' ')); if this instance is replaced, deploy the scanner VM again with a new code"
  fi
  rm -f "$WORK/keep"
}

# Tells Guardara AI the instance it now runs on, after it took the kept token: the account's page
# shows the instance that registered until then. If that fails, the VM still works.
moved() {
  [ -n "$instance" ] || return 0
  printf 'Authorization: Bearer %s\n' "$(cat "$TOKEN_FILE")" >"$WORK/auth"
  INSTANCE="$instance" python3 -c 'import json, os; print(json.dumps({"instance": os.environ["INSTANCE"]}))' >"$WORK/moved"
  local status
  status=$(curl -sS --max-time 30 -o /dev/null -w '%{http_code}' -X POST -H @"$WORK/auth" \
    -H "Content-Type: application/json" --data-binary @"$WORK/moved" "$url/api/scanner/instance") || status=000
  rm -f "$WORK/auth" "$WORK/moved"
  case "$status" in
    2??) log "told Guardara AI it now runs on $instance" ;;
    *) log "could not tell Guardara AI it now runs on $instance (HTTP $status); the account's page shows the instance that registered" ;;
  esac
}

metadata
# A code this VM hasn't used yet registers it (again: Replace it in Guardara AI hands out a new
# code); without one, or with the code it already used, it keeps the token it has, or on AWS the
# token its stack keeps.
code_hash=""
[ -z "$code" ] || code_hash=$(printf '%s' "$code" | sha256sum | cut -d' ' -f1)
if [ -s "$TOKEN_FILE" ] && { [ -z "$code_hash" ] || [ "$code_hash" = "$(cat "$ETC/registration-code.sha256" 2>/dev/null)" ]; }; then
  log "already registered; keeping the token in $TOKEN_FILE"
elif restore; then
  moved
else
  register
  echo "$code_hash" >"$ETC/registration-code.sha256"
  keep
fi

# What `guardara-node hosted-scan` reads. On AWS it scans the instances of its own account with
# its instance role (and, when they are on, its S3 buckets and ECR images); on Azure and Google
# Cloud, GUARDARA_HOSTED_DISK_IN_PLACE=1 has it scan its own subscription or project with its
# managed identity or service account.
{
  echo "# Guardara scanner VM settings (scanner/setup.sh). The token is in $TOKEN_FILE, not here."
  echo "GUARDARA_URL=$url"
  echo "GUARDARA_SCANNER_API_URL=$url/api/scanner"
  if [ "$cloud" = aws ]; then echo "AWS_REGION=$region"; else echo "GUARDARA_HOSTED_DISK_IN_PLACE=1"; fi
  echo "GUARDARA_HOSTED_REGION=$region"
  echo "GUARDARA_HOSTED_CONFIG=0"
  echo "GUARDARA_HOSTED_DISKS=1"
  echo "GUARDARA_HOSTED_DISK_CLOUD=$cloud"
  if [ "$scan_data" = true ]; then echo "GUARDARA_HOSTED_DATA=1"; else echo "GUARDARA_HOSTED_DATA=0"; fi
  if [ "$scan_images" = true ]; then echo "GUARDARA_HOSTED_IMAGES=1"; else echo "GUARDARA_HOSTED_IMAGES=0"; fi
  echo "GUARDARA_OSV_DIR=/var/lib/guardara/osv"
  echo "HOSTED_SCAN_POLL_SECONDS=60"
} >"$ETC/scanner.env"
chmod 0644 "$ETC/scanner.env"

# The service's entry point: reads the token from its root-only file when it starts.
cat >"$LIB/run.sh" <<'EOF'
#!/bin/sh
set -eu
R="${GUARDARA_ROOT:-}"
GUARDARA_SCANNER_TOKEN=$(cat "$R/etc/guardara/scanner-token")
export GUARDARA_SCANNER_TOKEN
exec "$R/usr/local/bin/guardara-node" hosted-scan
EOF

# Installs the latest Guardara Sensor package when it changed (checked against the release's
# SHA256SUMS), refreshes the advisories once a day, and restarts the scanner when either changed.
cat >"$LIB/update.sh" <<'EOF'
#!/bin/sh
set -eu
R="${GUARDARA_ROOT:-}"
# shellcheck source=/dev/null
. "$R/etc/guardara/scanner.env"
case "$(uname -m)" in aarch64 | arm64) ARCH=arm64 ;; *) ARCH=x64 ;; esac
umask 077
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
printf 'Authorization: Bearer %s\n' "$(cat "$R/etc/guardara/scanner-token")" >"$WORK/auth"
# curl sends the header to Guardara AI only, not to the download it redirects to.
get() { curl -fsSL --retry 3 --retry-delay 10 -H @"$WORK/auth" -o "$2" "$GUARDARA_URL/api/downloads/node/latest/$1"; }
changed=0
get SHA256SUMS "$WORK/SHA256SUMS"
PKG=$(awk '{print $2}' "$WORK/SHA256SUMS" | sed 's/^[*]//' | grep -E "^guardara-node-v[0-9][^ ]*-linux-${ARCH}[.]tar[.]gz$" | head -n 1)
[ -n "$PKG" ] || { echo "guardara-scanner: no $ARCH package in the latest release" >&2; exit 1; }
SUM=$(grep " [*]\{0,1\}$PKG$" "$WORK/SHA256SUMS")
if [ ! -x "$R/usr/local/bin/guardara-node" ] || [ "$(cat "$R/var/lib/guardara/package" 2>/dev/null)" != "$SUM" ]; then
  get "$PKG" "$WORK/$PKG"
  (cd "$WORK" && echo "$SUM" | sha256sum -c -)
  tar -xzf "$WORK/$PKG" -C "$WORK"
  install -d -m 0755 "$R/usr/local/bin"
  install -m 0755 "$WORK/$(basename "$PKG" .tar.gz)/guardara-node" "$R/usr/local/bin/guardara-node"
  echo "$SUM" >"$R/var/lib/guardara/package"
  echo "guardara-scanner: installed $PKG"
  changed=1
fi
if [ "$changed" = 1 ] || [ -z "$(find "$R/var/lib/guardara/advisories.stamp" -mmin -1200 2>/dev/null)" ]; then
  "$R/usr/local/bin/guardara-node" sync-vulndb "$R$GUARDARA_OSV_DIR" Ubuntu "Debian:12" "Debian:13" "Amazon Linux" "Red Hat" npm PyPI Go
  touch "$R/var/lib/guardara/advisories.stamp"
  changed=1
fi
if [ "$changed" = 1 ] && systemctl is-enabled --quiet guardara-scanner.service; then systemctl restart guardara-scanner.service; fi
EOF
chmod 0755 "$LIB/run.sh" "$LIB/update.sh"

cat >"$UNITS/guardara-scanner.service" <<'EOF'
[Unit]
Description=Guardara scanner VM (this account's disk scans)
After=network-online.target
Wants=network-online.target
ConditionPathExists=/usr/local/bin/guardara-node

[Service]
EnvironmentFile=/etc/guardara/scanner.env
ExecStart=/usr/local/lib/guardara/run.sh
Restart=always
RestartSec=60
Nice=10

[Install]
WantedBy=multi-user.target
EOF

cat >"$UNITS/guardara-scanner-update.service" <<'EOF'
[Unit]
Description=Update Guardara's scanner and its vulnerability advisories
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/lib/guardara/update.sh
TimeoutStartSec=1h
EOF

cat >"$UNITS/guardara-scanner-update.timer" <<'EOF'
[Unit]
Description=Update Guardara's scanner every 6 hours

[Timer]
OnBootSec=10min
OnUnitActiveSec=6h
RandomizedDelaySec=10min

[Install]
WantedBy=timers.target
EOF
chmod 0644 "$UNITS"/guardara-scanner*

systemctl daemon-reload
systemctl enable guardara-scanner.service guardara-scanner-update.timer
# The first install; if it fails (Guardara AI or the download not reachable yet), the timer tries again.
for attempt in 1 2 3 4 5; do
  if "$LIB/update.sh"; then break; fi
  log "install attempt $attempt failed; trying again in ${RETRY_SECONDS}s"
  sleep "$RETRY_SECONDS"
done
systemctl start guardara-scanner-update.timer
systemctl start guardara-scanner.service || log "the scanner starts once Guardara Sensor is installed (guardara-scanner-update.timer)"
kinds="disk"
[ "$scan_data" = true ] && kinds="$kinds, S3"
[ "$scan_images" = true ] && kinds="$kinds, ECR"
log "set up: the guardara-scanner service takes this $cloud account's scans ($kinds) in $region"
