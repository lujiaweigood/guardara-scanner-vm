#!/bin/bash
# Guardara scanner VM: first-boot setup, the same on AWS, Azure and Google Cloud.
#
# Each cloud's template runs this as root once the VM is up, with three settings before it:
#
#   GUARDARA_CLOUD               aws, azure or gcp
#   GUARDARA_URL                 Guardara AI's address, such as https://www.guardara.ai
#   GUARDARA_REGISTRATION_CODE   the one-time gsv_ code from the account's page in Guardara AI
#
# and on AWS four optional ones, from the template's ScanData and ScanImages (off unless "true"),
# its TokenSecret and its GuardaraRoleName:
#
#   GUARDARA_SCAN_DATA           true: also sample this region's S3 buckets for sensitive data
#   GUARDARA_SCAN_IMAGES         true: also scan this region's ECR images and Lambda packages
#   GUARDARA_TOKEN_SECRET        the ARN of the stack's Secrets Manager secret that keeps the token
#                                for an instance that replaces this one
#   GUARDARA_ON_DEMAND           true: run only while there are scans to do. Guardara AI starts the
#                                VM through the account's role (it sets the Auto Scaling group to
#                                one instance); when Guardara AI lets it sleep, it ends its own
#                                instance and lowers the group to none. false: keep running.
#                                Unset (Azure, Google Cloud): Guardara AI isn't told either way.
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

# GUARDARA_ROOT, tests only: install under this directory instead of /.
R="${GUARDARA_ROOT:-}"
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
# On demand, AWS only: the template lets Guardara AI's role start the VM's group and the VM end
# its own instance.
on_demand="${GUARDARA_ON_DEMAND:-}"
case "$on_demand" in "" | false) ;; true) [ "$cloud" = aws ] || fail "on-demand scanner VMs run on AWS only" ;; *) fail "GUARDARA_ON_DEMAND must be true or false" ;; esac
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
      # projects/123/zones/us-central1-a -> us-central1-a -> us-central1
      zone="${zone##*/}"
      region="${zone%-*}"
      instance=$("${get[@]}" -H "Metadata-Flavor: Google" "$base/instance/name")
      ;;
  esac
  region=$(tr '[:upper:]' '[:lower:]' <<<"$region")
  instance=$(tr -c 'A-Za-z0-9._:/\n-' '-' <<<"$instance" | cut -c1-255)
  [ -n "$account" ] && [ -n "$region" ] || fail "the $cloud metadata service did not say where this VM runs"
}

# Trades the registration code for the scanner's token. A refusal (a wrong, used or expired
# code, or a VM in another account) stops here; a network error or a busy server is retried.
# Each try names this VM's registration attempt (a random ID kept on disk until it registers):
# when Guardara AI used the code but its reply never arrived, the same attempt may register again
# for 15 minutes, and gets a new token.
register() {
  [[ "$code" =~ ^gsv_[A-Za-z0-9_-]{32}$ ]] ||
    fail "GUARDARA_REGISTRATION_CODE is missing or malformed: make a registration code on the account's page in Guardara AI and deploy the scanner VM with it"
  local a="$ETC/registration-attempt"
  [ -s "$a" ] || head -c 18 /dev/urandom | base64 | tr '+/' '-_' >"$a"
  CODE="$code" ATTEMPT="$(cat "$a")" body cloud="$cloud" account="$account" region="$region" >"$WORK/body"
  code=""
  local attempt status
  for attempt in $(seq 1 60); do
    status=$(curl -sS --max-time 30 -o "$WORK/reply" -w '%{http_code}' -X POST \
      -H "Content-Type: application/json" --data-binary @"$WORK/body" "$url/api/scanner/register") || status=000
    case "$status" in
      200)
        if grep -Eqx 'gas_[A-Za-z0-9_-]{32}' "$WORK/reply"; then
          install -m 0600 "$WORK/reply" "$TOKEN_FILE"
          rm -f "$WORK/body" "$WORK/reply" "$a"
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
kept() { aws secretsmanager get-secret-value --region "$region" --secret-id "$token_secret" --query SecretString --output text; }
restore() {
  [ -n "$token_secret" ] || return 1
  local attempt kept_hash="" kept_token=""
  for attempt in 1 2 3 4 5 6; do
    if kept >"$WORK/kept" 2>"$WORK/kept.err"; then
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

# Keeps the token in the stack's secret for a replacement instance, and reads it back to be sure:
# the code is used up, so a replacement can only take the token from there. Tried six times, a
# little longer apart each time (the instance's permissions can take a moment to reach it). If it
# still fails, this instance works; a replacement then needs a new code.
keep() {
  [ -n "$token_secret" ] || return 0
  printf '%s %s' "$code_hash" "$(cat "$TOKEN_FILE")" >"$WORK/keep"
  local attempt
  for attempt in 1 2 3 4 5 6; do
    if aws secretsmanager put-secret-value --region "$region" --secret-id "$token_secret" \
      --secret-string "file://$WORK/keep" >/dev/null 2>"$WORK/keep.err" &&
      [ "$(kept 2>"$WORK/keep.err")" = "$(cat "$WORK/keep")" ]; then
      rm -f "$WORK/keep"
      log "kept the token in this VM's stack (Secrets Manager), for an instance that replaces this one"
      return 0
    fi
    sleep $((RETRY_SECONDS * attempt))
  done
  rm -f "$WORK/keep"
  log "WARNING: could not keep the token in this VM's stack ($(head -c 300 "$WORK/keep.err" | tr '\n' ' ')); if this instance is replaced, deploy the scanner VM again with a new code"
}

# Tells Guardara AI the instance it now runs on, after it took the kept token: the account's page
# shows the instance that registered until then. If that fails, the VM still works.
moved() {
  [ -n "$instance" ] || return 0
  printf 'Authorization: Bearer %s\n' "$(cat "$TOKEN_FILE")" >"$WORK/auth"
  body >"$WORK/moved"
  local status
  status=$(curl -sS --max-time 30 -o /dev/null -w '%{http_code}' -X POST -H @"$WORK/auth" \
    -H "Content-Type: application/json" --data-binary @"$WORK/moved" "$url/api/scanner/instance") || status=000
  rm -f "$WORK/auth" "$WORK/moved"
  case "$status" in
    2??) log "told Guardara AI it now runs on $instance" ;;
    *) log "could not tell Guardara AI it now runs on $instance (HTTP $status); the account's page shows the instance that registered" ;;
  esac
}

# The Auto Scaling group this instance runs in (on demand): Guardara AI starts the VM through it.
# The instance role may describe instances, and the group tags its own. Without it the VM keeps
# running.
scaling_group() {
  local attempt
  for attempt in 1 2 3 4 5 6; do
    if aws ec2 describe-instances --region "$region" --instance-ids "$instance" --output text \
      --query "Reservations[0].Instances[0].Tags[?Key=='aws:autoscaling:groupName'].Value | [0]" >"$WORK/group" 2>"$WORK/group.err"; then
      group=$(tr -d '[:space:]' <"$WORK/group")
      if [[ "$group" =~ ^[A-Za-z0-9._-]{1,255}$ ]] && [ "$group" != None ]; then
        log "runs on demand, in the Auto Scaling group $group"
        return 0
      fi
    fi
    log "finding this instance's Auto Scaling group, attempt $attempt: $(head -c 200 "$WORK/group.err" | tr '\n' ' ')"
    sleep "$RETRY_SECONDS"
  done
  log "could not find this instance's Auto Scaling group; the VM keeps running instead of running on demand"
  group="" on_demand=false
}

# A request body for Guardara AI (register, instance): the given name=value pairs, the instance,
# and how the VM runs (on demand in its group, or kept running; a VM that doesn't say, on Azure
# and Google Cloud, keeps running), leaving out what is empty. CODE and ATTEMPT come from the
# environment, never the command line.
body() {
  python3 -c '
import json, os, sys
b = dict(a.split("=", 1) for a in sys.argv[1:])
b.update((k.lower(), os.environ.get(k, "")) for k in ("CODE", "ATTEMPT"))
b = {k: v for k, v in b.items() if v}
if "onDemand" in b:
    b["onDemand"] = b["onDemand"] == "true"
print(json.dumps(b))' "$@" instance="$instance" onDemand="$on_demand" group="$group"
}

metadata
group=""
[ "$on_demand" != true ] || scaling_group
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
place="GUARDARA_HOSTED_DISK_IN_PLACE=1" data=0 images=0
[ "$cloud" != aws ] || place="AWS_REGION=$region"
[ "$scan_data" != true ] || data=1
[ "$scan_images" != true ] || images=1
cat >"$ETC/scanner.env" <<EOF
# Guardara scanner VM settings (scanner/setup.sh). The token is in $TOKEN_FILE, not here.
GUARDARA_URL=$url
GUARDARA_SCANNER_API_URL=$url/api/scanner
$place
GUARDARA_HOSTED_REGION=$region
GUARDARA_HOSTED_CONFIG=0
GUARDARA_HOSTED_DISKS=1
GUARDARA_HOSTED_DISK_CLOUD=$cloud
GUARDARA_HOSTED_DATA=$data
GUARDARA_HOSTED_IMAGES=$images
GUARDARA_OSV_DIR=/var/lib/guardara/osv
HOSTED_SCAN_POLL_SECONDS=60
EOF
[ "$on_demand" != true ] || cat >>"$ETC/scanner.env" <<EOF
HOSTED_SCAN_UNTIL_IDLE_SECONDS=180
HOSTED_SCAN_RUN_LIMIT_SECONDS=7200
GUARDARA_INSTANCE=$instance
GUARDARA_SCAN_DEPLOYMENT=$group
EOF
chmod 0644 "$ETC/scanner.env"

# The service's entry point: reads the token from its root-only file when it starts. On demand,
# hosted-scan asks Guardara AI to sleep once it has had nothing to scan for 3 minutes, and at its
# time limit (2 hours from boot, so a restart for a new release doesn't start the count again) it
# takes no new job, finishes its scan and asks again. Started again past its limit, it gets 0 (a
# Guardara Sensor from before 0 was allowed exits, and the service tries again until the limit
# timer ends the instance): it takes no job at all and asks at once. When Guardara AI
# lets it, it exits with status 3 and sleep.sh ends the instance.
cat >"$LIB/run.sh" <<'EOF'
#!/bin/sh
set -eu
R="${GUARDARA_ROOT:-}"
GUARDARA_SCANNER_TOKEN=$(cat "$R/etc/guardara/scanner-token")
export GUARDARA_SCANNER_TOKEN
[ -n "${HOSTED_SCAN_RUN_LIMIT_SECONDS:-}" ] || exec "$R/usr/local/bin/guardara-node" hosted-scan
read -r up _ <"${GUARDARA_UPTIME:-/proc/uptime}"
left=$((HOSTED_SCAN_RUN_LIMIT_SECONDS - ${up%%.*}))
[ "$left" -gt 0 ] || left=0
HOSTED_SCAN_RUN_LIMIT_SECONDS=$left
export HOSTED_SCAN_RUN_LIMIT_SECONDS
status=0
"$R/usr/local/bin/guardara-node" hosted-scan || status=$?
[ "$status" -eq 3 ] || exit "$status"
exec "$R/usr/local/lib/guardara/sleep.sh" sleep
EOF

# Ends this on-demand instance through its Auto Scaling group, which goes down to none. sleep:
# Guardara AI let it sleep. limit (a timer, 3 hours 15 minutes after boot): it stops the scanner
# first (which hands back its job and deletes what its scan made); Guardara AI starts a fresh
# instance for what still waits. After sleep it waits for the instance to shut down, so the service
# doesn't start the scanner again before then.
cat >"$LIB/sleep.sh" <<'EOF'
#!/bin/sh
set -eu
R="${GUARDARA_ROOT:-}"
. "$R/etc/guardara/scanner.env"
case "${1:-}" in
  sleep) ;;
  limit) systemctl stop guardara-scanner.service ;;
  *) echo "usage: sleep.sh sleep|limit" >&2; exit 2 ;;
esac
echo "guardara-scanner: ending instance $GUARDARA_INSTANCE ($1)"
if ! aws autoscaling terminate-instance-in-auto-scaling-group --region "$AWS_REGION" \
  --instance-id "$GUARDARA_INSTANCE" --should-decrement-desired-capacity >/dev/null; then
  [ "$1" = sleep ] || systemctl start guardara-scanner.service
  exit 1
fi
[ "$1" = limit ] || sleep "${GUARDARA_SLEEP_WAIT:-600}"
EOF

# Installs the latest Guardara Sensor package when it changed, refreshes the advisories once a day,
# and restarts the scanner when either changed. It reads which release is the latest, then takes
# everything from that one release: its SHA256SUMS, which must carry Guardara's Ed25519 release
# signature (SHA256SUMS.sig, over "guardara-release-signature-v1", the version and SHA256SUMS:
# guardara-standalone internal/release), and the package SHA256SUMS names. A release older than
# the one installed is not installed. Whatever fails, the installed scanner keeps running. The key
# is the one guardara-standalone's internal/release/keys.go trusts; a new key needs a new template.
# curl sends the header to Guardara AI only, not to the download it redirects to.
cat >"$LIB/update.sh" <<'EOF'
#!/bin/sh
set -eu
R="${GUARDARA_ROOT:-}"
. "$R/etc/guardara/scanner.env"
case "$(uname -m)" in aarch64 | arm64) ARCH=arm64 ;; *) ARCH=x64 ;; esac
umask 077
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
printf 'Authorization: Bearer %s\n' "$(cat "$R/etc/guardara/scanner-token")" >"$WORK/auth"
get() { curl -fsSL --retry 3 --retry-delay 10 -H @"$WORK/auth" -o "$WORK/$2" "$GUARDARA_URL/api/downloads/node/$1/$2"; }
changed=0
get latest SHA256SUMS
PKG=$(awk '{print $2}' "$WORK/SHA256SUMS" | sed 's/^[*]//' | grep -E "^guardara-node-v[0-9][^ ]*-linux-${ARCH}[.]tar[.]gz$" | head -n 1)
[ -n "$PKG" ] || { echo "guardara-scanner: no $ARCH package in the latest release" >&2; exit 1; }
VER=${PKG#guardara-node-}
VER=${VER%-linux-*}
get "$VER" SHA256SUMS
SUM=$(grep " [*]\{0,1\}$PKG$" "$WORK/SHA256SUMS")
OLD=$(cat "$R/var/lib/guardara/version" 2>/dev/null || echo v0)
if [ -x "$R/usr/local/bin/guardara-node" ] && [ "$(cat "$R/var/lib/guardara/package" 2>/dev/null)" = "$SUM" ]; then :
elif [ "$(printf '%s\n' "$OLD" "$VER" | sort -V | tail -n 1)" != "$VER" ]; then
  echo "guardara-scanner: kept $OLD; the latest release, $VER, is older" >&2
else
  get "$VER" SHA256SUMS.sig
  sed -n 's/.*"signature": "\(.*\)".*/\1/p' "$WORK/SHA256SUMS.sig" | base64 -d >"$WORK/sig"
  printf 'guardara-release-signature-v1\n%s\n' "$VER" | cat - "$WORK/SHA256SUMS" >"$WORK/msg"
  echo MCowBQYDK2VwAyEACRD3lhVbdgPCUo1K65U/yzXBc6y8aRJHEgN5OX344jY= | base64 -d >"$WORK/key"
  openssl pkeyutl -verify -pubin -keyform DER -inkey "$WORK/key" -rawin -in "$WORK/msg" -sigfile "$WORK/sig"
  get "$VER" "$PKG"
  (cd "$WORK" && echo "$SUM" | sha256sum -c -)
  tar -xzf "$WORK/$PKG" -C "$WORK"
  install -d -m 0755 "$R/usr/local/bin"
  install -m 0755 "$WORK/$(basename "$PKG" .tar.gz)/guardara-node" "$R/usr/local/bin/guardara-node"
  echo "$SUM" >"$R/var/lib/guardara/package"
  echo "$VER" >"$R/var/lib/guardara/version"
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
chmod 0755 "$LIB/run.sh" "$LIB/update.sh" "$LIB/sleep.sh"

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
TimeoutStopSec=5min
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
cat >"$UNITS/guardara-scanner-limit.service" <<'EOF'
[Unit]
Description=End Guardara's on-demand scanner VM at its time limit

[Service]
Type=oneshot
ExecStart=/usr/local/lib/guardara/sleep.sh limit
TimeoutStartSec=10min
EOF

cat >"$UNITS/guardara-scanner-limit.timer" <<'EOF'
[Unit]
Description=End Guardara's on-demand scanner VM after 3h15m

[Timer]
OnBootSec=3h15min
AccuracySec=1min
EOF
chmod 0644 "$UNITS"/guardara-scanner*

systemctl daemon-reload
systemctl enable guardara-scanner.service guardara-scanner-update.timer
# On demand only: a backstop past the 2-hour limit hosted-scan keeps, and before Guardara AI's own
# stop at 3 hours 30 minutes.
[ "$on_demand" != true ] || systemctl start guardara-scanner-limit.timer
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
how="keeps running"
[ "$on_demand" != true ] || how="runs while Guardara AI has scans for it"
log "set up: the guardara-scanner service takes this $cloud account's scans ($kinds) in $region; it $how"
