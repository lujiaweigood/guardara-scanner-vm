# AGENTS.md — working on guardara-scanner-vm

Context for AI coding agents and new engineers.

## What this is

The templates for the optional Guardara scanner VM: one VM in a customer's own AWS account, Azure
subscription or Google Cloud project that takes that account's disk scans for Guardara AI
(`lujiaweigood/guardara`). The VM registers with a one-time `gsv_` code from the account's page,
gets its own `gas_` scanner token, installs Guardara Sensor (`lujiaweigood/guardara-standalone`)
and runs `guardara-node hosted-scan` with `GUARDARA_HOSTED_DISKS=1`.

- `scanner/setup.sh`: the first-boot setup, the same on every cloud. Edit it here only.
- `aws/`, `azure/`, `gcp/`: the template sources. `tools/render.py` puts setup.sh into each and
  writes `dist/`, which is committed and released as is.
- Guardara AI vendors `dist/` (the console's `scripts/vendor-scanner-vm.sh`, into
  `server/assets/scanner-vm` with a `SOURCE` file naming the commit), serves it as
  `/api/downloads/scanner-vm/{aws-scanner-vm.yaml,azure-scanner-vm.json,gcp-scanner-vm.tar.gz}`, and
  its commands (`shared/scannerVm.ts` in the console) pass `RegistrationCode`/`GuardaraUrl` (AWS),
  `registrationCode`/`guardaraUrl` (Azure) and `project`/`region`/`registration_code`/`guardara_url`
  (Terraform). Keep those names, the asset names and the `guardara-scanner-vm-gcp/` directory in the
  tarball, or change the console with them.

## Build and test

```
tools/render.py && tools/render.py --check
tests/setup_test.sh
python3 tests/check_templates.py
shellcheck scanner/setup.sh tests/setup_test.sh
cfn-lint dist/aws-scanner-vm.yaml
(cd dist/guardara-scanner-vm-gcp && terraform fmt -check && terraform init -backend=false && terraform validate)
```

CI (`.github/workflows/ci.yml`) runs all of these. A `v*` tag, pushed or made by
publishing a release on GitHub's Releases page, publishes the release assets
(`.github/workflows/release.yml`); releasing needs the owner's go-ahead.

## Rules

- **The code and the token are secrets.** setup.sh never puts them on a command line or in a log:
  the code goes in a request body file, the token in a root-only file (0600) and a header file,
  and on AWS in the stack's own Secrets Manager secret (written from a file, never an argument).
  Never print, commit or paste a real `gsv_` or `gas_` value; the tests use obvious fakes.
- **Least privilege.** The VM's permissions are what disk scanning needs, scoped to the region,
  to resources tagged or labelled `guardara-scan=true`, and to attaching to itself (on AWS, the
  instance its Auto Scaling group tags with the stack's name). Don't widen them without saying
  why in the PR.
- **No inbound access**, outbound web only.
- **A new code must reach the VM**: AWS replaces the instance (a new launch template version
  rolls the Auto Scaling group), Google Cloud replaces it (startup script), Azure re-runs setup
  (CustomScript extension with a new `forceUpdateTag`). Keep that true when you change how setup runs.
- **A replacement must not need a new code** (AWS): the VM keeps its token in the stack's
  `TokenSecret` and a new instance takes it from there. Don't change `TokenSecret`'s properties in
  a later version: CloudFormation would reset the secret and the next replacement couldn't register.
- No secrets in code, logs, commits, PRs or chat.

## Conventions

- Branches `claude/<topic>` or `codex/<topic>`; one focused PR per change. The owner merges.
- Commit messages say what changed and why, in plain language.
- The README is the customer's page (the console links to it): keep its deploy, replace and remove
  steps in step with the templates.
