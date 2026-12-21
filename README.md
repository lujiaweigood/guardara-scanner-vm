# Guardara scanner VM

An optional disk scanner for a cloud account connected to [Guardara AI](https://www.guardara.ai): one
small VM in your own AWS account, Azure subscription or Google Cloud project. It snapshots the
disks of the VMs in its region, reads the snapshots there with its own permissions, deletes them,
and sends Guardara AI the results only (packages, vulnerabilities, OS configuration checks, leaked
keys, malware indicators). Disk contents never leave your account. On AWS it can also take the
account's S3 and ECR scans, the same way ([below](#s3-and-ecr-scans-aws-optional)), and it can run
only while it has scans to do ([below](#on-demand-aws)).

Without it, Guardara AI still scans the account's configuration, and Guardara's own scanners take
its disk scans where Guardara runs them. With a scanner VM the disk scans run in your account
instead. You don't install anything on your own VMs.

| | AWS | Azure | Google Cloud |
| --- | --- | --- | --- |
| Template | `aws-scanner-vm.yaml` (CloudFormation) | `azure-scanner-vm.json` (ARM, subscription scope) | `gcp-scanner-vm.tar.gz` (Terraform) |
| The VM | EC2 `t3.medium` (Amazon Linux 2023) | `Standard_B2s` (Ubuntu 24.04) | `e2-medium` (Ubuntu 24.04) |
| Scans as | its instance role | its system-assigned managed identity | its own service account |
| Network | a VPC of its own; outbound HTTPS only | a VNet of its own; outbound HTTP(S) only | a VPC network of its own; outbound HTTP(S) only |
| Inbound access | none (Session Manager works) | none | none (OS Login, no project SSH keys) |
| If it fails | an Auto Scaling group of one starts a new instance, which carries on with the token its stack keeps | Azure restarts it, with its disk | Compute Engine restarts it, with its disk |
| Runs | only while it has scans to do, with `GuardaraRoleName`; otherwise all the time | all the time | all the time |

Your cloud bills you for the VM, its disk and its temporary snapshots, and on AWS for the Secrets
Manager secret that keeps its token. On AWS, on demand, the instance and its disk exist only while
it scans. Each template lets you pick a bigger size.

## Deploy it

1. In Guardara AI, open the cloud account's page and find **Scanner VM (optional)**. Pick the
   region to scan and choose **Show the setup command**. The command carries a one-time
   registration code that works for 24 hours.
2. Copy the commands the page shows and run them in the cloud's own shell (AWS CloudShell, Azure
   Cloud Shell in Bash, or Google Cloud Shell). They look like this:

   **AWS**

   ```sh
   curl -fsSLO https://github.com/lujiaweigood/guardara-scanner-vm/releases/latest/download/aws-scanner-vm.yaml
   aws cloudformation deploy --region <region> --stack-name guardara-scanner-vm \
     --template-file aws-scanner-vm.yaml --capabilities CAPABILITY_IAM \
     --parameter-overrides RegistrationCode=<code> GuardaraUrl=https://www.guardara.ai \
       GuardaraRoleName=GuardaraComplianceScanRole
   ```

   **Azure**

   ```sh
   curl -fsSLO https://github.com/lujiaweigood/guardara-scanner-vm/releases/latest/download/azure-scanner-vm.json
   az account set --subscription <subscription-id>
   az deployment sub create --name guardara-scanner-vm --location <region> \
     --template-file azure-scanner-vm.json \
     --parameters registrationCode=<code> guardaraUrl=https://www.guardara.ai
   ```

   **Google Cloud**

   ```sh
   curl -fsSL https://github.com/lujiaweigood/guardara-scanner-vm/releases/latest/download/gcp-scanner-vm.tar.gz | tar -xz && cd guardara-scanner-vm-gcp
   terraform init -input=false
   terraform apply -var project=<project-id> -var region=<region> \
     -var registration_code=<code> -var guardara_url=https://www.guardara.ai
   ```

   Keep the `guardara-scanner-vm-gcp` directory: its `terraform.tfstate` is how you replace or
   remove the VM later. Cloud Shell keeps your home directory.

3. When the VM first starts it reads where it runs from the cloud's metadata service, trades the
   code for its own scanner token at Guardara AI, installs Guardara Sensor (the release's
   `SHA256SUMS` must carry Guardara's release signature, and the package must match it), downloads
   the vulnerability advisories and starts. This takes a few minutes. The account's page then
   shows **Scanner VM in &lt;region&gt;**, and the account's disk scans run on it.

The registration works only from the account it was made for: a VM in another account, subscription
or project is refused, and the code stays usable for the right one.

### S3 and ECR scans (AWS, optional)

On AWS the same VM can also take the account's S3 and ECR scans in its region, so they run in your
account too: add `ScanData=true` (sample the S3 buckets for sensitive data) and `ScanImages=true`
(scan the ECR images, and the Lambda packages, that run in the region) to `--parameter-overrides`.
Both are off unless you turn them on. Turn them on in Guardara AI as well (the account's S3 and ECR
scans), or the VM has nothing of that kind to take. With `ScanImages=true`, pick at least
`t3.large` (`InstanceType=t3.large`): the image scanner keeps its own copy of the vulnerability
advisories in memory, beside the disk scanner's.

Changing either one changes the VM's setup, so AWS replaces the instance. The new instance carries
on with the token its stack keeps ([If it fails](#if-it-fails)), so you don't need a new code.

### On demand (AWS)

With `GuardaraRoleName` (the role the account gave Guardara AI, `GuardaraComplianceScanRole` unless
you named it otherwise; the page's command adds it), the VM runs only while it has scans to do:

- **Guardara AI starts it.** When one of its scans is queued and it is not running, Guardara AI
  assumes that role, with the account's External ID, and sets the VM's Auto Scaling group to one
  instance. The stack lets the role do that and nothing else: `autoscaling:SetDesiredCapacity`,
  on this stack's group only (its ARN, and the group's tag `guardara-scanner-vm=<stack name>`). The
  group holds one instance at most, so the role can start one VM, or stop it.
- **It stops itself.** Once it has found nothing to scan for 3 minutes, the VM asks Guardara AI
  whether it may stop. Guardara AI says no while one of its scans is still queued. On a yes, the VM
  ends its own instance and lowers its group to none
  (`terminate-instance-in-auto-scaling-group --should-decrement-desired-capacity`, its own group
  only). Its instance and disk are deleted.
- **Time limits.** Two hours after it starts it takes no new scan, finishes the one it has and
  stops; Guardara AI starts a fresh instance for anything still queued. The two hours count from
  the instance's start, so a scanner restarted later (for a new Guardara Sensor) gets no more. If
  it can't reach Guardara AI then, it takes no new scan and keeps asking. At 3 hours 15 minutes a
  timer (`guardara-scanner-limit.timer`) stops the scanner, which hands back its scan and deletes
  what the scan made, then ends the instance and lowers its group to none. Guardara AI itself sets
  the group to none once the VM's instance has run 3 hours 30 minutes, even if the instance failed
  to end itself.
- **If something goes wrong.** Guardara AI sets the group to one instance again every 5 minutes
  until the VM says it is running. If it hasn't after 30 minutes (an instance that can't launch, or
  can't reach Guardara AI), Guardara AI sets the group back to none and tries again later. After
  each failure in a row it waits longer: 5 minutes, then 10, 20 and so on, up to 4 hours. The
  account's page shows why it could not start the VM (the role can't be assumed, or may not start
  it), without the role's ARN, account IDs or the External ID. A scan cut short leaves no snapshots
  or volumes for long: what the scans make is tagged with the VM's Auto Scaling group
  (`guardara-scan-deployment`), and the next instance deletes what an ended instance of the same
  group left, after 2 hours. It never touches an attached volume, or another group's.

Each start is a new instance: it takes the token its stack keeps, installs the latest Guardara
Sensor and the advisories, and is scanning within a few minutes.

Without `GuardaraRoleName` the VM keeps running, as before. To move a VM to on demand, or back,
deploy its stack again with or without `GuardaraRoleName` (no new code needed): AWS replaces the
instance, and the new one tells Guardara AI how it runs.

## What it is allowed to do

The templates give the VM only what disk scanning needs:

- **AWS**: describe instances, volumes and snapshots in its region; make snapshots and volumes
  tagged `guardara-scan` and delete only those; attach them only to the instance its Auto Scaling
  group runs (the group tags it `guardara-scanner-vm=<stack name>`; the VM can tag only the
  snapshots and volumes it makes); use KMS keys through EC2 for encrypted volumes; read and write
  its own token secret (the stack's `TokenSecret`, nothing else in Secrets Manager); and the IAM
  reads that tell Guardara AI whose access key it found on a disk (`GetAccessKeyLastUsed`, the
  user's and groups' policies). `AmazonSSMManagedInstanceCore` lets you reach it with Session
  Manager. Only with `ScanData=true`: list the buckets and their
  public access block and read their objects (`s3:GetObject`), using KMS keys through S3. Only with
  `ScanImages=true`: pull ECR images in its region, list ECS tasks and Lambda functions there and
  read their code and layers, using KMS keys through ECR. Nothing it reads is written anywhere.
  Only with `GuardaraRoleName` (on demand): the instance may end itself in its own Auto Scaling
  group, and the named role may set that group's size (none or one instance), nothing else.
- **Azure**: two custom roles. *Guardara Scanner VM Disk Reader* (read VMs and disks) on the
  subscription, and *Guardara Scanner VM Disk Operator* (make, attach and delete snapshots and
  disks) on the scanner's own resource group only.
- **Google Cloud**: a custom role `guardaraScannerVm` on the project: list instances and disks,
  make and delete snapshots and disks, attach disks to itself, and read service account keys and the
  project's IAM policy (to tell Guardara AI whose key it found on a disk).

It accepts no inbound connections. It talks to Guardara AI (to register, ask for scan jobs and
send results), to GitHub (Guardara Sensor's release, through Guardara AI's download links), to the
vulnerability advisory sources, and to the cloud's own APIs.

## If it fails

- **AWS**: the instance runs in an Auto Scaling group of one, in either of two Availability Zones.
  When it stops, is terminated or fails its EC2 status checks, the group starts a new instance in
  its place. The code works only once, so when the VM registers it keeps its scanner token in the
  stack's Secrets Manager secret (`TokenSecret`), and reads it back to be sure. A new instance takes
  the token from there and carries on, with no new code. If the VM could not keep it (it tries for
  about 10 minutes), its setup log says so with a `WARNING`: it works, but if its instance is
  replaced, deploy again with a new code. Only the VM and your account's administrators can read
  the secret, and it is deleted with the stack.
- **Azure** restarts the VM on healthy hardware when its host fails, and **Google Cloud** restarts
  it (Compute Engine's automatic restart). Either way it keeps its disk, and the token on it.

If its token no longer works (you chose **Stop using it** or **Replace it** in Guardara AI), a new
instance can't use it either: deploy again with a new code (below). On demand, the same group
starts each new instance when Guardara AI asks for one.

## Replace it

To register it again (say you chose **Replace it** in Guardara AI, or the code expired before the VM
started), make a new code on the account's page and run the same commands with it.

- **AWS** replaces the instance (the code is in its launch template); the new instance registers
  with the new code and keeps the new token. On demand, a VM that isn't running registers with the
  new code the next time it starts. A stack made from an earlier template, which ran the
  VM as a lone instance, moves to the Auto Scaling group this way too: its instance never kept its
  token, so the move needs a new code.
- **Azure** runs setup again on the same VM; it registers with the new code.
- **Google Cloud** replaces the instance (the code is in its startup script).

A new VM replaces the old one in Guardara AI once it registers. To move it to another region on
Azure, remove it first (below); on AWS, delete the old region's stack after the new one registers.

## Remove it

Choose **Stop using it** on the account's page in Guardara AI: the VM's token stops working, and
Guardara's own scanners take the account's disk scans where they run. Then delete the VM, so your
cloud stops billing you for it:

**AWS**

```sh
aws cloudformation delete-stack --region <region> --stack-name guardara-scanner-vm
```

That deletes the Auto Scaling group and its instance, and the secret that kept the token (Secrets
Manager may hold it for a recovery period first). On demand, it also takes back the role's
permission to start the VM. If a scan was running, delete what it left: snapshots and volumes tagged `guardara-scan=true`
(`aws ec2 describe-snapshots --owner-ids self --filters Name=tag-key,Values=guardara-scan`,
`aws ec2 describe-volumes --filters Name=tag-key,Values=guardara-scan`).

**Azure**

```sh
az group delete --name guardara-scanner-vm
az deployment sub delete --name guardara-scanner-vm
az deployment sub delete --name guardara-scanner-vm-reader
az role assignment list --all --query "[?starts_with(roleDefinitionName, 'Guardara Scanner VM')].id" -o tsv | xargs -r az role assignment delete --ids
az role definition list --custom-role-only --query "[?starts_with(roleName, 'Guardara Scanner VM')].name" -o tsv | xargs -r -n1 az role definition delete --name
```

Deleting the resource group deletes the VM, its network and any snapshots or disks a scan left.

**Google Cloud**, from the `guardara-scanner-vm-gcp` directory:

```sh
terraform destroy -var project=<project-id> -var region=<region>
```

Without that directory, delete the instance `guardara-scanner-vm`, the firewall rules, subnet and
network `guardara-scanner-vm`, the service account `guardara-scanner-vm@<project-id>.iam.gserviceaccount.com`,
and the custom role `guardaraScannerVm` in the console or with `gcloud`. Leftover snapshots and disks
from a running scan are labelled `guardara-scan=true`.

## When it doesn't register

The setup log says why (a refused code, a VM in another account, no way out to the internet). It
never prints the code or the token.

| | Setup log | Afterwards |
| --- | --- | --- |
| AWS | `/var/log/cloud-init-output.log` (Session Manager, or **Get system log**) | `journalctl -u guardara-scanner -u guardara-scanner-update -u guardara-scanner-limit` |
| Azure | the `guardara-setup` extension's status in the portal, `/var/log/azure/custom-script/handler.log` | the same `journalctl` command |
| Google Cloud | `journalctl -u google-startup-scripts`, or the serial port output | the same `journalctl` command |

A used or expired code can't be retried: make a new one and deploy again. (A VM whose registration
went through but whose reply was lost, a dropped connection, may register again with the same code
for 15 minutes.) Guardara Sensor updates itself every 6 hours (`guardara-scanner-update.timer`),
only to a newer release signed by Guardara, and refreshes the advisories daily.

## Development

```
scanner/setup.sh     the first-boot setup, the same on every cloud
aws/                 CloudFormation source (setup.sh is included at #@include)
azure/               ARM source (setup.sh goes into variables.setupScript)
gcp/                 Terraform source (setup.sh is copied beside it)
tools/render.py      builds dist/ from the sources; --check says whether dist/ is current
dist/                the templates as released (committed, so they can be reviewed)
tests/               setup.sh tests (fake cloud and Guardara AI) and template checks
```

```sh
tools/render.py              # after changing a source
tests/setup_test.sh          # needs bash and python3; curl and systemctl are faked
python3 tests/check_templates.py
shellcheck scanner/setup.sh tests/setup_test.sh
cfn-lint dist/aws-scanner-vm.yaml
(cd dist/guardara-scanner-vm-gcp && terraform init -backend=false && terraform validate)
```

EC2 user data holds 16 KB, so the AWS template gets `setup.sh` without its comment lines (the
scripts it writes keep theirs); `tests/check_templates.py` checks that nothing else differs and runs
the setup tests on that copy too.

CI runs all of these. To publish a release, push a tag (`git tag v1.2.3 && git push origin v1.2.3`)
or publish a release with a new `v*` tag on GitHub's Releases page; either way the release workflow
checks the templates and attaches them. The manual steps above download the latest release, so the
repository must be public for them. Guardara AI serves its own copy of `dist/`, vendored into the
console, so a release changes what Guardara AI deploys only once the console vendors it again.

The registration protocol is Guardara AI's `POST /api/scanner/register` with
`{code, cloud, account, region, instance}`; it answers with the scanner's `gas_` token, or an error
(401 wrong code, 409 wrong account, 410 used or expired, 429 too many tries). An instance that took
the kept token says where it runs with `POST /api/scanner/instance` (`{instance}`, with the token).
The AWS template adds `onDemand` (true or false) to both, and `group` (the Auto Scaling group's
name) when on demand. An on-demand VM's `guardara-node hosted-scan` asks to stop with
`POST /api/scanner/sleep` and exits with status 3 when Guardara AI agrees.
