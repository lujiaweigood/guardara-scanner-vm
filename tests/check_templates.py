#!/usr/bin/env python3
"""Checks on the release templates in dist/ that the cloud linters don't make.

cfn-lint checks the AWS template and `terraform validate` the Google Cloud module; Azure has no
linter that runs without an Azure sign-in, so this parses every ARM expression in the Azure
template and checks the parts that keep the registration code secret and re-run setup on a
new code. Run tools/render.py first.
"""

import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
SETUP = (ROOT / "scanner/setup.sh").read_text().partition("\n")[2]
failures = []


def check(ok: bool, what: str) -> None:
    if not ok:
        failures.append(what)


def arm_expression_ok(expr: str) -> bool:
    """A template expression's brackets and quotes balance ('' is a quote inside a string)."""
    depth, i, in_string = 0, 0, False
    body = expr[1:-1]
    while i < len(body):
        c = body[i]
        if in_string:
            if c == "'":
                if body[i + 1 : i + 2] == "'":
                    i += 1
                else:
                    in_string = False
        elif c == "'":
            in_string = True
        elif c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
            if depth < 0:
                return False
        i += 1
    return depth == 0 and not in_string


def strings(node):
    if isinstance(node, dict):
        for v in node.values():
            yield from strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from strings(v)
    elif isinstance(node, str):
        yield node


def resources(template):
    for r in template.get("resources", []):
        yield r
        inner = r.get("properties", {}).get("template")
        if inner:
            yield from resources(inner)


# Azure
azure = json.loads((DIST / "azure-scanner-vm.json").read_text())
check(azure["$schema"].endswith("/subscriptionDeploymentTemplate.json#"), "azure: deploys at subscription scope")
check(azure["parameters"]["registrationCode"]["type"] == "securestring", "azure: registrationCode is a securestring")
check(azure["parameters"]["adminPassword"]["type"] == "securestring", "azure: adminPassword is a securestring")
check(azure["variables"]["setupScript"] == SETUP, "azure: setupScript is scanner/setup.sh")
for s in strings(azure):
    if s.startswith("[") and s.endswith("]") and not s.startswith("[["):
        check(arm_expression_ok(s), f"azure: unbalanced expression {s[:80]}")
by_type = {}
for r in resources(azure):
    by_type.setdefault(r["type"], []).append(r)
ext = by_type.get("Microsoft.Compute/virtualMachines/extensions", [])
check(len(ext) == 1, "azure: one setup extension")
if ext:
    props = ext[0]["properties"]
    check(props["type"] == "CustomScript" and props["publisher"] == "Microsoft.Azure.Extensions", "azure: CustomScript extension")
    check("settings" not in props and "script" in props.get("protectedSettings", {}), "azure: the setup script is in protectedSettings only")
    script = props["protectedSettings"]["script"]
    check("parameters('registrationCode')" in script and "parameters('setupScript')" in script, "azure: setup gets the code and the script")
    check(script.count("replace(") == 2, "azure: single quotes are stripped from the URL and the code")
    check(props.get("forceUpdateTag") == "[parameters('setupRun')]", "azure: setup runs again on every deployment")
vms = by_type.get("Microsoft.Compute/virtualMachines", [])
check(len(vms) == 1 and vms[0]["identity"]["type"] == "SystemAssigned", "azure: one VM with a managed identity")
if vms:
    check("customData" not in json.dumps(vms[0]), "azure: no customData (it can't change, so a new code would not reach the VM)")
nsg = by_type.get("Microsoft.Network/networkSecurityGroups", [])
inbound = [r for r in nsg[0]["properties"]["securityRules"] if r["properties"]["direction"] == "Inbound"] if nsg else []
check(bool(inbound) and all(r["properties"]["access"] == "Deny" for r in inbound), "azure: no inbound rule allows anything")
roles = by_type.get("Microsoft.Authorization/roleDefinitions", [])
check(len(roles) == 2, "azure: the reader and operator roles")
for role in roles:
    actions = [a for p in role["properties"]["permissions"] for a in p["actions"]]
    check(all(a.startswith("Microsoft.Compute/") and "*" not in a for a in actions), f"azure: {role['name']} has exact Compute actions only")
check(len(by_type.get("Microsoft.Authorization/roleAssignments", [])) == 2, "azure: two role assignments")

# AWS
aws = (DIST / "aws-scanner-vm.yaml").read_text()
check("#@include" not in aws, "aws: the include line was replaced")
check("NoEcho: true" in aws, "aws: RegistrationCode is NoEcho")
check("HttpTokens: required" in aws, "aws: IMDSv2 only")
check(re.search(r"^\s+set -euo pipefail$", aws, re.M) is not None, "aws: setup.sh is in the user data")
# S3 and ECR scans: off by default, their policies only when on, and the setting reaches setup.sh.
for param, cond, policy, env in (
    ("ScanData", "DataScans", "DataScanPolicy", "GUARDARA_SCAN_DATA"),
    ("ScanImages", "ImageScans", "ImageScanPolicy", "GUARDARA_SCAN_IMAGES"),
):
    block = re.search(rf"^  {param}:\n((?:    .*\n)+)", aws, re.M)
    check(block is not None and 'Default: "false"' in block.group(1), f"aws: {param} is off by default")
    check(re.search(rf"^  {cond}: !Equals \[!Ref {param}, \"true\"\]$", aws, re.M) is not None, f"aws: {cond} is {param} on")
    pol = re.search(rf"^  {policy}:\n((?:    .*\n|\n)+?)(?=^  \S)", aws, re.M)
    check(pol is not None and f"Condition: {cond}" in pol.group(1), f"aws: {policy} only with {cond}")
    check(pol is not None and not re.search(r"Action:.*(Put|Delete|Create|Update|Tag)", pol.group(1)), f"aws: {policy} is read only")
    check(f'- "{env}=\'"\n                - !Ref {param}' in aws, f"aws: {param} reaches setup.sh as {env}")


def aws_resource(name: str) -> str:
    """The resource's lines in the AWS template ("" when it isn't there)."""
    m = re.search(rf"^  {name}:\n((?:    .*\n|\n)+?)(?=^  \S|^\S)", aws, re.M)
    return m.group(1) if m else ""


# Self-healing: one instance in an Auto Scaling group, which finds its token in the stack's secret.
check("Type: AWS::EC2::Instance" not in aws, "aws: no bare EC2 instance (the Auto Scaling group runs it)")
group = aws_resource("ScannerGroup")
check("Type: AWS::AutoScaling::AutoScalingGroup" in group, "aws: ScannerGroup is an Auto Scaling group")
for line in ('MinSize: !If [OnDemand, "0", "1"]', 'MaxSize: "1"', 'DesiredCapacity: "1"', "HealthCheckType: EC2",
             "Version: !GetAtt LaunchTemplate.LatestVersionNumber", "VPCZoneIdentifier: [!Ref Subnet, !Ref Subnet2]"):
    check(line in group, f"aws: ScannerGroup has {line}")
check("AutoScalingRollingUpdate: { MinInstancesInService: 0, MaxBatchSize: 1 }" in group,
      "aws: a new launch template version (a new code) replaces the instance")
check(re.search(r"DependsOn: \[[^\]]*TokenPolicy", group) is not None, "aws: the instance starts once it may read its token")
check('{ Key: guardara-scanner-vm, Value: !Ref "AWS::StackName", PropagateAtLaunch: true }' in group,
      "aws: the group tags its instance with the stack's name")
template = aws_resource("LaunchTemplate")
for line in ("ImageId:", "InstanceType: !Ref InstanceType", "IamInstanceProfile: { Arn: !GetAtt InstanceProfile.Arn }", "Groups: [!Ref SecurityGroup]"):
    check(line in template, f"aws: the launch template has {line}")
secret = aws_resource("TokenSecret")
check("Type: AWS::SecretsManager::Secret" in secret and "SecretString: none" in secret, "aws: TokenSecret starts with a placeholder")
token_policy = aws_resource("TokenPolicy")
check("Action: [secretsmanager:GetSecretValue, secretsmanager:PutSecretValue]" in token_policy
      and "Resource: !Ref TokenSecret" in token_policy and token_policy.count("Action:") == 1,
      "aws: the VM reads and writes its own token secret, nothing else")
check('- "GUARDARA_TOKEN_SECRET=\'"\n                - !Ref TokenSecret' in aws, "aws: TokenSecret reaches setup.sh as GUARDARA_TOKEN_SECRET")
attach = re.search(r"- Sid: ToTheScannerOnly\n((?:            .*\n)+)", aws)
check(attach is not None and 'Condition: { StringEquals: { "aws:ResourceTag/guardara-scanner-vm": !Ref "AWS::StackName" } }' in attach.group(1),
      "aws: scan volumes attach only to the instance the group tags")
tag_on_create = re.search(r"- Sid: TagOnCreateOnly\n((?:            .*\n)+)", aws)
check(aws.count("ec2:CreateTags") == 1 and tag_on_create is not None
      and '"ec2:CreateAction": [CreateSnapshot, CreateVolume]' in tag_on_create.group(1)
      and "instance/" not in tag_on_create.group(1),
      "aws: the VM tags only the snapshots and volumes it creates (so it can't tag an instance as the scanner)")

# On demand (GuardaraRoleName): off unless named. Then the account's role may set the size of this
# stack's group, and the instance may end itself in it; nothing else, and only that group (its ARN
# and the tag it carries). The group may have none, and the setting reaches setup.sh.
role_param = re.search(r"^  GuardaraRoleName:\n((?:    .*\n)+)", aws, re.M)
check(role_param is not None and 'Default: ""' in role_param.group(1), "aws: GuardaraRoleName is empty by default (the VM keeps running)")
check('  OnDemand: !Not [!Equals [!Ref GuardaraRoleName, ""]]\n' in aws, "aws: OnDemand is a role name given")
group_arn = 'Resource: !Sub "arn:${AWS::Partition}:autoscaling:${AWS::Region}:${AWS::AccountId}:autoScalingGroup:*:autoScalingGroupName/${ScannerGroup}"'
group_tag = 'Condition: { StringEquals: { "aws:ResourceTag/guardara-scanner-vm": !Ref "AWS::StackName" } }'
for policy, role, action in (
    ("WakePolicy", "!Ref GuardaraRoleName", "autoscaling:SetDesiredCapacity"),
    ("SleepPolicy", "!Ref InstanceRole", "autoscaling:TerminateInstanceInAutoScalingGroup"),
):
    body = aws_resource(policy)
    check("Type: AWS::IAM::Policy" in body and "Condition: OnDemand" in body, f"aws: {policy} only on demand")
    check(f"Roles: [{role}]" in body, f"aws: {policy} is for {role}")
    check(body.count("Action:") == 1 and f"Action: {action}\n" in body, f"aws: {policy} allows {action} only")
    check(body.count("Resource:") == 1 and group_arn in body and group_tag in body, f"aws: {policy} is for the stack's own group only")
check(re.findall(r"(?<!aws:)autoscaling:\w+", aws) == ["autoscaling:SetDesiredCapacity", "autoscaling:TerminateInstanceInAutoScalingGroup"],
      "aws: no other Auto Scaling permission")
check('PolicyName: !Join ["-", [GuardaraScannerVmWake, !Select [2, !Split ["/", !Ref "AWS::StackId"]]]]' in aws_resource("WakePolicy"),
      "aws: the role's wake policy is named for the stack, so VMs in other regions can share the role")
check('- "GUARDARA_ON_DEMAND=\'"\n                - !If [OnDemand, "true", "false"]' in aws, "aws: OnDemand reaches setup.sh as GUARDARA_ON_DEMAND")

# The user data is setup.sh without its comment lines (tools/render.py: EC2 allows 16 KB), and
# nothing else: every line it keeps is setup.sh's, in order, and the setup tests pass on it too.
lines = aws.splitlines()
starts = [i for i, line in enumerate(lines) if line.strip() == "- |"]
check(len(starts) == 1, "aws: one literal block (setup.sh) in the user data")
user_data = []
if starts:
    indent = len(lines[starts[0] + 1]) - len(lines[starts[0] + 1].lstrip())
    for line in lines[starts[0] + 1 :]:
        if line and len(line) - len(line.lstrip()) < indent:
            break
        user_data.append(line[indent:])
kept, dropped = 0, []
for line in SETUP.splitlines():
    if kept < len(user_data) and user_data[kept] == line:
        kept += 1
    else:
        dropped.append(line)
check(kept == len(user_data) and all(line.lstrip().startswith("#") for line in dropped), "aws: the user data is setup.sh less comment lines only")
check(user_data.count("#!/bin/sh") == SETUP.splitlines().count("#!/bin/sh") > 0, "aws: the scripts setup.sh writes keep their #! lines")
with tempfile.TemporaryDirectory() as tmp:
    script = pathlib.Path(tmp) / "user-data.sh"
    script.write_text("#!/bin/bash\n" + "\n".join(user_data) + "\n")
    check(subprocess.run(["bash", "-n", str(script)]).returncode == 0, "aws: the user data parses (bash -n)")
    tests = subprocess.run([str(ROOT / "tests/setup_test.sh")], env={**os.environ, "GUARDARA_SETUP_SCRIPT": str(script)}, capture_output=True, text=True)
    check(tests.returncode == 0, "aws: the setup tests pass on the user data: " + tests.stdout[-600:])

# Google Cloud
gcp = DIST / "guardara-scanner-vm-gcp"
check((gcp / "setup.sh").read_text() == (ROOT / "scanner/setup.sh").read_text(), "gcp: setup.sh beside the module")
main_tf = (gcp / "main.tf").read_text()
check('file("${path.module}/setup.sh")' in main_tf, "gcp: the startup script includes setup.sh")
variables_tf = (gcp / "variables.tf").read_text()
check(re.search(r'variable "registration_code" \{[^}]*sensitive\s*=\s*true', variables_tf, re.S) is not None, "gcp: registration_code is sensitive")

if failures:
    print("\n".join("FAIL " + f for f in failures))
    sys.exit(1)
print("templates OK")
