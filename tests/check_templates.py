#!/usr/bin/env python3
"""Checks on the release templates in dist/ that the cloud linters don't make.

cfn-lint checks the AWS template and `terraform validate` the Google Cloud module; Azure has no
linter that runs without an Azure sign-in, so this parses every ARM expression in the Azure
template and checks the parts that keep the registration code secret and re-run setup on a
new code. Run tools/render.py first.
"""

import json
import pathlib
import re
import sys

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
