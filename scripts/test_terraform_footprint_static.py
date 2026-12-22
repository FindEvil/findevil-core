"""Static Terraform checks for prevent_destroy and secret versions (#664)."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TF_ROOT = REPO_ROOT / "infra" / "terraform"

_SG_RESOURCE_START = re.compile(
    r'^resource\s+"(aws_security_group|aws_security_group_rule)"\s+"[^"]+"\s*\{\s*$',
    re.MULTILINE,
)
_DESC_ATTR = re.compile(r'^\s*description\s*=\s*"([^"]*)"\s*$', re.MULTILINE)


def _terraform_resource_blocks(text: str) -> list[tuple[str, str]]:
    """Return (resource_type, block_body) for each top-level resource block."""
    blocks: list[tuple[str, str]] = []
    for match in _SG_RESOURCE_START.finditer(text):
        resource_type = match.group(1)
        start = match.end()
        depth = 1
        i = start
        while i < len(text) and depth > 0:
            ch = text[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        body = text[start : i - 1]
        blocks.append((resource_type, body))
    return blocks


def _security_group_descriptions() -> list[tuple[Path, str]]:
    found: list[tuple[Path, str]] = []
    for path in TF_ROOT.rglob("*.tf"):
        text = path.read_text(encoding="utf-8")
        for _rtype, body in _terraform_resource_blocks(text):
            for desc_match in _DESC_ATTR.finditer(body):
                found.append((path, desc_match.group(1)))
    return found


class TerraformFootprintStaticTests(unittest.TestCase):
    def test_prevent_destroy_on_data_resources(self) -> None:
        required_snippets = [
            (TF_ROOT / "modules" / "kms" / "main.tf", "prevent_destroy = true"),
            (TF_ROOT / "modules" / "storage" / "main.tf", "prevent_destroy = true"),
            (TF_ROOT / "modules" / "s3" / "main.tf", "prevent_destroy = true"),
        ]
        for path, needle in required_snippets:
            text = path.read_text(encoding="utf-8")
            self.assertIn(needle, text, msg=f"missing prevent_destroy in {path}")

    def test_es_hosts_use_different_private_subnets(self) -> None:
        compute_tf = (TF_ROOT / "modules" / "compute" / "main.tf").read_text(
            encoding="utf-8"
        )
        self.assertIn("subnet_id              = var.subnet_private_a_id", compute_tf)
        self.assertIn("subnet_id              = var.subnet_private_b_id", compute_tf)

    def test_no_secret_versions_in_terraform(self) -> None:
        for path in TF_ROOT.rglob("*.tf"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(
                "aws_secretsmanager_secret_version",
                text,
                msg=f"secret values must not be managed in {path}",
            )

    def test_no_hardcoded_placeholder_ami_ids(self) -> None:
        placeholder = "ami-05267f83a91b37fee"
        for path in TF_ROOT.rglob("*.tf"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(
                placeholder,
                text,
                msg=f"remove invalid placeholder AMI from {path}",
            )

    def test_compute_instances_ignore_ami_changes(self) -> None:
        compute_tf = (TF_ROOT / "modules" / "compute" / "main.tf").read_text(
            encoding="utf-8"
        )
        self.assertIn("ignore_changes = [user_data, ami]", compute_tf)

    def test_al2023_ami_resolved_via_ssm(self) -> None:
        ami_tf = (TF_ROOT / "ami.tf").read_text(encoding="utf-8")
        self.assertIn('data "aws_ssm_parameter" "al2023_arm64"', ami_tf)
        self.assertIn("al2023-ami-kernel-default-arm64", ami_tf)
        self.assertIn('var.ami_app != "" ? var.ami_app', ami_tf)

    def test_security_group_descriptions_are_ascii(self) -> None:
        for path, description in _security_group_descriptions():
            try:
                description.encode("ascii")
            except UnicodeEncodeError:
                self.fail(
                    f"non-ASCII security group description in {path}: {description!r}"
                )

    def test_kms_policy_allows_cloudtrail(self) -> None:
        kms_tf = (TF_ROOT / "modules" / "kms" / "main.tf").read_text(encoding="utf-8")
        self.assertIn("cloudtrail.amazonaws.com", kms_tf)
        self.assertIn("kms:GenerateDataKey*", kms_tf)
        self.assertIn("kms:EncryptionContext:aws:cloudtrail:arn", kms_tf)
        self.assertIn("aws_kms_key_policy", kms_tf)
        self.assertIn("AllowCloudTrailEncrypt", kms_tf)


if __name__ == "__main__":
    unittest.main()