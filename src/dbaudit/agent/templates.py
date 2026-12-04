"""Template text for findings the LLM did not explain (limit reached, Ollama down, or its answer
was rejected twice). Deterministic, so a report always comes out. The remediation wording covers
the terms of the evaluation rubric (eval/rubric.yaml, CLAUDE.md step 7)."""
from __future__ import annotations

from dbaudit.domain.findings import VULN
from dbaudit.domain.models import RuleResult

REMEDIATION = {
    "RDS-01": "Set publicly_accessible = false so the instance gets no public IP address.",
    "RDS-02": "Restrict the security group rule for the database port to the VPC or known CIDRs "
              "instead of 0.0.0.0/0 or ::/0.",
    "RDS-03": "Encryption cannot be enabled in place: copy a snapshot with a KMS key to encrypt it, "
              "restore it as a new instance and switch over.",
    "RDS-04": "Set backup_retention_period to at least 7 days.",
    "RDS-05": "Set rds.force_ssl = 1 in a custom parameter group so clients must use SSL/TLS.",
    "RDS-06": "Set auto_minor_version_upgrade = true.",
    "RDS-07": "Set deletion_protection = true.",
    "RDS-08": "Upgrade to the newest minor version of the branch in a maintenance window.",
    "RDS-09": "Plan a major version upgrade to a release in standard support (test it on a restored snapshot "
              "first); until then the instance runs on paid RDS Extended Support.",
    "RDS-10": "Break the network path: set publicly_accessible = false, place the instance in private subnets "
              "with no route to the internet gateway, and restrict the security group to the VPC.",
    VULN: "Upgrade the engine to a version that fixes the published vulnerabilities (a major version upgrade "
          "when the branch has no fix).",
}


def template_explanation(finding: RuleResult) -> tuple[str, str]:
    """(explanation, remediation) for one finding, from its evidence and the rule's fix."""
    return (f"{finding.title}: {finding.evidence}.",
            REMEDIATION.get(finding.rule_id, "Review this finding with the instance owner."))
