"""Lists every RDS instance in the AWS Emulator as a table, with the settings the agent audits.

    python scripts/list_rds.py
    python scripts/list_rds.py --tag lab=pg-audit-fleet     # only the lab's instances

Reads the emulator's credentials and certificate from ~/.aws/emulator/<port>/, like the agent.
"""
from __future__ import annotations

import argparse
import configparser
from pathlib import Path

import boto3


def clients(port: int, endpoint: str | None):
    folder = Path.home() / ".aws" / "emulator" / str(port)
    cfg = configparser.ConfigParser()
    cfg.read(folder / "emulator_credentials")
    section = next((s for s in cfg.sections() if "aws_access_key_id" in cfg[s]), None)
    if section is None:
        raise SystemExit(f"No credentials in {folder}. Is the emulator running?")
    session = boto3.session.Session(aws_access_key_id=cfg[section]["aws_access_key_id"],
                                    aws_secret_access_key=cfg[section]["aws_secret_access_key"],
                                    region_name="us-east-1")
    ca = folder / "ca.pem"
    opts = {"endpoint_url": endpoint or f"https://127.0.0.1:{port}",
            "verify": str(ca) if ca.exists() and not endpoint else False}
    return session.client("rds", **opts), session.client("ec2", **opts)


def open_to_world(ec2, group_ids: list[str]) -> str:
    """'yes' if any of the groups opens port 5432 to 0.0.0.0/0."""
    if not group_ids:
        return "?"
    for g in ec2.describe_security_groups(GroupIds=group_ids)["SecurityGroups"]:
        for p in g["IpPermissions"]:
            covers = p.get("IpProtocol") == "-1" or (p.get("FromPort", 0) <= 5432 <= p.get("ToPort", -1))
            if covers and any(r.get("CidrIp") == "0.0.0.0/0" for r in p.get("IpRanges", [])):
                return "yes"
    return "no"


def force_ssl(rds, inst: dict) -> str:
    for g in inst.get("DBParameterGroups") or []:
        name = g["DBParameterGroupName"]
        if name.startswith("default."):
            return "default"
        for page in rds.get_paginator("describe_db_parameters").paginate(DBParameterGroupName=name):
            for p in page["Parameters"]:
                if p["ParameterName"] == "rds.force_ssl" and p.get("ParameterValue") is not None:
                    return p["ParameterValue"]
    return "?"


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=9297)
    p.add_argument("--tag", help="key=value, e.g. lab=pg-audit-fleet")
    p.add_argument("--endpoint", help=argparse.SUPPRESS)  # tests only
    args = p.parse_args()
    rds, ec2 = clients(args.port, args.endpoint)

    instances = [i for page in rds.get_paginator("describe_db_instances").paginate()
                 for i in page["DBInstances"]]
    if args.tag:
        key, value = args.tag.split("=", 1)
        instances = [i for i in instances
                     if {t["Key"]: t["Value"] for t in i.get("TagList", [])}.get(key) == value]

    cols = ["instance", "version", "status", "public", "5432 open", "encrypted", "force_ssl",
            "backups", "auto-minor", "del-prot"]
    rows = []
    for i in sorted(instances, key=lambda x: x["DBInstanceIdentifier"]):
        groups = [g["VpcSecurityGroupId"] for g in i.get("VpcSecurityGroups") or []]
        rows.append([
            i["DBInstanceIdentifier"], i.get("EngineVersion", "?"), i.get("DBInstanceStatus", "?"),
            "yes" if i.get("PubliclyAccessible") else "no", open_to_world(ec2, groups),
            "yes" if i.get("StorageEncrypted") else "no", force_ssl(rds, i),
            str(i.get("BackupRetentionPeriod", "?")), "yes" if i.get("AutoMinorVersionUpgrade") else "no",
            "yes" if i.get("DeletionProtection") else "no",
        ])
    widths = [max(len(c), *(len(r[n]) for r in rows)) if rows else len(c) for n, c in enumerate(cols)]
    line = "  ".join
    print(line(c.ljust(w) for c, w in zip(cols, widths)))
    print(line("-" * w for w in widths))
    for r in rows:
        print(line(v.ljust(w) for v, w in zip(r, widths)))
    print(f"\n{len(rows)} instances")


if __name__ == "__main__":
    main()