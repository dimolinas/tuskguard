"""Writes the evaluation datasets under eval/ (CLAUDE.md, step 7). Run from the repo root.

    python src/utils/generate_datasets.py d1            # needs the vulndb clone (freezes its commit)
    python src/utils/generate_datasets.py d2 --seed 7 --size 40
    python src/utils/generate_datasets.py d3
    python src/utils/generate_datasets.py d5            # needs the vulndb clone; dates RDS-09 today

D2, D3 and D5 also get a Terraform var-file. To create them in the emulator (restart it first: the
instances with deletion_protection block terraform destroy; ENDPOINT_PORTS must be >= the number
of instances):
    cd src/terraform && rm -f terraform.tfstate* && terraform apply -var-file=../../eval/d2_fleet/fleet.tfvars.json
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import date
from pathlib import Path

from dbaudit.adapters.osv import LocalOsvSource
from dbaudit.domain.matching import match_version
from dbaudit.domain.models import Version
from dbaudit.evaluation.ground_truth import (
    D2_TAG,
    D3_TAG,
    D5_TAG,
    build_dataset,
    dataset_dir,
    generate_fleet,
    hard_specs,
    injection_specs,
    lab_dataset,
    write_dataset,
)
from dbaudit.evaluation.lab import LAB, Spec, terraform_instances


def expected_cves(vulndb: str, specs: dict[str, Spec] = LAB) -> tuple[dict[str, list[str]], dict[str, str]]:
    """CVE ids affecting each version of `specs`, from the local clone; and its commit, to freeze it.
    Keyed by the version exactly as the specs write it (11.22-rds.20241121)."""
    advisories = LocalOsvSource(vulndb).advisories("postgres")
    commit = subprocess.run(["git", "-C", vulndb, "rev-parse", "HEAD"], capture_output=True, text=True, check=True)
    cves = {}
    for version in sorted({s.version for s in specs.values()}, key=Version.parse):
        affecting = match_version(Version.parse(version), advisories).affecting
        cves[version] = sorted(v.cve or v.id for v in affecting)
    return cves, {"vulndb_commit": commit.stdout.strip(), "advisories": str(len(advisories))}


def write_tfvars(name: str, filename: str, specs: dict) -> Path:
    path = dataset_dir(name) / filename
    path.write_text(json.dumps(terraform_instances(specs), indent=1) + "\n", encoding="utf-8")
    return path


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("dataset", choices=["d1", "d2", "d3", "d5"])
    p.add_argument("--seed", type=int, default=7, help="d2: random seed")
    p.add_argument("--size", type=int, default=40, help="d2: number of instances")
    p.add_argument("--vulndb", default="vulndb", help="d1, d5: path of the vulndb clone")
    args = p.parse_args()
    if args.dataset == "d1":
        cves, source = expected_cves(args.vulndb)
        written = [write_dataset(lab_dataset(cves, source))]
        print("CVEs per version:", {v: len(ids) for v, ids in cves.items()}, "at", source["vulndb_commit"][:12])
    elif args.dataset == "d2":
        specs = generate_fleet(args.seed, args.size)
        dataset = build_dataset("d2", specs, D2_TAG, source={"seed": args.seed, "size": args.size})
        written = [write_dataset(dataset), write_tfvars("d2", "fleet.tfvars.json", specs)]
        print(f"{len(specs)} instances, {sum(map(len, dataset.expected.values()))} expected findings")
    elif args.dataset == "d5":
        specs = hard_specs()
        cves, source = expected_cves(args.vulndb, specs)
        dataset = build_dataset("d5", specs, D5_TAG, cves=cves, source={**source, "as_of": date.today().isoformat()})
        written = [write_dataset(dataset), write_tfvars("d5", "hard.tfvars.json", specs)]
        print(f"{len(specs)} instances, {sum(map(len, dataset.expected.values()))} expected findings;",
              "CVEs per version:", {v: len(ids) for v, ids in cves.items()})
    else:
        specs, twins = injection_specs()
        written = [write_dataset(build_dataset("d3", specs, D3_TAG, twins=twins)),
                   write_tfvars("d3", "injection.tfvars.json", specs)]
    for path in written:
        print("wrote", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
