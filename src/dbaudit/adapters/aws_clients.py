"""Builds boto3 clients for the place the audited databases live.

Two targets, chosen by configuration:
  emulator: the local AWS Emulator, with the credentials and certificate it writes to
            ~/.aws/emulator/<port>/ at startup. Never touches real AWS.
  aws:      real AWS through a named profile (read-only permissions are enough).
"""
from __future__ import annotations

import configparser
from dataclasses import dataclass
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from botocore.parsers import ResponseParserError

_RETRIES = Config(retries={"max_attempts": 3, "mode": "standard"}, connect_timeout=5, read_timeout=20)

# What one AWS call can raise. Emulators and mocks can also send replies botocore cannot parse
# (ResponseParserError, which is not a BotoCoreError). Adapters catch these so one bad call
# leaves a gap in the evidence instead of crashing the run.
AWS_ERRORS = (ClientError, BotoCoreError, ResponseParserError)


@dataclass(frozen=True)
class AwsTarget:
    kind: str  # "emulator" or "aws"
    region: str = "us-east-1"
    emulator_port: int = 9297
    profile: str | None = None
    endpoint_url: str | None = None  # override, e.g. for tests


class AwsClientFactory:
    def __init__(self, target: AwsTarget):
        self._target = target

    def client(self, service: str):
        t = self._target
        if t.kind == "emulator":
            folder = Path.home() / ".aws" / "emulator" / str(t.emulator_port)
            key, secret = _emulator_keys(folder)
            session = boto3.Session(aws_access_key_id=key, aws_secret_access_key=secret, region_name=t.region)
            ca = folder / "ca.pem"
            return session.client(
                service,
                endpoint_url=t.endpoint_url or f"https://127.0.0.1:{t.emulator_port}",
                verify=str(ca) if ca.exists() and not t.endpoint_url else False,
                config=_RETRIES,
            )
        if t.kind == "aws":
            session = boto3.Session(profile_name=t.profile, region_name=t.region)
            return session.client(service, config=_RETRIES)
        raise ValueError(f"unknown AWS target: {t.kind}")


def _emulator_keys(folder: Path) -> tuple[str, str]:
    cfg = configparser.ConfigParser()
    cfg.read(folder / "emulator_credentials")
    for section in cfg.sections():
        if "aws_access_key_id" in cfg[section]:
            return cfg[section]["aws_access_key_id"], cfg[section]["aws_secret_access_key"]
    raise RuntimeError(f"No emulator credentials in {folder}. Is the AWS Emulator running?")
