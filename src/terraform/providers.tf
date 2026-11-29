# Which provider to use and where to send its calls.
# Everything points at the local AWS Emulator; no call goes to real AWS.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

locals {
  # Folder where the emulator leaves credentials, config and certificate when it starts.
  emulator_dir = pathexpand("~/.aws/emulator/9297")
  endpoint     = "https://127.0.0.1:9297"
}

provider "aws" {
  region                   = "us-east-1"
  shared_credentials_files = ["${local.emulator_dir}/emulator_credentials"]
  shared_config_files      = ["${local.emulator_dir}/config"]
  custom_ca_bundle         = "${local.emulator_dir}/ca.pem"

  # The emulator is a single local account: no key validation, no account id lookup.
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true

  endpoints {
    ec2 = local.endpoint
    rds = local.endpoint
    sts = local.endpoint
  }

  # Tag added automatically to everything this provider creates.
  default_tags {
    tags = { lab = "pg-audit-fleet" } # the agent discovers instances by this tag
  }
}