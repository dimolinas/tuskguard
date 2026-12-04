variable "db_password" {
  description = "Master password for every instance (lab only)"
  type        = string
  default     = "lab-only-password-123"
  sensitive   = true
}

# Evaluation datasets D2, D3 and D5 (CLAUDE.md, step 7) replace the ten-instance lab with their own
# instances: terraform apply -var-file=../../eval/d5_hard/hard.tfvars.json (written by
# src/utils/generate_datasets.py). Left null, the lab in main.tf is created.
variable "instances" {
  description = "Instances to create instead of the lab (same knobs as local.safe, plus extra tags)"
  type = map(object({
    engine_version             = string
    publicly_accessible        = bool
    storage_encrypted          = bool
    backup_retention_period    = number
    auto_minor_version_upgrade = bool
    deletion_protection        = bool
    security_group             = string # a key of local.security_group_ids in main.tf
    extra_security_groups      = optional(list(string), [])
    parameter_group            = string                      # tls_required | tls_optional | default
    subnet_group               = optional(string, "private") # private | public | public_blocked
    tags                       = optional(map(string), {})
  }))
  default = null
}
