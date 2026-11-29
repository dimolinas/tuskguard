variable "db_password" {
  description = "Master password for every instance (lab only)"
  type        = string
  default     = "lab-only-password-123"
  sensitive   = true
}