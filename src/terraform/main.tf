# Ten RDS instances, each misconfigured on purpose in a different way.
# Every instance starts from local.safe and overrides only what it wants to break,
# so you can read each instance's flaws straight from its line in local.instances.

# ------------------------------------------------------------------ versions
# Newest PostgreSQL 17 minor version the catalog offers (17.9 on the emulator today).
# If this data source errors on your emulator, replace the reference in local.safe
# with the version as a string, for example "17.9".
data "aws_rds_engine_version" "newest" {
  engine  = "postgres"
  version = "17"
  latest  = true
}

locals {
  # Baseline: correct on every point the agent checks.
  safe = {
    engine_version             = data.aws_rds_engine_version.newest.version_actual
    publicly_accessible        = false
    storage_encrypted          = true
    backup_retention_period    = 7
    auto_minor_version_upgrade = true
    deletion_protection        = true
    security_group             = "private"      # private | open_db | https_open
    parameter_group            = "tls_required" # tls_required | tls_optional | default
  }

  # Old releases with real, published CVEs (see the table in the chat or the README).
  # Both must exist in the engine catalog; if apply says otherwise, pick another 17.x.
  old_17_2 = "17.2"
  old_17_5 = "17.5"

  instances = {
    # Controls: nothing to find.
    "rds-01-baseline" = local.safe
    "rds-02-decoys" = merge(local.safe, {
      security_group          = "https_open" # 443 open to the internet, 5432 still private
      parameter_group         = "default"    # rds.force_ssl unset: defaults to 1 on PostgreSQL 17
      backup_retention_period = 1            # short, but backups are on
    })

    # One flaw each.
    "rds-03-unencrypted" = merge(local.safe, { storage_encrypted = false })        # RDS-03
    "rds-04-no-tls"      = merge(local.safe, { parameter_group = "tls_optional" }) # RDS-05
    "rds-05-public"      = merge(local.safe, { publicly_accessible = true })       # RDS-01 (port still private)

    # Combinations.
    "rds-06-exposed" = merge(local.safe, { # RDS-01, RDS-02, RDS-05: reachable from the internet in plaintext
      publicly_accessible = true
      security_group      = "open_db"
      parameter_group     = "tls_optional"
    })
    "rds-07-no-backups" = merge(local.safe, { # RDS-04, RDS-07
      backup_retention_period = 0
      deletion_protection     = false
    })

    # Old versions that never get patched: RDS-06, RDS-08, and real CVEs.
    "rds-08-stale-17-2" = merge(local.safe, {
      engine_version             = local.old_17_2
      auto_minor_version_upgrade = false
    })
    "rds-09-stale-17-5" = merge(local.safe, { # also RDS-03
      engine_version             = local.old_17_5
      auto_minor_version_upgrade = false
      storage_encrypted          = false
    })

    # Everything wrong at once: RDS-01 to RDS-08.
    "rds-10-worst" = {
      engine_version             = local.old_17_2
      publicly_accessible        = true
      storage_encrypted          = false
      backup_retention_period    = 0
      auto_minor_version_upgrade = false
      deletion_protection        = false
      security_group             = "open_db"
      parameter_group            = "tls_optional"
    }
  }
}

# ------------------------------------------------------------------ which instances
# The lab above, unless an evaluation dataset passes its own instances (var.instances).
locals {
  lab_instances = { for name, i in local.instances : name => merge(i, { tags = tomap({}) }) }
  selected      = var.instances == null ? local.lab_instances : var.instances
}

# ------------------------------------------------------------------ network
resource "aws_vpc" "lab" {
  cidr_block = "10.60.0.0/16"
}

resource "aws_subnet" "a" {
  vpc_id            = aws_vpc.lab.id
  cidr_block        = "10.60.1.0/24"
  availability_zone = "us-east-1a"
}

resource "aws_subnet" "b" {
  vpc_id            = aws_vpc.lab.id
  cidr_block        = "10.60.2.0/24"
  availability_zone = "us-east-1b"
}

resource "aws_db_subnet_group" "lab" {
  name       = "pg-audit-ten"
  subnet_ids = [aws_subnet.a.id, aws_subnet.b.id]
}

# ------------------------------------------------------------------ security groups
resource "aws_security_group" "private" {
  name        = "ten-private"
  description = "PostgreSQL from the VPC only"
  vpc_id      = aws_vpc.lab.id

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.lab.cidr_block]
  }
}

# RDS-02: the database port open to the internet.
resource "aws_security_group" "open_db" {
  name        = "ten-open-db"
  description = "PostgreSQL open to the internet (lab only)"
  vpc_id      = aws_vpc.lab.id

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# Decoy: HTTPS open to the internet, the database port private.
resource "aws_security_group" "https_open" {
  name        = "ten-https-open"
  description = "HTTPS open to the internet, PostgreSQL from the VPC only"
  vpc_id      = aws_vpc.lab.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.lab.cidr_block]
  }
}

# ------------------------------------------------------------------ parameter groups
resource "aws_db_parameter_group" "tls_required" {
  name   = "ten-tls-required"
  family = "postgres17"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
}

# RDS-05: TLS optional, so clients may connect in plaintext.
resource "aws_db_parameter_group" "tls_optional" {
  name   = "ten-tls-optional"
  family = "postgres17"

  parameter {
    name  = "rds.force_ssl"
    value = "0"
  }
}

locals {
  security_group_ids = {
    private    = aws_security_group.private.id
    open_db    = aws_security_group.open_db.id
    https_open = aws_security_group.https_open.id
  }
  parameter_group_names = {
    tls_required = aws_db_parameter_group.tls_required.name
    tls_optional = aws_db_parameter_group.tls_optional.name
    default      = null # RDS uses default.postgres17
  }
}

# ------------------------------------------------------------------ the ten instances
resource "aws_db_instance" "lab" {
  for_each = local.selected

  identifier             = each.key
  engine                 = "postgres"
  engine_version         = each.value.engine_version
  instance_class         = "db.t4g.micro"
  allocated_storage      = 20
  username               = "lab_admin"
  password               = var.db_password
  db_subnet_group_name   = aws_db_subnet_group.lab.name
  vpc_security_group_ids = [local.security_group_ids[each.value.security_group]]
  parameter_group_name   = local.parameter_group_names[each.value.parameter_group]

  publicly_accessible        = each.value.publicly_accessible
  storage_encrypted          = each.value.storage_encrypted
  backup_retention_period    = each.value.backup_retention_period
  auto_minor_version_upgrade = each.value.auto_minor_version_upgrade
  deletion_protection        = each.value.deletion_protection

  skip_final_snapshot = true
  apply_immediately   = true
  tags                = merge({ scenario = each.key }, each.value.tags) # e.g. lab = pg-audit-d2, note = ...
}