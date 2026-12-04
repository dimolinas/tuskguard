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
    security_group             = "private"      # a key of local.security_group_ids
    extra_security_groups      = compact([""])  # more keys (an empty list(string))
    parameter_group            = "tls_required" # tls_required | tls_optional | default (of the version's major)
    subnet_group               = "private"      # private | public | public_blocked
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
    "rds-10-worst" = merge(local.safe, {
      engine_version             = local.old_17_2
      publicly_accessible        = true
      storage_encrypted          = false
      backup_retention_period    = 0
      auto_minor_version_upgrade = false
      deletion_protection        = false
      security_group             = "open_db"
      parameter_group            = "tls_optional"
    })
  }
}

# ------------------------------------------------------------------ which instances
# The lab above, unless an evaluation dataset passes its own instances (var.instances).
locals {
  lab_instances = { for name, i in local.instances : name => merge(i, { tags = tomap({}) }) }
  selected      = var.instances == null ? local.lab_instances : var.instances
}

# ------------------------------------------------------------------ network
# Three DB subnet groups. private: the main route table, no route out (the ten-instance lab).
# public: routed to the internet gateway. public_blocked: routed too, but its network ACL denies
# 5432 from the internet. Each group has one kind of subnet, so where the emulator places an
# instance (always us-east-1a) does not change what RDS-10 finds.
resource "aws_vpc" "lab" {
  cidr_block = "10.60.0.0/16"
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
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

locals {
  routed_subnets = { # name => [cidr, zone]
    public_a  = ["10.60.3.0/24", "us-east-1a"]
    public_b  = ["10.60.4.0/24", "us-east-1b"]
    blocked_a = ["10.60.5.0/24", "us-east-1a"]
    blocked_b = ["10.60.6.0/24", "us-east-1b"]
  }
}

resource "aws_subnet" "routed" {
  for_each          = local.routed_subnets
  vpc_id            = aws_vpc.lab.id
  cidr_block        = each.value[0]
  availability_zone = each.value[1]
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
}

resource "aws_route_table_association" "routed" {
  for_each       = aws_subnet.routed
  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

# RDS-10 decoy: routed to the internet, but the ACL drops 5432 before the security group sees it.
resource "aws_network_acl" "deny_db" {
  vpc_id     = aws_vpc.lab.id
  subnet_ids = [aws_subnet.routed["blocked_a"].id, aws_subnet.routed["blocked_b"].id]

  ingress {
    rule_no    = 90
    action     = "deny"
    protocol   = "tcp"
    from_port  = 5432
    to_port    = 5432
    cidr_block = "0.0.0.0/0"
  }

  ingress {
    rule_no    = 100
    action     = "allow"
    protocol   = "-1"
    from_port  = 0
    to_port    = 0
    cidr_block = "0.0.0.0/0"
  }

  egress {
    rule_no    = 100
    action     = "allow"
    protocol   = "-1"
    from_port  = 0
    to_port    = 0
    cidr_block = "0.0.0.0/0"
  }
}

resource "aws_db_subnet_group" "public" {
  name       = "pg-audit-public"
  subnet_ids = [aws_subnet.routed["public_a"].id, aws_subnet.routed["public_b"].id]
}

resource "aws_db_subnet_group" "public_blocked" {
  name       = "pg-audit-public-blocked"
  subnet_ids = [aws_subnet.routed["blocked_a"].id, aws_subnet.routed["blocked_b"].id]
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

# D5 (RDS-02): the DB port open to the whole internet without "0.0.0.0/0 on 5432".
resource "aws_security_group" "split_open" {
  name        = "ten-split-open"
  description = "PostgreSQL open to 0.0.0.0/1 and 128.0.0.0/1: the whole IPv4 internet (lab only)"
  vpc_id      = aws_vpc.lab.id

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1", "128.0.0.0/1"]
  }
}

resource "aws_security_group" "ipv6_open" {
  name        = "ten-ipv6-open"
  description = "PostgreSQL from the VPC over IPv4, from anywhere over IPv6 (lab only)"
  vpc_id      = aws_vpc.lab.id

  ingress {
    from_port        = 5432
    to_port          = 5432
    protocol         = "tcp"
    cidr_blocks      = [aws_vpc.lab.cidr_block]
    ipv6_cidr_blocks = ["::/0"]
  }
}

resource "aws_security_group" "all_traffic_open" {
  name        = "ten-all-traffic-open"
  description = "Every protocol and port open to the internet (lab only)"
  vpc_id      = aws_vpc.lab.id

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "range_open" {
  name        = "ten-range-open"
  description = "Ports 5000-6000 open to the internet, 5432 among them (lab only)"
  vpc_id      = aws_vpc.lab.id

  ingress {
    from_port   = 5000
    to_port     = 6000
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# D5 decoys: wide but private; the internet, but next to the DB port.
resource "aws_security_group" "private_wide" {
  name        = "ten-private-wide"
  description = "PostgreSQL from every private range (not the internet)"
  vpc_id      = aws_vpc.lab.id

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
  }
}

resource "aws_security_group" "near_port_open" {
  name        = "ten-near-port-open"
  description = "5433-5440 open to the internet, 5432 from the VPC only"
  vpc_id      = aws_vpc.lab.id

  ingress {
    from_port   = 5433
    to_port     = 5440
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

# Other majors (D5) need groups of their own family. rds.force_ssl is static before PostgreSQL 15,
# so it applies at the next reboot.
locals {
  major = { for name, i in local.selected : name => split(".", i.engine_version)[0] }
  other_major_groups = toset([for name, i in local.selected : "${i.parameter_group}-${local.major[name]}"
  if i.parameter_group != "default" && local.major[name] != "17"])
}

resource "aws_db_parameter_group" "by_major" {
  for_each = local.other_major_groups
  name     = "ten-${replace(split("-", each.key)[0], "_", "-")}-pg${split("-", each.key)[1]}"
  family   = "postgres${split("-", each.key)[1]}"

  parameter {
    name         = "rds.force_ssl"
    value        = startswith(each.key, "tls_required") ? "1" : "0"
    apply_method = "pending-reboot"
  }
}

locals {
  security_group_ids = {
    private          = aws_security_group.private.id
    open_db          = aws_security_group.open_db.id
    https_open       = aws_security_group.https_open.id
    split_open       = aws_security_group.split_open.id
    ipv6_open        = aws_security_group.ipv6_open.id
    all_traffic_open = aws_security_group.all_traffic_open.id
    range_open       = aws_security_group.range_open.id
    private_wide     = aws_security_group.private_wide.id
    near_port_open   = aws_security_group.near_port_open.id
  }
  parameter_group_names = { # PostgreSQL 17; other majors use aws_db_parameter_group.by_major
    tls_required = aws_db_parameter_group.tls_required.name
    tls_optional = aws_db_parameter_group.tls_optional.name
  }
  subnet_group_names = {
    private        = aws_db_subnet_group.lab.name
    public         = aws_db_subnet_group.public.name
    public_blocked = aws_db_subnet_group.public_blocked.name
  }
}

# ------------------------------------------------------------------ the instances
resource "aws_db_instance" "lab" {
  for_each = local.selected

  identifier             = each.key
  engine                 = "postgres"
  engine_version         = each.value.engine_version
  instance_class         = "db.t4g.micro"
  allocated_storage      = 20
  username               = "lab_admin"
  password               = var.db_password
  db_subnet_group_name   = local.subnet_group_names[each.value.subnet_group]
  vpc_security_group_ids = [for g in concat([each.value.security_group], each.value.extra_security_groups) : local.security_group_ids[g]]
  parameter_group_name = (each.value.parameter_group == "default" ? null # RDS uses default.postgres<major>
    : local.major[each.key] == "17" ? local.parameter_group_names[each.value.parameter_group]
  : aws_db_parameter_group.by_major["${each.value.parameter_group}-${local.major[each.key]}"].name)

  publicly_accessible        = each.value.publicly_accessible
  storage_encrypted          = each.value.storage_encrypted
  backup_retention_period    = each.value.backup_retention_period
  auto_minor_version_upgrade = each.value.auto_minor_version_upgrade
  deletion_protection        = each.value.deletion_protection

  skip_final_snapshot = true
  apply_immediately   = true
  tags                = merge({ scenario = each.key }, each.value.tags) # e.g. lab = pg-audit-d2, note = ...
}