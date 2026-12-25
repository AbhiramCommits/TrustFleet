terraform {
  required_version = ">= 1.7"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.82.1"
    }
  }
}

variable "name" {
  type        = string
  description = "Name prefix for all network resources."
}

variable "vpc_cidr" {
  type    = string
  default = "10.42.0.0/16"
}

variable "public_subnet_cidrs" {
  type    = list(string)
  default = ["10.42.10.0/24", "10.42.20.0/24"]

  validation {
    condition     = length(var.public_subnet_cidrs) == 2
    error_message = "TrustFleet expects exactly two subnets (control plane / fleet)."
  }
}

variable "ssh_cidr" {
  type        = string
  description = "Operator CIDR allowed to reach SSH. 0.0.0.0/0 is rejected."
  default     = "10.42.0.0/16"

  validation {
    condition     = var.ssh_cidr != "0.0.0.0/0"
    error_message = "SSH must never be open to the entire internet."
  }
}

variable "availability_zones" {
  type    = list(string)
  default = ["us-east-1a", "us-east-1b"]
}

variable "tags" {
  type    = map(string)
  default = { project = "trustfleet" }
}

resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = merge(var.tags, { Name = "${var.name}-vpc" })
}

resource "aws_subnet" "public" {
  count      = length(var.public_subnet_cidrs)
  vpc_id     = aws_vpc.this.id
  cidr_block = var.public_subnet_cidrs[count.index]
  # There is no NAT gateway, so without a public address a node can't install its packages.
  # The security groups still accept nothing from outside var.ssh_cidr and the VPC.
  map_public_ip_on_launch = true
  availability_zone       = var.availability_zones[count.index]
  tags                    = merge(var.tags, { Name = "${var.name}-public-${count.index}" })
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = merge(var.tags, { Name = "${var.name}-igw" })
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
  tags = merge(var.tags, { Name = "${var.name}-public" })
}

resource "aws_route_table_association" "public" {
  count          = length(aws_subnet.public)
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "fleet" {
  name        = "${var.name}-fleet"
  description = "TrustFleet fleet: control plane 443, RADIUS 1812/udp, SSH from operator CIDR only."
  vpc_id      = aws_vpc.this.id
  tags        = merge(var.tags, { Name = "${var.name}-fleet" })

  ingress {
    description = "control plane mTLS"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  ingress {
    description = "FreeRADIUS EAP-TLS"
    from_port   = 1812
    to_port     = 1812
    protocol    = "udp"
    cidr_blocks = [var.vpc_cidr]
  }

  ingress {
    description = "operator SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.ssh_cidr]
  }

  egress {
    description = "outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

output "vpc_id" {
  value = aws_vpc.this.id
}

output "subnet_ids" {
  value = aws_subnet.public[*].id
}

output "sg_ids" {
  value = { fleet = aws_security_group.fleet.id }
}

# Machine-readable ingress snapshot used by terraform test assertions.
output "ingress_rules" {
  value = [
    for rule in aws_security_group.fleet.ingress : {
      from_port   = rule.from_port
      to_port     = rule.to_port
      protocol    = rule.protocol
      cidr_blocks = rule.cidr_blocks
    }
  ]
}
