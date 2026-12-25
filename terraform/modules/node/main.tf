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
  type = string
}

variable "subnet_id" {
  type = string
}

variable "security_group_ids" {
  type = list(string)
}

variable "instance_type" {
  type    = string
  default = "t3.micro"
}

variable "ami_id" {
  type        = string
  description = "Ubuntu 24.04 AMI. Passed in so plans stay credential-free and deterministic."
}

variable "control_plane_url" {
  type = string
}

variable "ca_url" {
  type = string
}

variable "node_role" {
  type    = string
  default = "worker"
}

variable "expected_pcrs" {
  type        = map(string)
  description = "Golden PCR values (PCR index -> sha256 hex) that the CA will compare against."
}

variable "measurements" {
  type        = string
  description = "Simulated boot measurement lines used to extend PCRs at first boot."
  default     = <<-EOT
    0:firmware:UEFI:firmware-v1
    1:bootloader:GRUB:2.12-trustfleet
    4:kernel:KERNEL:6.8.0-40-trustfleet
    7:secureboot:SecureBoot:enabled
  EOT
}

variable "enroll_script" {
  type        = string
  description = "Contents of node_bootstrap/enroll.py injected into user-data."
}

variable "ca_bundle_pem" {
  type        = string
  description = "PEM of the TrustFleet root CA used to verify the enrollment endpoint."
  default     = ""
}

variable "agent_binary_path" {
  type    = string
  default = "/usr/local/bin/trustfleet-agent"
}

variable "tags" {
  type    = map(string)
  default = { project = "trustfleet" }
}

locals {
  user_data = templatefile("${path.module}/../../../cloudinit/ubuntu-node.yaml.tftpl", {
    node_id            = var.name
    node_role          = var.node_role
    control_plane_url  = var.control_plane_url
    ca_url             = var.ca_url
    expected_pcrs_json = jsonencode(var.expected_pcrs)
    measurements       = var.measurements
    enroll_script      = var.enroll_script
    ca_bundle_pem      = var.ca_bundle_pem
    agent_binary_path  = var.agent_binary_path
  })
}

locals {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })

  least_privilege_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "DescribeOwnInstance"
        Effect   = "Allow"
        Action   = ["ec2:DescribeInstances", "ec2:DescribeTags"]
        Resource = "*"
      },
      {
        Sid      = "WriteOwnLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:aws:logs:*:*:log-group:/trustfleet/${var.name}:*"
      }
    ]
  })
}

resource "aws_iam_role" "node" {
  name               = "${var.name}-node-role"
  assume_role_policy = local.assume_role_policy
  tags               = var.tags
}

resource "aws_iam_role_policy" "node" {
  name   = "${var.name}-least-privilege"
  role   = aws_iam_role.node.id
  policy = local.least_privilege_policy
}

resource "aws_iam_instance_profile" "node" {
  name = "${var.name}-instance-profile"
  role = aws_iam_role.node.name
}

resource "aws_instance" "this" {
  ami                         = var.ami_id
  instance_type               = var.instance_type
  subnet_id                   = var.subnet_id
  vpc_security_group_ids      = var.security_group_ids
  iam_instance_profile        = aws_iam_instance_profile.node.name
  user_data_base64            = base64gzip(local.user_data) # AWS allows 16 KB; cloud-init unpacks it
  user_data_replace_on_change = true
  monitoring                  = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "enabled"
  }

  root_block_device {
    encrypted   = true
    volume_type = "gp3"
    volume_size = 24
  }

  tags = merge(var.tags, { Name = var.name, Role = var.node_role })
}

output "instance_id" {
  value = aws_instance.this.id
}

output "user_data" {
  value = local.user_data
}

output "iam_policy_json" {
  value = local.least_privilege_policy
}

output "imds_tokens_required" {
  value = aws_instance.this.metadata_options[0].http_tokens == "required"
}

output "root_volume_encrypted" {
  value = aws_instance.this.root_block_device[0].encrypted
}

output "user_data_bytes" {
  value = floor(length(aws_instance.this.user_data_base64) * 3 / 4)
}
