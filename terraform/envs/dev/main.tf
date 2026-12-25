terraform {
  required_version = ">= 1.7"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.82.1"
    }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "ssh_cidr" {
  type    = string
  default = "10.42.0.0/16"
}

variable "ami_id" {
  type        = string
  description = "Machine image. Empty means the current Ubuntu 24.04 image from Canonical."
  default     = ""
}

variable "control_plane_url" {
  type    = string
  default = "https://control-plane.trustfleet.internal:8443"
}

variable "ca_url" {
  type    = string
  default = "https://ca.trustfleet.internal:8443"
}

variable "ca_bundle_pem" {
  type        = string
  description = "Root certificate the node uses to check the control plane. A node can't enroll without it."
  default     = ""
}

# Credentials come from the environment, for example AWS_PROFILE.
provider "aws" {
  region = var.region
}

data "aws_ssm_parameter" "ubuntu" {
  count = var.ami_id == "" ? 1 : 0
  name  = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
}

locals {
  ami_id = var.ami_id != "" ? var.ami_id : nonsensitive(data.aws_ssm_parameter.ubuntu[0].value)
}

module "network" {
  source   = "../../modules/network"
  name     = "trustfleet-dev"
  ssh_cidr = var.ssh_cidr
}

module "ca_host" {
  source        = "../../modules/ca_host"
  subnet_id     = module.network.subnet_ids[0]
  vpc_id        = module.network.vpc_id
  vpc_cidr      = "10.42.0.0/16"
  ssh_cidr      = var.ssh_cidr
  ami_id        = local.ami_id
  name          = "trustfleet-dev-ca"
  instance_type = "t3.small"
}

module "node" {
  source             = "../../modules/node"
  name               = "trustfleet-dev-node-01"
  subnet_id          = module.network.subnet_ids[1]
  security_group_ids = [module.network.sg_ids.fleet]
  ami_id             = local.ami_id
  control_plane_url  = var.control_plane_url
  ca_url             = var.ca_url
  node_role          = "worker"
  expected_pcrs      = jsondecode(file("${path.root}/../../../docs/golden_pcrs.json"))
  ca_bundle_pem      = var.ca_bundle_pem
  enroll_script      = file("${path.root}/../../../node_bootstrap/enroll.py")
}

output "vpc_id" {
  value = module.network.vpc_id
}

output "subnet_ids" {
  value = module.network.subnet_ids
}

output "node_user_data_contains_control_plane" {
  value = can(regex(var.control_plane_url, module.node.user_data))
}

output "ca_endpoint" {
  value = module.ca_host.ca_endpoint
}

output "instance_ids" {
  value = { ca = module.ca_host.instance_id, node = module.node.instance_id }
}
