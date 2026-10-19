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
  description = "Ubuntu 24.04 AMI. Placeholder is intentional: this env is plan-only."
  default     = "ami-00000000000000000"
}

variable "control_plane_url" {
  type    = string
  default = "https://control-plane.trustfleet.internal:8443"
}

variable "ca_url" {
  type    = string
  default = "https://ca.trustfleet.internal:8443"
}

# Plan-only env. Credentials are deliberately non-functional placeholders so
# `terraform plan` proves the graph is valid without touching any AWS account.
provider "aws" {
  region                      = var.region
  access_key                  = "mock-access-key"
  secret_key                  = "mock-secret-key"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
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
  ami_id        = var.ami_id
  name          = "trustfleet-dev-ca"
  instance_type = "t3.small"
}

module "node" {
  source             = "../../modules/node"
  name               = "trustfleet-dev-node-01"
  subnet_id          = module.network.subnet_ids[1]
  security_group_ids = [module.network.sg_ids.fleet]
  ami_id             = var.ami_id
  control_plane_url  = var.control_plane_url
  ca_url             = var.ca_url
  node_role          = "worker"
  expected_pcrs      = jsondecode(file("${path.root}/../../../docs/golden_pcrs.json"))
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
