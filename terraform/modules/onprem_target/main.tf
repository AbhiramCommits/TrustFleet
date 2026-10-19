terraform {
  required_version = ">= 1.7"
  required_providers {
    docker = {
      source  = "kreuzwerker/docker"
      version = "3.8.0"
    }
    local = {
      source  = "hashicorp/local"
      version = "2.5.2"
    }
  }
}

variable "network_name" {
  type    = string
  default = "trustfleet"
}

variable "node_ubuntu_name" {
  type    = string
  default = "trustfleet-node-ubuntu"
}

variable "node_fedora_name" {
  type    = string
  default = "trustfleet-node-fedora"
}

variable "node_tampered_name" {
  type    = string
  default = "trustfleet-node-tampered"
}

variable "control_plane_url" {
  type    = string
  default = "https://control-plane:8443"
}

variable "ca_url" {
  type    = string
  default = "https://ca:8443"
}

variable "expected_pcrs" {
  type = map(string)
}

variable "measurements_clean" {
  type = string
}

variable "measurements_tampered" {
  type = string
}

variable "enroll_script" {
  type = string
}

variable "ca_bundle_pem" {
  type        = string
  default     = ""
  description = "Root CA PEM written to /etc/trustfleet/ca.crt on every node."
}

variable "agent_binary_path" {
  type    = string
  default = "/usr/local/bin/trustfleet-agent"
}

variable "repo_root" {
  type    = string
  default = ""
}

variable "ubuntu_image" {
  type    = string
  default = "trustfleet/node-ubuntu:0.1.0"
}

variable "fedora_image" {
  type    = string
  default = "trustfleet/node-fedora:0.1.0"
}

locals {
  repo_root = var.repo_root != "" ? var.repo_root : abspath("${path.module}/../../..")

  ubuntu_user_data = templatefile("${path.module}/../../../cloudinit/ubuntu-node.yaml.tftpl", {
    node_id            = var.node_ubuntu_name
    node_role          = "worker"
    control_plane_url  = var.control_plane_url
    ca_url             = var.ca_url
    expected_pcrs_json = jsonencode(var.expected_pcrs)
    measurements       = var.measurements_clean
    enroll_script      = var.enroll_script
    ca_bundle_pem      = var.ca_bundle_pem
    agent_binary_path  = var.agent_binary_path
  })

  fedora_kickstart = templatefile("${path.module}/../../../kickstart/fedora-node.ks.tftpl", {
    node_id            = var.node_fedora_name
    node_role          = "worker"
    control_plane_url  = var.control_plane_url
    ca_url             = var.ca_url
    expected_pcrs_json = jsonencode(var.expected_pcrs)
    measurements       = var.measurements_clean
    enroll_script      = var.enroll_script
    ca_bundle_pem      = var.ca_bundle_pem
    agent_binary_path  = var.agent_binary_path
  })

  tampered_user_data = templatefile("${path.module}/../../../cloudinit/ubuntu-node.yaml.tftpl", {
    node_id            = var.node_tampered_name
    node_role          = "worker"
    control_plane_url  = var.control_plane_url
    ca_url             = var.ca_url
    expected_pcrs_json = jsonencode(var.expected_pcrs)
    measurements       = var.measurements_tampered
    enroll_script      = var.enroll_script
    ca_bundle_pem      = var.ca_bundle_pem
    agent_binary_path  = var.agent_binary_path
  })
}

resource "terraform_data" "ubuntu_artifact_hash" {
  input = sha256(local.ubuntu_user_data)
}

resource "terraform_data" "fedora_artifact_hash" {
  input = sha256(local.fedora_kickstart)
}

resource "terraform_data" "tampered_artifact_hash" {
  input = sha256(local.tampered_user_data)
}

resource "docker_network" "trustfleet" {
  name   = var.network_name
  driver = "bridge"
}

resource "local_file" "ubuntu_user_data" {
  filename = "${local.repo_root}/runtime/onprem/${var.node_ubuntu_name}-user-data.yaml"
  content  = local.ubuntu_user_data
}

resource "local_file" "fedora_kickstart" {
  filename = "${local.repo_root}/runtime/onprem/${var.node_fedora_name}.ks"
  content  = local.fedora_kickstart
}

resource "local_file" "tampered_user_data" {
  filename = "${local.repo_root}/runtime/onprem/${var.node_tampered_name}-user-data.yaml"
  content  = local.tampered_user_data
}

resource "docker_container" "node_ubuntu" {
  name          = var.node_ubuntu_name
  image         = var.ubuntu_image
  hostname      = var.node_ubuntu_name
  privileged    = true
  restart       = "unless-stopped"
  cgroupns_mode = "host"

  env = ["TF_NODE_ID=${var.node_ubuntu_name}", "TF_NODE_OS=ubuntu"]

  volumes {
    container_path = "/etc/trustfleet/cloud-init.yaml"
    host_path      = local_file.ubuntu_user_data.filename
    read_only      = true
  }

  mounts {
    target = "/sys/fs/cgroup"
    source = "/sys/fs/cgroup"
    type   = "bind"
  }

  tmpfs = {
    "/run"      = ""
    "/run/lock" = ""
  }

  networks_advanced {
    name = docker_network.trustfleet.name
  }

  lifecycle {
    replace_triggered_by = [terraform_data.ubuntu_artifact_hash]
  }
}

resource "docker_container" "node_fedora" {
  name          = var.node_fedora_name
  image         = var.fedora_image
  hostname      = var.node_fedora_name
  privileged    = true
  restart       = "unless-stopped"
  cgroupns_mode = "host"

  env = ["TF_NODE_ID=${var.node_fedora_name}", "TF_NODE_OS=fedora"]

  volumes {
    container_path = "/etc/trustfleet/node.ks"
    host_path      = local_file.fedora_kickstart.filename
    read_only      = true
  }

  mounts {
    target = "/sys/fs/cgroup"
    source = "/sys/fs/cgroup"
    type   = "bind"
  }

  tmpfs = {
    "/run"      = ""
    "/run/lock" = ""
  }

  networks_advanced {
    name = docker_network.trustfleet.name
  }

  lifecycle {
    replace_triggered_by = [terraform_data.fedora_artifact_hash]
  }
}

resource "docker_container" "node_tampered" {
  name          = var.node_tampered_name
  image         = var.ubuntu_image
  hostname      = var.node_tampered_name
  privileged    = true
  restart       = "unless-stopped"
  cgroupns_mode = "host"

  env = ["TF_NODE_ID=${var.node_tampered_name}", "TF_NODE_OS=ubuntu", "TF_MEASUREMENTS=tampered"]

  volumes {
    container_path = "/etc/trustfleet/cloud-init.yaml"
    host_path      = local_file.tampered_user_data.filename
    read_only      = true
  }

  mounts {
    target = "/sys/fs/cgroup"
    source = "/sys/fs/cgroup"
    type   = "bind"
  }

  tmpfs = {
    "/run"      = ""
    "/run/lock" = ""
  }

  networks_advanced {
    name = docker_network.trustfleet.name
  }

  lifecycle {
    replace_triggered_by = [terraform_data.tampered_artifact_hash]
  }
}

output "network_name" {
  value = docker_network.trustfleet.name
}

output "ubuntu_container_id" {
  value = docker_container.node_ubuntu.id
}

output "fedora_container_id" {
  value = docker_container.node_fedora.id
}

output "tampered_container_id" {
  value = docker_container.node_tampered.id
}

output "ubuntu_user_data" {
  value = local.ubuntu_user_data
}

output "fedora_kickstart" {
  value = local.fedora_kickstart
}

output "tampered_user_data" {
  value = local.tampered_user_data
}
