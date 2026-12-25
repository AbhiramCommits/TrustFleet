# Three small machines on Google Cloud: one runs the CA and control plane, two are nodes
# with Secure Boot and a virtual TPM. See scripts/gcp_up.sh.
terraform {
  required_version = ">= 1.7"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

variable "project_id" { type = string }

variable "admin_cidr" {
  type        = string
  description = "The only address that may open SSH, for example 203.0.113.7/32."
  validation {
    condition     = can(cidrhost(var.admin_cidr, 0)) && !startswith(var.admin_cidr, "0.0.0.0")
    error_message = "admin_cidr must be one address range, not the whole internet."
  }
}

variable "ssh_public_key" { type = string }

variable "image" {
  type        = string
  default     = "ubuntu-os-cloud/ubuntu-2404-noble-amd64-v20261222"
  description = "Pinned, because the expected boot measurements belong to one image."
}

variable "nodes" {
  type        = map(object({ secure_boot = bool }))
  default     = { node-1 = { secure_boot = true }, node-2 = { secure_boot = true } }
  description = "Turning Secure Boot off changes PCR 7, so the node should be refused."
}

provider "google" {
  project = var.project_id
  region  = "us-central1"
  zone    = "us-central1-a"
}

resource "google_compute_network" "this" {
  name                    = "trustfleet"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "this" {
  name          = "trustfleet"
  network       = google_compute_network.this.id
  ip_cidr_range = "10.20.0.0/24"
}

resource "google_compute_firewall" "ssh" {
  name          = "trustfleet-ssh"
  network       = google_compute_network.this.id
  source_ranges = [var.admin_cidr]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_firewall" "control_plane" {
  name        = "trustfleet-control-plane"
  network     = google_compute_network.this.id
  source_tags = ["node"]
  target_tags = ["control"]
  allow {
    protocol = "tcp"
    ports    = ["8443"]
  }
}

resource "google_compute_instance" "control" {
  name         = "control"
  machine_type = "e2-medium"
  tags         = ["control"]
  boot_disk {
    initialize_params {
      image = var.image
      size  = 20
    }
  }
  network_interface {
    subnetwork = google_compute_subnetwork.this.id
    network_ip = "10.20.0.10"
    access_config {}
  }
  metadata = {
    ssh-keys               = "trustfleet:${var.ssh_public_key}"
    block-project-ssh-keys = "true"
    user-data              = <<-CLOUDINIT
      #cloud-config
      packages: [docker.io, docker-compose-v2]
      runcmd: ["usermod -aG docker trustfleet"]
    CLOUDINIT
  }
}

resource "google_compute_instance" "node" {
  for_each                  = var.nodes
  name                      = each.key
  machine_type              = "e2-small"
  tags                      = ["node"]
  allow_stopping_for_update = true
  boot_disk {
    initialize_params {
      image = var.image
      size  = 10
    }
  }
  shielded_instance_config {
    enable_secure_boot          = each.value.secure_boot
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }
  network_interface {
    subnetwork = google_compute_subnetwork.this.id
    access_config {}
  }
  metadata = {
    ssh-keys               = "trustfleet:${var.ssh_public_key}"
    block-project-ssh-keys = "true"
    user-data              = <<-CLOUDINIT
      #cloud-config
      packages: [tpm2-tools, swtpm]
      runcmd: ["systemctl disable --now unattended-upgrades"]
      write_files:
        - path: /etc/hosts
          append: true
          content: "10.20.0.10 edge\n"
    CLOUDINIT
  }
}

output "control_ip" { value = google_compute_instance.control.network_interface[0].access_config[0].nat_ip }
output "node_ips" { value = { for name, node in google_compute_instance.node : name => node.network_interface[0].access_config[0].nat_ip } }
