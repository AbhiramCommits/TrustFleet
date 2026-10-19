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

provider "docker" {
  host = "unix:///var/run/docker.sock"
}

module "onprem" {
  source = "../../modules/onprem_target"

  network_name          = "trustfleet"
  control_plane_url     = "https://edge:8443"
  ca_url                = "https://edge:8443"
  expected_pcrs         = jsondecode(file("${path.root}/../../../docs/golden_pcrs.json"))
  measurements_clean    = file("${path.root}/../../../measurements/clean.txt")
  measurements_tampered = file("${path.root}/../../../measurements/tampered.txt")
  enroll_script         = file("${path.root}/../../../node_bootstrap/enroll.py")
  ca_bundle_pem         = try(file("${path.root}/../../../pki/state/offline/root.crt"), "")
  repo_root             = abspath("${path.root}/../../..")
}

output "network_name" {
  value = module.onprem.network_name
}

output "nodes" {
  value = {
    ubuntu   = module.onprem.ubuntu_container_id
    fedora   = module.onprem.fedora_container_id
    tampered = module.onprem.tampered_container_id
  }
}
