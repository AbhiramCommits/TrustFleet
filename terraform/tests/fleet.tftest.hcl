mock_provider "aws" {}
mock_provider "docker" {}
mock_provider "local" {}

variables {
  ssh_cidr = "10.42.0.0/16"
}

run "network_ingress_is_restricted" {
  command = plan

  module {
    source = "./modules/network"
  }

  variables {
    name     = "tf-test"
    ssh_cidr = "10.42.0.0/16"
  }

  assert {
    condition     = alltrue([for r in output.ingress_rules : !contains(r.cidr_blocks, "0.0.0.0/0") if r.from_port == 22])
    error_message = "SSH ingress must not be open to 0.0.0.0/0."
  }

  assert {
    condition     = [for r in output.ingress_rules : r if r.from_port == 22][0].cidr_blocks == tolist(["10.42.0.0/16"])
    error_message = "SSH ingress must come from the operator CIDR variable only."
  }

  assert {
    condition = alltrue([
      for r in output.ingress_rules :
      (r.from_port == 443 && r.protocol == "tcp") ||
      (r.from_port == 1812 && r.protocol == "udp") ||
      (r.from_port == 22 && r.protocol == "tcp")
    ])
    error_message = "Only 443/tcp, 1812/udp and 22/tcp may be exposed."
  }

  assert {
    condition     = alltrue([for s in aws_subnet.public : s.map_public_ip_on_launch])
    error_message = "Without a NAT gateway, nodes need a public address to install packages."
  }

  assert {
    condition     = length(output.subnet_ids) == 2
    error_message = "The VPC must have exactly two subnets."
  }
}

run "node_cloudinit_and_hardening" {
  command = plan

  module {
    source = "./modules/node"
  }

  variables {
    name               = "node-test-01"
    subnet_id          = "subnet-123"
    security_group_ids = ["sg-123"]
    ami_id             = "ami-123"
    control_plane_url  = "https://control-plane.test:8443"
    ca_url             = "https://ca.test:8443"
    enroll_script      = "# enroll placeholder"
    expected_pcrs = {
      "0" = "1e705ab883109837e1620b43022ac02d262a72daee469645724f51ee0e7d56e7"
      "1" = "3c54482c845c4372f9d5c3b21f0c441f8d92242027662ff97da5fa80fc3a87e2"
      "4" = "a2509e436976e6fed6b13893d172e3bb8855e3fa8c172c94c4980c5d4c127bd9"
      "7" = "056868499958370fc7545005accdcaddb1d8cf8656f532dc99469a9e00238497"
    }
  }

  assert {
    condition     = strcontains(output.user_data, "https://control-plane.test:8443")
    error_message = "cloud-init must carry the control plane URL."
  }

  assert {
    condition     = strcontains(output.user_data, "a2509e436976e6fed6b13893d172e3bb8855e3fa8c172c94c4980c5d4c127bd9")
    error_message = "cloud-init must carry the golden PCR policy (PCR 4)."
  }

  assert {
    condition     = strcontains(output.user_data, "trustfleet-enroll.service")
    error_message = "cloud-init must install the enrollment unit."
  }

  assert {
    condition     = strcontains(output.user_data, "Requires=trustfleet-enroll.service")
    error_message = "The agent unit must require the enrollment unit (ordered after it)."
  }

  assert {
    condition     = strcontains(output.user_data, "/var/lib/trustfleet/tpm/** rwk,")
    error_message = "AppArmor must let swtpm use its state folder, or no Ubuntu node can enroll."
  }

  assert {
    condition     = output.imds_tokens_required
    error_message = "IMDSv2 (http_tokens=required) must be enforced."
  }

  assert {
    condition     = output.root_volume_encrypted
    error_message = "Root volume encryption must be enabled."
  }

  assert {
    condition     = strcontains(output.iam_policy_json, "logs:PutLogEvents")
    error_message = "The instance profile must carry the least-privilege logging policy."
  }
}

run "real_enroll_script_fits_into_user_data" {
  command = plan

  module {
    source = "./modules/node"
  }

  variables {
    name               = "node-test-02"
    subnet_id          = "subnet-123"
    security_group_ids = ["sg-123"]
    ami_id             = "ami-123"
    control_plane_url  = "https://control-plane.test:8443"
    ca_url             = "https://ca.test:8443"
    enroll_script      = file("../node_bootstrap/enroll.py")
    expected_pcrs      = { "0" = "1e705ab883109837e1620b43022ac02d262a72daee469645724f51ee0e7d56e7" }
  }

  assert {
    condition     = output.user_data_bytes <= 16384
    error_message = "AWS accepts at most 16 KB of user data."
  }
}

run "onprem_renders_both_artifacts" {
  command = plan

  module {
    source = "./modules/onprem_target"
  }

  variables {
    network_name          = "tf-test"
    measurements_clean    = <<-EOT
      0:firmware:UEFI:firmware-v1
      1:bootloader:GRUB:2.12-trustfleet
      4:kernel:KERNEL:6.8.0-40-trustfleet
      7:secureboot:SecureBoot:enabled
    EOT
    measurements_tampered = "4:kernel:KERNEL:6.8.0-40-tampered-by-attacker"
    enroll_script         = "# enroll placeholder"
    expected_pcrs = {
      "0" = "1e705ab883109837e1620b43022ac02d262a72daee469645724f51ee0e7d56e7"
      "4" = "a2509e436976e6fed6b13893d172e3bb8855e3fa8c172c94c4980c5d4c127bd9"
    }
  }

  assert {
    condition     = strcontains(output.fedora_kickstart, "ima_policy=tcb")
    error_message = "Kickstart bootloader args must enable IMA measurement."
  }

  assert {
    condition     = strcontains(output.fedora_kickstart, "tpm_tis.interrupts=0")
    error_message = "Kickstart bootloader args must configure the TPM."
  }

  assert {
    condition     = strcontains(output.fedora_kickstart, "%packages")
    error_message = "Kickstart must contain a package section."
  }

  assert {
    condition     = strcontains(output.fedora_kickstart, "tpm2-tools")
    error_message = "Kickstart must install tpm2-tools."
  }

  assert {
    condition     = strcontains(output.ubuntu_user_data, "trustfleet-node-ubuntu")
    error_message = "Ubuntu user-data must be rendered for the on-prem node."
  }

  assert {
    condition     = strcontains(output.tampered_user_data, "tampered-by-attacker")
    error_message = "The tampered node must receive a different measurement."
  }
}
