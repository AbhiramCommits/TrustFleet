# TrustFleet

Gives a machine a short-lived certificate only after it proves, with a signed TPM quote, that it booted the expected software.
The certificate then opens mutual TLS to the control plane and 802.1X network access through FreeRADIUS.
Operators can revoke it from a dashboard behind Keycloak.

Environment: three Google Cloud machines (Ubuntu 24.04, Secure Boot, virtual TPM) for the boot tests, two AWS machines for the network and first-boot test, and Docker on an Apple M3 with software TPMs for the rest.

```
node: key + CSR + TPM quote over a one-time nonce
        |
        v
control plane: quote signature, nonce, PCRs 0/1/4/7 and the node's TPM key match
        |      -> CA issues a 24-hour certificate
        |
        +-> agent heartbeats over mTLS
        +-> EAP-TLS through FreeRADIUS, with a revocation list
```

## Results

### Google Cloud machines with a virtual TPM

The firmware and boot loader fill the PCRs. The control plane gets each machine's TPM key from Google, not from the node.

| Case | Outcome |
|---|---|
| Two machines booted from the same image | Both got a certificate and sent a heartbeat |
| Ordinary reboot | Certificate issued |
| Secure Boot turned off | Refused: PCRs 1, 4 and 7 changed |
| One letter changed in two places in the boot loader file | Refused: PCR 4 changed |
| Both changes undone | Certificate issued |
| One node asks for the other's certificate | Refused: `REJECTED_AK_UNKNOWN` |
| Software TPM that replays the real boot log, key not checked | **Certificate issued** |
| The same attack, key checked | Refused: `REJECTED_AK_UNKNOWN` |
| Revoked certificate | Agent refused: `REJECTED_REVOKED` |

Over 20 enrollments, a TPM quote took 258 ms (p95 306) and a whole enrollment 2.2 s (p95 4.0) on small shared machines.

### Docker with software TPMs

| Case | Outcome |
|---|---|
| Expected boot measurements | Certificate issued |
| Changed kernel measurement | Refused: `REJECTED_PCR_MISMATCH` |
| Nonce used twice | Refused: `REJECTED_NONCE_REPLAYED` |
| Certificate from another CA (EAP-TLS and agent API) | Refused |
| Revoked certificate | Agent refused after 0.06 s, network after 3.05 s |
| Expired certificate at the agent API | Refused: `REJECTED_EXPIRED` |
| Rotation | Old and new certificates both work until the old one is revoked or expires |

Time to enroll, 50 enrollments at each level:

| | One at a time, p50 / p95 | Ten at a time, p50 / p95 |
|---|---:|---:|
| TPM quote | 9.4 / 10.6 ms | 34.8 / 86.4 ms |
| Check the quote | 0.16 / 0.28 ms | 0.33 / 1.12 ms |
| Check the CSR and sign | 4.9 / 7.2 ms | 40.8 / 197.6 ms |
| Whole enrollment | 815 / 1,324 ms | 2,531 / 3,794 ms |

That is 1.07 enrollments per second one at a time and 3.26 with ten at a time.

### AWS network and first boot

Terraform created 14 resources in a real account and deleted them again. No control plane ran there, so no certificate was issued.

| Case | Outcome |
|---|---|
| Second `terraform plan` | No changes |
| Ports 22 and 443 from the internet | Closed on both machines |
| Metadata tokens required, disks encrypted | Yes on both machines |
| First boot, original setup | Failed: Ubuntu's AppArmor profile kept the software TPM out of its own folder |
| First boot, after the fix | Software TPM running; enrollment stopped at the missing control plane, as expected |

Sources: [Google Cloud run](docs/gcp_attestation.json), [AWS check](docs/aws_apply.json), [measured results](docs/RESULTS.md), [EAP-TLS output](docs/eap_tls_results.txt), [sign-in trace](docs/sso_flow.txt), [threat model](docs/THREAT_MODEL.md).

## What has been checked

| Checked | Not checked |
|---|---|
| Quotes from Google Cloud virtual TPMs and from `swtpm`, good and tampered | A physical TPM chip |
| The Google Cloud and AWS setups, created and deleted with Terraform | Enrollment on AWS: its CA machine is an empty server with nothing installed |
| Unit, Rust and Terraform tests, in CI | RADIUS and Keycloak on Google Cloud |
| EAP-TLS with `eapol_test` | A real access point or switch |
| Keycloak sign-in with OIDC and PKCE | SAML: only the client is configured |
| Expiry and rotation in the control plane's tests | A node running for a full day and renewing on its own |

## How to run

Needs Docker, Terraform 1.7 or newer, Python 3.11 and Rust.

```bash
make setup
make up      # builds the CA, the images and the containers
make e2e     # enroll, tamper, revoke, enroll again
make bench
make test
make down
```

To repeat the Google Cloud run, create an empty project with billing. It costs about $0.08 an hour until the last step deletes the project.

```bash
export PROJECT_ID=...
scripts/gcp_up.sh
python3 scripts/gcp_attest.py
scripts/gcp_down.sh
```

To repeat the AWS check (about $0.05 an hour until the last step):

```bash
export AWS_PROFILE=...
scripts/aws_up.sh
python3 scripts/aws_check.py
scripts/aws_down.sh
```

The dashboard is at http://localhost:8000/dashboard (demo login `operator` / `operator`). The [runbook](docs/RUNBOOK.md) covers rotation and revocation.

## Limitations

- The TPM key check needs a list of known keys (`TF_AK_REGISTRY`). The Docker setup has none, so it accepts any TPM.
- The expected PCRs come from the first boot of one image. A boot loader or firmware update needs new values.
- PCRs 0, 1, 4 and 7 stop at the boot loader. The kernel command line and the initrd (PCRs 8 and 9) are not checked.
- In Docker, PCR values come from a text file, not from a boot.
- FreeRADIUS did not reload its revocation list, so its container restarts when the list changes. That is the 3-second delay.
- CA keys are plain files, and Keycloak runs in development mode with demo passwords.

## What I learned

- Matching PCRs are not enough. The boot log is readable, so I could replay it into a software TPM, get the same PCR values and receive a certificate. Checking whose TPM key signed the quote closed that hole.
- Every layer has to check the certificate itself. The TLS proxy refused expired and foreign certificates, but the app behind it trusted a header. It checked the serial number and nothing else until I added issuer and expiry checks.
- Short lifetimes do not replace revocation. A 24-hour certificate still leaves a stolen key usable for up to a day.
- Revocation is as fast as its slowest consumer: 0.06 s for the API, 3 s for FreeRADIUS.
- A container is not a small server. Every Docker test passed, but on a normal Ubuntu machine no node could have enrolled, because AppArmor is active there and not in the container. I only saw it by booting one and reading its log.
- A plan that passes with mocks can still be impossible to use. The start script was over AWS's 16 KB limit, and the nodes had no way to reach the internet to install their packages.
