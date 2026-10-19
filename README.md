# TrustFleet

TrustFleet gives every machine in a hybrid fleet a short-lived x509 identity
that exists only if its measured boot is correct. A node generates its own TLS
key and TPM attestation key, extends PCRs 0/1/4/7 from a boot measurement file,
produces a TPM2 PCR quote, and submits a CSR plus that quote to an internal CA.
The CA issues a 24-hour leaf **only** when the quote signature verifies, the
single-use nonce matches, and all four PCRs equal the golden policy. The leaf is
then used for mutual TLS to the control plane, EAP-TLS network admission through
FreeRADIUS, and revocation/rotation. Operators reach the fleet through a
dashboard behind Keycloak OIDC (PKCE) with a SAML client configured.

**Threat model in one line:** no certificate without a valid TPM2 measured-boot
attestation and a live, single-use nonce — a tampered kernel never receives a
credential.

## Architecture

```
                         git push / merge request
                                   |
                     +-------------v--------------+
                     | GitLab CI: lint, unit,      |
                     | iac-test, e2e, bench        |
                     +-------------+---------------+
                                   |
                +------------------+-------------------+
                |                                      |
      +---------v----------+                +----------v-----------+
      | Terraform AWS env  |                | Terraform on-prem    |
      | VPC/subnets/SGs    |                | docker provider      |
      | EC2 nodes + CA     |                | node containers      |
      +---------+----------+                +----------+-----------+
                |  cloud-init (Ubuntu)                 |  same templates
                |  Kickstart (Fedora)                  |  mounted/rendered
                +------------------+-------------------+
                                   |
                      first boot: swtpm + PCR extend
                                   |
                        +----------v-----------+
                        | TPM2 quote (AK sig)  |
                        | nonce + PCR 0/1/4/7  |
                        +----------+-----------+
                                   |
                  POST /v1/nonce, POST /v1/enroll (TLS)
                                   |
                 +-----------------v------------------+
                 | Control plane                       |
                 | attestation gate -> policy checks   |
                 | internal CA -> SQLite ledger -> CRL |
                 +---+-------------+--------------+----+
                     |             |              |
          mTLS leaf  |     EAP-TLS |              |  OIDC/SAML
                     v             v              v
             Rust node agent   FreeRADIUS     Keycloak + dashboard
             heartbeat/rotate  EAP-TLS+CRL    operator revoke
                     |             |              |
                     +-------> CRL / re-enroll <--+
```

### Component map

| Component | Path |
|---|---|
| AWS network / node / CA modules | `terraform/modules/network`, `terraform/modules/node`, `terraform/modules/ca_host` |
| On-prem docker target (renders both artifacts) | `terraform/modules/onprem_target`, `terraform/envs/onprem` |
| Terraform tests with mocked AWS/docker providers | `terraform/tests/fleet.tftest.hcl` |
| Ubuntu cloud-init | `cloudinit/ubuntu-node.yaml.tftpl` |
| Fedora Kickstart + %post executor | `kickstart/fedora-node.ks.tftpl`, `node_bootstrap/ks_post.py` |
| First-boot TPM enrollment | `node_bootstrap/enroll.py` |
| Internal CA policy, ledger, CRL | `control_plane/ca.py`, `control_plane/revocation.py` |
| TPM quote verification + nonces | `control_plane/attestation.py` |
| API and mTLS agent endpoints | `control_plane/app.py` |
| SSO dashboard + OIDC/SAML | `control_plane/dashboard.py`, `control_plane/oidc.py`, `idp/realm-export.json` |
| Rust mTLS agent | `agent/src/main.rs` |
| PKI bootstrap (offline root, online intermediate) | `pki/bootstrap_ca.sh`, `pki/openssl.cnf` |
| FreeRADIUS EAP-TLS + CRL refresh | `docker/Dockerfile.radius`, `docker/radius/` |
| TLS edge (client cert required on `/v1/agent/*`) | `docker/nginx.conf` |
| Ansible convergence roles | `ansible/roles/{base,tpm_enroll,radius_client}` |
| Benchmark + report | `bench/enroll_bench.py`, `bench/collect_metrics.py`, `bench/report.py` |
| CI pipeline | `.gitlab-ci.yml`, `scripts/ci_local.py` |

## How to run

Prerequisites: Docker 29 with compose v2, Terraform >= 1.7, Python 3.11,
Rust stable, GNU Make. The measured build used the versions in `VERSIONS`.

```bash
make setup     # Python venv, dev tools, Ansible collections
make tf        # fmt check, init/validate every module/env, terraform test (mocked AWS)
make up        # bootstrap PKI, build images, terraform apply, start compose stack
make e2e       # real enrollment, tampered rejection, lifecycle, SSO flow
make bench     # 50 enrollments at concurrency 1 and 10 + docs/RESULTS.md
make ci        # lint, unit, iac-test, e2e, bench; log in docs/ci_local_run.txt
make down      # stop compose, destroy on-prem resources, remove the network
```

`make up` needs no AWS credentials. The AWS env is plan-only:

```bash
terraform -chdir=terraform/envs/dev plan    # 13 resources, placeholder creds/AMI
```

Endpoints after `make up`:

- Dashboard: `http://localhost:8000/dashboard` (Keycloak demo operator:
  `operator` / `operator`)
- Control plane: `http://localhost:8000` (health: `/healthz`)
- Keycloak: `http://localhost:8081`
- mTLS edge: `https://localhost:8443`

### Reproduce the tampered-kernel rejection

```bash
make up
docker exec trustfleet-node-tampered python3 /usr/local/bin/trustfleet-enroll.py \
  --config /etc/trustfleet/node.json --force
# REJECTED_PCR_MISMATCH node=trustfleet-node-tampered ...
```

That container extends PCR 4 with `...tampered-by-attacker`; the quote is real
`tpm2_quote` output from its own swtpm, signed by its AK. The CA rejects it after
signature/nonce verification and keeps the specific PCR mismatch in
`/var/lib/trustfleet/pki/last-enrollment.json`. `make e2e` prints the same line.

### Reproduce the revocation lifecycle

```bash
make e2e
# or: .venv/bin/python scripts/e2e_lifecycle.py
```

The script enrolls the Ubuntu node, proves agent mTLS and EAP-TLS work, revokes
that exact serial **through the dashboard's operator button** (real Keycloak
session), shows the agent returns `REJECTED_REVOKED` and EAP-TLS returns
`FAILURE` after the CRL window, then re-enrolls and shows both paths green
again. Raw EAP output is in `docs/eap_tls_results.txt`; the SSO trace is in
`docs/sso_flow.txt`.

## Results

All numbers below were produced in this build on the host described here; the
full tables and notes are in [`docs/RESULTS.md`](docs/RESULTS.md).

**Measured on:** Apple M3, 16 GB RAM, macOS 27.0.1 arm64; Docker Desktop VM
8 CPUs / 8.3 GB; Docker 29.8.2, compose v5.6.0, Terraform 1.16.5, Python 3.11.14,
rustc 1.99.1, OpenSSL 3.0.22 in containers (LibreSSL 3.3.6 on the host),
Keycloak 26.0.7, FreeRADIUS 3.2.5, Ubuntu 24.04, Fedora 40.

### Enrollment latency (milliseconds, 50 enrollments per level)

| Level | Stage | p50 | p95 | max |
|---|---|---:|---:|---:|
| concurrency 1 | nonce request | 4.870 | 6.125 | 6.377 |
| | TPM quote generation | 9.444 | 10.572 | 13.658 |
| | quote verification (CA) | 0.155 | 0.278 | 0.375 |
| | CSR policy + signing (CA) | 4.899 | 7.184 | 18.565 |
| | total enrollment | 814.643 | 1324.405 | 1475.216 |
| concurrency 10 | nonce request | 22.307 | 107.956 | 175.405 |
| | TPM quote generation | 34.756 | 86.419 | 126.965 |
| | quote verification (CA) | 0.330 | 1.119 | 4.255 |
| | CSR policy + signing (CA) | 40.767 | 197.584 | 429.636 |
| | total enrollment | 2531.340 | 3794.469 | 4050.727 |

Throughput: **1.074 enrollments/sec at concurrency 1** (50 in 46.571s) and
**3.257 enrollments/sec at concurrency 10** (50 in 15.352s). Concurrency 10 is
CPU-bound on this 8-vCPU Docker VM (RSA keygen + swtpm + CA), so throughput does
not scale linearly; the per-stage numbers show the contention.

### Attestation and admission decision matrix

| Case | Expected | Actual |
|---|---|---|
| Valid measured boot | ISSUED | ISSUED (HTTP 200, chain verified) |
| Tampered kernel (real swtpm quote) | REJECTED_PCR_MISMATCH | REJECTED_PCR_MISMATCH |
| Replayed nonce | REJECTED_NONCE_REPLAYED | REJECTED_NONCE_REPLAYED |
| Foreign-CA client (EAP-TLS) | FAILURE | FAILURE |
| Revoked leaf (mTLS + EAP-TLS) | REJECTED_REVOKED / FAILURE | REJECTED_REVOKED / FAILURE |

### Admission, revocation, and chain checks

| Metric | Measured |
|---|---|
| EAP-TLS valid attested cert | SUCCESS |
| EAP-TLS revoked cert | FAILURE |
| EAP-TLS cert from foreign CA | FAILURE |
| EAP-TLS after re-enrollment/rotation | SUCCESS |
| Revocation → agent 403 | 0.060 s |
| Revocation → EAP-TLS failure (CRL refresh window) | 3.050 s |
| `openssl verify` leaf chain, n=20 | mean 3.676 ms, p50 3.571 ms, max 4.719 ms |

### IaC, convergence, and tests

| Metric | Measured |
|---|---|
| `terraform test` | 3 runs passed, 17 assertions passed (mocked AWS/docker) |
| Ansible run 1 (fresh nodes) | Fedora changed=17, Ubuntu changed=12 |
| Ansible run 2 (same playbook) | Fedora changed=0, Ubuntu changed=0 |
| pytest (non-integration) | 46 passed |
| pytest integration | 3 passed in `make e2e` |
| Rust tests | 7 passed |
| Coverage (non-integration suite) | 81.25% |
| Local `make ci` stages | lint 2.17s, unit 11.01s, iac-test 14.46s, e2e 34.16s, bench 91.81s |

The local CI run is in [`docs/ci_local_run.txt`](docs/ci_local_run.txt). CI is
not pushed to a GitLab instance in this build; `.gitlab-ci.yml` is validated by
`tests/test_ci_config.py` (stage order, pinned images, MR/main e2e rules, manual
bench).

### Limitations / not measured

- **AWS was not applied.** No AWS credentials were present. `envs/dev` is
  plan-only (13 resources with placeholder credentials/AMI) and `terraform test`
  uses `mock_provider "aws"`. No real EC2/VPC/CA instance was created.
- **No hardware TPM or UEFI Secure Boot.** All quotes come from real `swtpm`
  instances, but PCR values are extended from simulated boot labels
  (`measurements/clean.txt`), not real firmware/GRUB/IMA event logs. TPM EK
  certificate validation is not implemented.
- **FreeRADIUS CRL reload uses a workaround.** The Ubuntu 3.2.5 package did not
  reload a rewritten CRL via `ca_path_reload_interval` in testing; the radius
  container polls the CRL hash every 3 seconds and restarts radiusd. The 3.05s
  propagation above is that window, not an OCSP measurement.
- **802.1X is tested with `eapol_test`**, not a real supplicant and access point.
- **SAML assertion flow is not implemented.** The Keycloak SAML client is
  configured and the IdP metadata descriptor is fetched/parsed
  (`/saml/metadata`), but the dashboard only performs OIDC login. OIDC is a real
  authorization-code + PKCE exchange with Keycloak, not a stub.
- **Keycloak is a dev deployment** (`start-dev`, demo credentials,
  `sslRequired=none` on localhost) so the automated login works over HTTP.
- **Root/intermediate keys are local unencrypted files**, not HSM-backed.
- **Benchmark is a single-host Docker Desktop measurement**; absolute latencies
  include container/VM scheduling and are not bare-metal numbers.
- **No GitLab remote run.** `make ci` and the YAML/stage tests ran locally.

## Security notes

- Root CA: 4096-bit RSA, 10 years, offline in `pki/state/offline`; the long-running
  control plane only mounts `pki/state/online`.
- Intermediate: 4096-bit RSA, 5 years, `pathlen:0`, signs only leaves.
- Leaves: 24h default, 3072-bit RSA, `CA:FALSE`, EKU clientAuth+serverAuth,
  URI SAN `trustfleet://fleet/<node_id>`, plus a DNS SAN.
- Issuance rejects CN/SAN mismatches, CA:TRUE requests, RSA < 3072, unsupported
  curves, invalid CSR signatures, replayed/expired/unknown nonces, bad quote
  signatures, wrong PCR selections, and any PCR mismatch.
- Nonces are 32 random bytes, node-bound, single-use, 120s TTL.
- The agent trusts only the TrustFleet root (no system roots) and uses TLS 1.3
  with a client certificate.
- Control-plane agent routes require a client certificate at nginx; the app
  re-parses the URI SAN, checks the serial against the SQLite ledger, and logs a
  structured JSON decision.
- Certificates and keys under `pki/state`, `runtime`, and agent key files are
  gitignored. `git ls-files` contains no `.key`, `.pem`, `.crt`, `.csr`, or
  `.srl` files.

### What changes on real hardware

Replace swtpm with a real TPM, validate EK certificates against vendor roots,
use non-exportable keys/policy sessions, enforce UEFI Secure Boot and IMA
appraisal, compare the full measured-boot event log as well as PCRs, put the
intermediate in an HSM with dual control, serve the dashboard over HTTPS with a
hardened Keycloak realm/MFA, and use a supported CRL reload or OCSP instead of
the container restart loop.

## Documentation

- [`docs/RESULTS.md`](docs/RESULTS.md) — full measured tables
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — assets, threats, residual risk
- [`docs/RUNBOOK.md`](docs/RUNBOOK.md) — enroll, rotate, revoke, rebuild
- [`docs/eap_tls_results.txt`](docs/eap_tls_results.txt) — raw `eapol_test` output
- [`docs/sso_flow.txt`](docs/sso_flow.txt) — captured OIDC flow
- [`docs/ansible_idempotence.txt`](docs/ansible_idempotence.txt) — both playbook runs
- [`docs/ci_local_run.txt`](docs/ci_local_run.txt) — local CI log
