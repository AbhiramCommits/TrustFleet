# TrustFleet threat model

## One-line claim

**No leaf certificate is issued unless a node proves, with a TPM2 quote signed
by its attestation key, that PCRs 0, 1, 4 and 7 match the golden measured-boot
policy and that the quote contains the control plane's single-use nonce.**

## Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Offline root CA key | `pki/state/offline/root.key`, never mounted into the control plane | Signs the intermediate; compromise rebuilds the whole PKI |
| Online intermediate key | `pki/state/online/intermediate.key`, mounted into the CA/control plane | Signs 24h node leaves and the CRL |
| Node TLS private key | node filesystem `/var/lib/trustfleet/pki/node.key`, mode 0600 | Proves the node's mTLS/EAP-TLS identity |
| TPM attestation key (AK) | the TPM (in Docker: files under `/var/lib/trustfleet/tpm`) | Signs PCR quotes; binds attestation to the node |
| Golden PCR policy | `docs/golden_pcrs.json`, shipped to CA and nodes | Defines the expected boot measurements |
| Certificate ledger + CRL | SQLite + `pki/state/online/crl.pem` | Revocation and operator visibility |
| IdP session | Keycloak + signed dashboard cookie | Operator authority to revoke certificates |

## Adversaries and controls

| # | Threat | Control in TrustFleet | Residual risk |
|---|---|---|---|
| T1 | Attacker boots a tampered kernel or bootloader | Enrollment quote is compared byte-for-byte against golden PCRs 0/1/4/7; mismatch returns `REJECTED_PCR_MISMATCH` and no certificate | On Google Cloud the measurements come from the real firmware and boot loader; in Docker they are simulated strings. The kernel command line, the initrd and running software are not covered |
| T1b | Software TPM that replays a genuine boot log | With `TF_AK_REGISTRY`, the quote must be signed by the TPM key that the cloud provider reports for that machine: `REJECTED_AK_UNKNOWN` | Without the registry (the Docker setup) this attack gets a certificate |
| T2 | Replay of a previously valid quote | Nonces are 32 random bytes, node-bound, single-use, and expire after 120s; quote `extraData` must equal the nonce | A stolen live nonce within TTL could be used by a different machine only if it also holds the AK |
| T3 | CSR impersonates another node | CSR CN, URI SAN (`trustfleet://fleet/<node>`) and ledger identity must match the attesting node; CA:TRUE and weak keys are rejected | A compromised CA could ignore policy; the intermediate key is the trust root of this gate |
| T4 | Stolen node certificate/key | Leaves live 24h; revocation writes a CRL; agent gets 403 on the next heartbeat; EAP-TLS rejects after the CRL refresh window; node can re-enroll with a fresh TPM quote | Revocation is not instantaneous for FreeRADIUS (measured 3.05s here) and depends on the CRL being refreshed |
| T5 | Certificate from a foreign CA | mTLS trusts only the TrustFleet root; EAP-TLS `ca_path` contains only the TrustFleet root/intermediate; a foreign client cert fails | A misconfigured trust bundle would widen this |
| T6 | Network attacker / MITM | TLS 1.3 between agent and control plane; enrollment verifies the server against the pinned TrustFleet root; EAP-TLS server certificate is signed by the intermediate | Enrollment initial trust anchor is provisioned in cloud-init/Kickstart; protect that channel |
| T7 | Stolen operator account | Dashboard requires a real OIDC authorization-code + PKCE session; revoke requires a CSRF token tied to that session | Keycloak runs in dev mode with a demo operator in this repo; use a hardened realm and MFA in production |
| T8 | CA host compromise | Root key is offline; intermediate is online and its use is bounded to 24h leaves; all decisions are logged as JSON and in SQLite | No HSM/TPM-backed CA key in this build; an attacker with the online key can issue leaves until detected |
| T9 | Physical TPM bus / reset attacks | Out of scope for the container stand-in | Real deployments should validate EK certificates and use TPM residency/attestation policy |

## Trust boundaries

1. **Node boot → enrollment**: the node controls its own measurements; the CA
   only trusts a signed quote that matches the golden policy and a live nonce.
2. **Enrollment → mTLS**: the CA issues a leaf bound to the attested node id;
   nginx verifies the client chain and the app re-checks the URI SAN and ledger.
3. **mTLS → 802.1X**: the same leaf is used for EAP-TLS; FreeRADIUS verifies it
   against the TrustFleet CA and a CRL.
4. **Operator → dashboard**: Keycloak authenticates the human; the dashboard
   session authorizes revocation; the control plane never trusts an
   unauthenticated node-supplied id.

## Deliberate simplifications

- The Docker setup uses a software TPM (`swtpm`) and simulated boot measurements. The Google Cloud setup uses a virtual TPM and real ones.
- Root and intermediate keys are unencrypted PEM files in a lab directory.
- Keycloak runs in `start-dev` mode with a demo operator (`operator`/`operator`)
  and `sslRequired=none` on localhost so the automated OIDC flow works over HTTP.
- SAML is configured as a Keycloak client and its metadata is fetched/parsed;
  the assertion POST/ACS flow is not implemented by the dashboard.
- FreeRADIUS runs with a test shared secret (`testing123`) and a permissive
  `clients.conf` on the isolated `trustfleet` bridge network.
- Benchmark workers and nodes share one Docker Desktop host, so concurrency 10
  shows CPU contention rather than linear scaling.

## Production changes

- On physical machines, validate TPM EK certificates against the vendor root and use TPM policy
  sessions / non-exportable keys.
- Enforce UEFI Secure Boot, measured boot event logs, and IMA appraisal; compare
  event logs and PCRs, not just four final PCR values.
- Put the intermediate key in an HSM or TPM, require dual control for issuance,
  and publish signed audit logs.
- Use a hardened Keycloak realm with MFA, short sessions, and HTTPS everywhere;
  implement and test the SAML assertion/ACS path if SAML is required.
- Replace restart-on-CRL-change with a supported CRL reload mechanism or OCSP.
- Add rate limiting, request size limits, and enrollment anomaly detection.
