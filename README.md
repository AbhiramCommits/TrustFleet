# TrustFleet

Gives a machine a short-lived certificate only after it proves, with a signed TPM quote, that it booted the expected software.
The certificate then opens mutual TLS to the control plane and 802.1X network access through FreeRADIUS.
Operators can revoke it from a dashboard behind Keycloak.

Environment: everything below ran on one Apple M3 laptop in Docker. The TPMs are software (`swtpm`), and the boot measurements are simulated. The AWS setup has only been planned, never created.

```
node: key + CSR + TPM quote over a one-time nonce
        |
        v
control plane: quote signature, nonce, PCRs 0/1/4/7 match -> CA issues a 24-hour certificate
        |
        +-> agent heartbeats over mTLS
        +-> EAP-TLS through FreeRADIUS, with a revocation list
```

## Results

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

Sources: [measured results](docs/RESULTS.md), [EAP-TLS output](docs/eap_tls_results.txt), [sign-in trace](docs/sso_flow.txt), [threat model](docs/THREAT_MODEL.md).

## What has been checked

| Checked | Not checked |
|---|---|
| Quotes from real `swtpm` instances, good and tampered | A hardware TPM or a cloud vTPM |
| Unit, Rust and Terraform tests (mocked AWS), in CI | Creating the AWS resources |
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

The dashboard is at http://localhost:8000/dashboard (demo login `operator` / `operator`). The [runbook](docs/RUNBOOK.md) covers rotation and revocation.

## Limitations

- The TPM's own certificate is not checked, so the CA cannot tell a software TPM from a real one.
- A quote covers PCR values extended from a text file, not a real firmware log.
- FreeRADIUS did not reload its revocation list, so its container restarts when the list changes. That is the 3-second delay.
- CA keys are plain files, and Keycloak runs in development mode with demo passwords.

## What I learned

- Attestation proves only what was measured. The TPM signs the PCR values faithfully, whoever fed them in.
- Every layer has to check the certificate itself. The TLS proxy refused expired and foreign certificates, but the app behind it trusted a header. It checked the serial number and nothing else until I added issuer and expiry checks.
- Short lifetimes do not replace revocation. A 24-hour certificate still leaves a stolen key usable for up to a day.
- Revocation is as fast as its slowest consumer: 0.06 s for the API, 3 s for FreeRADIUS.
