# TrustFleet measured results

Generated: `2026-10-19T21:17:07.144647+00:00`

Every number below comes from my own runs on the host listed here. None are estimates.

## Environment

| Item | Value |
|---|---|
| host | `macOS-27.0.1-arm64-arm-64bit` |
| machine | `arm64` |
| python | `3.11.14` |
| docker | `Docker version 29.8.2, build 7fc2dff` |
| image | `trustfleet/node-ubuntu:0.1.0` |
| network | `trustfleet` |

## Enrollment latency

50 enrollments per concurrency level, each with a fresh software TPM and a fresh TLS/AK keypair. Latency in milliseconds.

### Concurrency 1 — 1.074 enrollments/sec (50 in 46.571s)

| Stage | p50 | p95 | max | mean |
|---|---:|---:|---:|---:|
| nonce request | 4.870 | 6.125 | 6.377 | 5.037 |
| TPM quote generation | 9.444 | 10.572 | 13.658 | 9.694 |
| quote verification (CA) | 0.155 | 0.278 | 0.375 | 0.169 |
| CSR policy + signing (CA) | 4.899 | 7.184 | 18.565 | 5.424 |
| enroll HTTP request | 9.658 | 12.364 | 29.543 | 10.375 |
| total enrollment | 814.643 | 1324.405 | 1475.216 | 850.519 |

### Concurrency 10 — 3.257 enrollments/sec (50 in 15.352s)

| Stage | p50 | p95 | max | mean |
|---|---:|---:|---:|---:|
| nonce request | 22.307 | 107.956 | 175.405 | 34.335 |
| TPM quote generation | 34.756 | 86.419 | 126.965 | 40.219 |
| quote verification (CA) | 0.330 | 1.119 | 4.255 | 0.508 |
| CSR policy + signing (CA) | 40.767 | 197.584 | 429.636 | 77.755 |
| enroll HTTP request | 79.908 | 302.924 | 443.288 | 113.111 |
| total enrollment | 2531.340 | 3794.469 | 4050.727 | 2451.919 |

## Attestation and admission decision matrix

| Case | Expected | Actual measured outcome |
|---|---|---|
| valid measured boot | `ISSUED` | `ISSUED (HTTP 200, chain verified)` |
| tampered kernel (real swtpm quote) | `REJECTED_PCR_MISMATCH` | `REJECTED_PCR_MISMATCH` |
| replayed nonce | `REJECTED_NONCE_REPLAYED` | `REJECTED_NONCE_REPLAYED` |
| foreign CA client (EAP-TLS) | `FAILURE` | `FAILURE` |
| revoked leaf (mTLS + EAP-TLS) | `REJECTED_REVOKED / FAILURE` | `REJECTED_REVOKED / FAILURE` |

## Revocation propagation

| Path | Seconds from dashboard revoke to rejection |
|---|---:|
| Rust agent mTLS | 0.060 |
| FreeRADIUS EAP-TLS (3s CRL poll + restart) | 3.050 |

## Certificate chain verification

`openssl verify` over a real issued leaf, n=20: mean 3.676 ms, p50 3.571 ms, max 4.719 ms.

## IaC, convergence, and test suite

| Metric | Value |
|---|---|
| terraform test runs | 3 passed, 0 failed |
| terraform assertions | 17 defined, all passed |
| Ansible run 1 | trustfleet-node-fedora: changed=17, trustfleet-node-ubuntu: changed=12 |
| Ansible run 2 | trustfleet-node-fedora: changed=0, trustfleet-node-ubuntu: changed=0 |
| pytest tests | 46 passed, coverage 81.250% |
| Rust tests | 7 passed, 0 failed |

## Local CI stage durations (`make ci`)

| Stage | Seconds |
|---|---:|
| lint | 2.17 |
| unit | 11.01 |
| iac-test | 14.46 |
| e2e | 34.16 |
| bench | 91.81 |

## Notes

- All enrollments, TPM quotes, CA signatures, EAP-TLS handshakes, and OIDC logins ran against real containers in my runs.
- Concurrency 10 has lower throughput than concurrency 1 on this host because RSA key generation, swtpm, and the CA compete for the same CPU cores; the per-stage numbers show that contention rather than hiding it.
- The FreeRADIUS 3.2.5 package did not reload a rewritten CRL via `ca_path_reload_interval`; a 3-second CRL hash poll restarts radiusd instead. This is the measured CRL refresh window.
