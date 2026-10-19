# TrustFleet PKI

Generated keys and certificates live under `pki/state/` and are gitignored.
The offline root is created once by `pki/bootstrap_ca.sh`; the control plane
only receives `pki/state/online/` (intermediate key, cert, chain, CRL, DB).
