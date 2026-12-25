# TrustFleet operator runbook

All commands are run from the repository root unless stated otherwise.

## Prerequisites

- Docker Engine/Desktop with compose v2 (`docker compose version`).
- Terraform >= 1.7 (this build used 1.16.5).
- Python 3.11 with venv, Rust stable, GNU Make.
- No AWS credentials are needed for `make tf`. `scripts/aws_up.sh` creates the dev environment in a real account

## Bring up / rebuild the on-prem target

```bash
make setup          # Python venv + Ansible collections
make up             # bootstrap PKI, build images, terraform apply, compose up
make e2e            # enrollment + tamper rejection + lifecycle, ends green
make down           # compose down + terraform destroy + remove network
```

`make up` preserves `pki/state/`; deleting it creates a brand-new root and
intermediate and invalidates every leaf. Do that only intentionally:

```bash
make down
rm -rf pki/state
make up
```

The control plane is at `http://localhost:8000`, the dashboard at
`http://localhost:8000/dashboard`, Keycloak at `http://localhost:8081`, and the
mTLS edge at `https://localhost:8443`.

## Enroll a new node

1. Add the node to `terraform/envs/onprem/main.tf` (or the AWS env) with a
   unique `node_id` matching `^[a-z0-9][a-z0-9-]{2,62}$`.
2. Make sure its first-boot measurement file produces the golden PCRs. If the
   boot image changed, update `measurements/clean.txt`, regenerate
   `docs/golden_pcrs.json`, and roll that policy to the CA **before** enrolling.
3. Recreate the node:

```bash
terraform -chdir=terraform/envs/onprem apply -auto-approve
```

4. Verify:

```bash
docker exec <container> systemctl status trustfleet-enroll.service --no-pager
docker exec <container> cat /var/lib/trustfleet/pki/last-enrollment.json
docker exec <container> openssl x509 -in /var/lib/trustfleet/pki/node.crt -noout -subject -ext subjectAltName
```

A rejection writes the specific code to `last-enrollment.json` and the journal
(`REJECTED_PCR_MISMATCH`, `REJECTED_NONCE_*`, `REJECTED_CSR_*`). Fix the cause
and re-run with `--force`.

## Revoke a node

Dashboard: sign in at `/dashboard` with the demo operator (`operator` /
`operator`), find the serial, press **revoke**.

API (automation): 

```bash
curl -s -X POST http://localhost:8000/v1/revoke \
  -H 'content-type: application/json' \
  -H "x-operator-token: ${TF_OPERATOR_TOKEN:-dev-operator-token}" \
  -d '{"serial":"<SERIAL>","reason":"key_compromise"}'
```

Verify the CRL and the two enforcement paths:

```bash
curl -s http://localhost:8000/v1/crl | openssl crl -noout -text | grep -A2 <SERIAL>
docker exec trustfleet-node-ubuntu /usr/local/bin/trustfleet-agent \
  --config /etc/trustfleet/agent.json --once    # exit 3, REJECTED_REVOKED

docker exec trustfleet-node-ubuntu eapol_test \
  -c /tmp/trustfleet-eap.conf -a "$(docker exec trustfleet-node-ubuntu getent hosts radius | awk '{print $1}')" \
  -s testing123 -p 1812                          # FAILURE after the CRL window
```

Re-enroll to restore service:

```bash
docker exec trustfleet-node-ubuntu python3 /usr/local/bin/trustfleet-enroll.py \
  --config /etc/trustfleet/node.json --force
```

The agent picks up the new full chain on its next run; the rotation timer calls
`enroll.py --rotate` hourly.

## Rotate the intermediate CA

The root stays offline. This is a manual, deliberate operation because it
invalidates the old intermediate's revocation state.

1. Generate a new intermediate key/CSR and sign it with the offline root:

```bash
cd pki/state/online
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out intermediate-new.key
openssl req -new -sha256 -key intermediate-new.key \
  -subj "/O=TrustFleet/CN=TrustFleet Online Intermediate CA (rotated $(date +%Y%m%d))" \
  -out intermediate-new.csr
openssl x509 -req -sha256 -days 1825 -in intermediate-new.csr \
  -CA ../offline/root.crt -CAkey ../offline/root.key -CAcreateserial \
  -extfile ../../openssl.cnf -extensions v3_intermediate \
  -out intermediate-new.crt
```

2. Replace `intermediate.key` / `intermediate.crt` atomically, rebuild
   `chain.pem`, `control-plane-chain.pem`, and the FreeRADIUS `ca/` hashed
   directory. Re-run `openssl rehash ca`.
3. Restart `control-plane`, `edge`, and `radius`:

```bash
docker compose up -d --force-recreate control-plane edge radius
```

4. Re-enroll every node so new leaves are signed by the new intermediate:

```bash
for n in trustfleet-node-ubuntu trustfleet-node-fedora; do
  docker exec "$n" python3 /usr/local/bin/trustfleet-enroll.py \
    --config /etc/trustfleet/node.json --force
done
curl -s http://localhost:8000/v1/crl | openssl crl -noout -text | head
```

5. Keep the old intermediate's CRL available until all old leaves expire (max
   24h), then remove it. If you need immediate invalidation, revoke every leaf
   issued by the old intermediate before switching.

## Recover from a suspected CA compromise

1. `make down`.
2. Move `pki/state` aside and create a new root/intermediate with `make pki`.
3. Update the root trust anchor in the node user-data/Kickstart (Terraform
   reads it from `pki/state/offline/root.crt` for the on-prem target).
4. `make up`, re-enroll all nodes, and verify the new chain.
5. Rotate the Keycloak operator credentials and the operator token.

## Troubleshooting

| Symptom | Check |
|---|---|
| `CA_BUNDLE_MISSING` | Is `/etc/trustfleet/ca.crt` non-empty? Re-run `make up`; Terraform injects the root at render time |
| `REJECTED_PCR_MISMATCH` | Compare `/etc/trustfleet/measurements.txt` with `measurements/clean.txt` and `docs/golden_pcrs.json` |
| `REJECTED_NONCE_*` | Clock skew or a duplicate enrollment; request a fresh nonce |
| EAP `FAILURE` with a valid cert | Check `docker logs trustfleet-radius-1` for CRL/trust errors and that `/pki/ca` is readable |
| Dashboard redirects to Keycloak but login loops | Keycloak cookie/hostname issue; the automated flow in `scripts/sso_flow.py` documents the localhost Secure-cookie workaround |
| `terraform apply` hangs on Docker provider | This build pins `kreuzwerker/docker` 3.8.0 and builds node images with `docker build` outside Terraform; do not add `docker_image` build resources |
