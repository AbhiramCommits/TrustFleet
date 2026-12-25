"""Runtime settings for the TrustFleet control plane.

All values are read from environment variables so the same image works for
local compose, CI, and a real deployment.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    state_dir: Path
    pki_dir: Path
    golden_pcrs: Path
    db_path: Path
    ak_registry: Path | None
    nonce_ttl_seconds: int
    leaf_lifetime_hours: int
    server_cert: Path
    server_key: Path
    ca_cert: Path
    operator_token: str
    oidc_issuer: str
    oidc_public_issuer: str
    oidc_client_id: str
    oidc_client_secret: str
    oidc_redirect_uri: str
    session_secret: str
    crl_url: str
    public_base_url: str

    @classmethod
    def from_env(cls) -> Settings:
        state_dir = Path(os.environ.get("TF_STATE_DIR", "pki/state/online"))
        return cls(
            state_dir=state_dir,
            pki_dir=Path(os.environ.get("TF_PKI_DIR", "pki/state")),
            golden_pcrs=Path(os.environ.get("TF_GOLDEN_PCRS", "docs/golden_pcrs.json")),
            db_path=Path(os.environ.get("TF_DB_PATH", str(state_dir / "ledger.sqlite3"))),
            # Without a registry, any TPM key is accepted (the local software TPMs).
            ak_registry=Path(os.environ["TF_AK_REGISTRY"])
            if os.environ.get("TF_AK_REGISTRY")
            else None,
            nonce_ttl_seconds=int(os.environ.get("TF_NONCE_TTL", "120")),
            leaf_lifetime_hours=int(os.environ.get("TF_LEAF_HOURS", "24")),
            server_cert=Path(
                os.environ.get("TF_SERVER_CERT", str(state_dir / "control-plane.crt"))
            ),
            server_key=Path(os.environ.get("TF_SERVER_KEY", str(state_dir / "control-plane.key"))),
            ca_cert=Path(os.environ.get("TF_CA_CERT", str(state_dir / "chain.pem"))),
            operator_token=os.environ.get("TF_OPERATOR_TOKEN", "dev-operator-token"),
            oidc_issuer=os.environ.get("TF_OIDC_ISSUER", "http://idp:8080/realms/trustfleet"),
            oidc_public_issuer=os.environ.get(
                "TF_OIDC_PUBLIC_ISSUER", "http://localhost:8081/realms/trustfleet"
            ),
            oidc_client_id=os.environ.get("TF_OIDC_CLIENT_ID", "trustfleet-dashboard"),
            oidc_client_secret=os.environ.get("TF_OIDC_CLIENT_SECRET", ""),
            oidc_redirect_uri=os.environ.get(
                "TF_OIDC_REDIRECT_URI", "http://localhost:8000/dashboard/callback"
            ),
            session_secret=os.environ.get("TF_SESSION_SECRET", "dev-only-change-me"),
            crl_url=os.environ.get("TF_CRL_URL", "http://localhost:8000/v1/crl"),
            public_base_url=os.environ.get("TF_PUBLIC_BASE_URL", "http://localhost:8000"),
        )


settings = Settings.from_env()
