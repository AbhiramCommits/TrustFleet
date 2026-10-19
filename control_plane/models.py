"""Pydantic request/response models shared by the API and tests."""

from __future__ import annotations

from pydantic import BaseModel, Field


class NonceRequest(BaseModel):
    node_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,62}$")


class NonceResponse(BaseModel):
    nonce: str
    expires_at: int


class EnrollRequest(BaseModel):
    node_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,62}$")
    csr_pem: str
    ak_pub_pem: str
    quote_msg_b64: str
    quote_sig_b64: str
    pcr_bin_b64: str
    nonce: str


class EnrollResponse(BaseModel):
    certificate_pem: str
    chain_pem: str
    serial: str
    not_after: int
    timings: dict[str, float] = Field(default_factory=dict)


class RevokeRequest(BaseModel):
    serial: str = Field(min_length=2, max_length=64)
    reason: str = "unspecified"


class HeartbeatRequest(BaseModel):
    node_id: str
    pcr_digest: str
    cert_serial: str
