"""FastAPI application (health endpoint only until step 3)."""

from __future__ import annotations

from fastapi import FastAPI

app = FastAPI(title="TrustFleet Control Plane", version="0.1.0")


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}
