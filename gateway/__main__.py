"""Run the gateway: ``python -m gateway`` (TLS when TLS_CERT_FILE/TLS_KEY_FILE are set)."""

from __future__ import annotations

import os

import uvicorn

from shared.jsonlog import configure_logging


def main() -> None:
    configure_logging("gateway")
    cert, key = os.getenv("TLS_CERT_FILE"), os.getenv("TLS_KEY_FILE")
    kwargs = {}
    if cert and key:
        kwargs = {"ssl_certfile": cert, "ssl_keyfile": key}
    uvicorn.run(
        "gateway.main:app",
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", "8443" if kwargs else "8080")),
        log_config=None,
        proxy_headers=False,
        **kwargs,
    )


if __name__ == "__main__":
    main()
