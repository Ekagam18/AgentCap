"""Run the broker: ``python -m broker`` (TLS when TLS_CERT_FILE/TLS_KEY_FILE are set)."""

from __future__ import annotations

import os

import uvicorn

from shared.jsonlog import configure_logging


def main() -> None:
    configure_logging("broker")
    cert, key = os.getenv("TLS_CERT_FILE"), os.getenv("TLS_KEY_FILE")
    kwargs = {"ssl_certfile": cert, "ssl_keyfile": key} if cert and key else {}
    uvicorn.run(
        "broker.main:app",
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", "8000")),
        log_config=None,
        # Single worker: SQLite is the source of truth for tasks and audit.
        workers=1,
        **kwargs,
    )


if __name__ == "__main__":
    main()
