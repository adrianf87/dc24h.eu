#!/usr/bin/env python3
"""Certbot deploy hook that records a validated TLS renewal candidate."""
import os


def main() -> None:
    # Certbot executes this fixed hook after renewing the approved lineage.
    # It records the validated candidate; the worker owns activation and rollback.
    python = "/usr/bin/python3"
    os.execv(
        python,
        [python, "-I", "/usr/local/libexec/dc24h-tls/tls_renewal.py", "deploy-hook"],
    )


if __name__ == "__main__":
    main()
