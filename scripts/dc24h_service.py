#!/usr/bin/env python3
"""Release service selection and the browser installer readiness check."""

from __future__ import annotations

import http.client
import json
from pathlib import Path


UNIT = "dc24h.eu.service"
SPLIT_UNITS = ("dc24h-stage3-adcs.service", "dc24h-stage4-auth.service",
               "dc24h-stage4-bridge.service", "dc24h-stage4-webadmin.service")
MANAGED_UNITS = (UNIT, *SPLIT_UNITS)


def units_for_release(source):
    # The browser installer can also select older reviewed checkouts.
    if (source / "config" / f"{UNIT}.example").is_file():
        return (UNIT,)
    return SPLIT_UNITS


def programs_for_release(source):
    programs = ("dc24h", "dc24h-owner", "dc24h-account-admin")
    if (source / "src/service/main.cpp").is_file():
        return (*programs, "dc24h-service")
    return programs


def webadmin_ready():
    connection = http.client.HTTPConnection("127.0.0.1", 4278, timeout=1)
    try:
        connection.request("GET", "/stage4/v1/challenge", headers={"X-DC24H-Stage4-IP": "127.0.0.1"})
        reply = connection.getresponse()
        data = json.loads(reply.read(8192)) if reply.status == 200 else None
        return isinstance(data, dict) and data.get("schema") == 1
    except (OSError, http.client.HTTPException, ValueError):
        return False
    finally:
        connection.close()
