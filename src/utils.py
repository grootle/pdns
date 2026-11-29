from __future__ import annotations

import re
import sys
from dataclasses import dataclass

APP_NAME = "Pdns"
CONFIG_VERSION = 1
PROFILE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


@dataclass
class DnsProfile:
    id: str
    name: str
    servers: list[str]
    description: str = ""


@dataclass
class AppConfig:
    profiles: dict[str, DnsProfile]
    default: str | None = None


def fail(message: str, exit_code: int = 1) -> None:
    print(f"Error: {message}", file=sys.stderr)
    raise SystemExit(exit_code)


def validate_profile_id(profile_id: str) -> str:
    if not PROFILE_ID_RE.fullmatch(profile_id):
        fail("Profile ID must be 1-32 characters and contain only letters, numbers, '_' or '-'.")
    return profile_id.lower()
