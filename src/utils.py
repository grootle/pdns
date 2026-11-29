from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from typing import Any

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


def fail(message: str, exit_code: int = 1):
    print(f"Error: {message}", file=sys.stderr)
    raise SystemExit(exit_code)


def validate_profile_id(profile_id: str) -> str:
    if not PROFILE_ID_RE.fullmatch(profile_id):
        fail("Profile ID must be 1-32 characters and contain only letters, numbers, '_' or '-'.")
    return profile_id.lower()


def find_profile(config: AppConfig, query: str) -> DnsProfile | None:
    """Resolve a profile by ID or case-insensitive display name."""
    for profile in config.profiles.values():
        if profile.id.casefold() == query.casefold():
            return profile
    return None


def get_active_network_interfaces() -> list[dict[str, Any]]:
    script = (
        "$ErrorActionPreference = 'Stop'; "
        "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | "
        "Select-Object Name, InterfaceDescription, ifIndex | ConvertTo-Json -Compress"
    )
    output = run_powershell(script)
    if not output:
        return []
    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        fail(f"Could not parse network adapter information: {exc}")
    if isinstance(data, dict):
        data = [data]
    return data if isinstance(data, list) else []


def choose_interface(requested: str | None) -> str:
    interfaces = get_active_network_interfaces()
    if not interfaces:
        fail("No active network adapter was found. Connect to a network first.")

    if requested:
        for item in interfaces:
            if str(item.get("Name", "")).casefold() == requested.casefold():
                return str(item["Name"])
        available = ", ".join(str(x.get("Name", "?")) for x in interfaces)
        fail(f"Interface '{requested}' is not active. Active interfaces: {available}")

    if len(interfaces) == 1:
        return str(interfaces[0]["Name"])

    print("Several active network interfaces were found:")
    for index, item in enumerate(interfaces, start=1):
        name = str(item.get("Name", "Unknown"))
        desc = str(item.get("InterfaceDescription", ""))
        print(f"  {index}. {name}" + (f" ({desc})" if desc and desc != name else ""))

    if not sys.stdin.isatty():
        fail("More than one interface is active. Specify one with --interface.")
    while True:
        choice = input("Select interface number: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(interfaces):
            return str(interfaces[int(choice) - 1]["Name"])
        print("Invalid selection. Try again.")


def ps_quote(value: str) -> str:
    """Safely quote a string as a PowerShell single-quoted literal."""
    return "'" + value.replace("'", "''") + "'"


def powershell_executable() -> str:
    exe = shutil.which("powershell.exe") or shutil.which("powershell")
    if not exe:
        fail("Windows PowerShell was not found. This program requires Windows PowerShell.")
    return exe


def run_powershell(script: str) -> str:
    command = [
        powershell_executable(), "-NoLogo", "-NoProfile", "-NonInteractive",
        "-ExecutionPolicy", "Bypass", "-Command", script,
    ]
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace"
    )
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()
        fail(f"PowerShell command failed: {details or 'unknown error'}")
    return result.stdout.strip()
