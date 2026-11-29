from __future__ import annotations

import ipaddress
import json
import random
import re
import shutil
import socket
import struct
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

    print("\nSeveral active network interfaces were found:")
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


def encode_dns_name(domain: str) -> bytes:
    """Encode a hostname as the QNAME field used in a DNS packet."""

    domain = domain.strip().rstrip(".")

    if not domain or any(char.isspace() for char in domain):
        raise ValueError(
            "domain must be a non-empty hostname without whitespace"
        )

    labels = domain.split(".")
    encoded_labels: list[bytes] = []

    for label in labels:
        if not label:
            raise ValueError("domain contains an empty label")

        try:
            encoded = label.encode("idna")
        except UnicodeError as exc:
            raise ValueError(
                f"invalid domain label '{label}': {exc}"
            ) from exc

        if len(encoded) > 63:
            raise ValueError(
                f"domain label '{label}' is longer than 63 bytes"
            )

        encoded_labels.append(
            bytes([len(encoded)]) + encoded
        )

    qname = b"".join(encoded_labels) + b"\x00"

    if len(qname) > 255:
        raise ValueError(
            "encoded DNS name exceeds the 255-byte DNS limit"
        )

    return qname


def dns_query_test(
    server: str,
    domain: str = "example.com",
    timeout: float = 2.5,
) -> tuple[str, str]:
    """Query an A record and classify the DNS server's response.

    RESOLVED: a valid DNS response contains at least one answer record.
    RESPONDED: the server replied, but resolution did not produce an answer.
    UNREACHABLE: no usable DNS response arrived (for example, timeout).
    """

    ip = ipaddress.ip_address(server)
    qname = encode_dns_name(domain)

    transaction_id = random.randrange(0, 65536)

    packet = (
        struct.pack(
            "!HHHHHH",
            transaction_id,
            0x0100,
            1,  # Questions
            0,  # Answers
            0,  # Authority
            0,  # Additional
        )
        + qname
        + struct.pack("!HH", 1, 1)
    )

    family = (
        socket.AF_INET6
        if ip.version == 6
        else socket.AF_INET
    )

    destination: Any = (
        (str(ip), 53, 0, 0)
        if ip.version == 6
        else (str(ip), 53)
    )

    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, destination)
            response, _sender = sock.recvfrom(4096)
    except TimeoutError:
        return "UNREACHABLE", "no DNS response (timeout)"
    except OSError as exc:
        return "UNREACHABLE", str(exc)

    if len(response) < 12:
        return (
            "RESPONDED",
            "received packet is too short to be a valid DNS response",
        )

    (
        response_id,
        flags,
        _qdcount,
        answer_count,
        _nscount,
        _arcount,
    ) = struct.unpack("!HHHHHH", response[:12])

    if not (flags & 0x8000):
        return (
            "RESPONDED",
            "received packet is not marked as a DNS response",
        )

    if response_id != transaction_id:
        return (
            "RESPONDED",
            "received DNS response has an unexpected transaction ID",
        )

    if flags & 0x0200:
        return (
            "RESPONDED",
            "DNS response was truncated (TCP fallback is not implemented)",
        )

    rcode = flags & 0x000F
    rcode_names = {
        0: "NOERROR",
        1: "FORMERR",
        2: "SERVFAIL",
        3: "NXDOMAIN",
        4: "NOTIMP",
        5: "REFUSED",
    }
    rcode_name = rcode_names.get(
        rcode,
        f"RCODE {rcode}",
    )

    if rcode == 0 and answer_count > 0:
        return (
            "RESOLVED",
            f"DNS answer received ({answer_count} answer record(s))",
        )

    if rcode == 0:
        return (
            "RESPONDED",
            "server replied NOERROR, but returned no A record (NODATA)",
        )

    return "RESPONDED", f"server replied with {rcode_name}"


def apply_dns(interface_name: str, servers: list[str]):
    addresses = ", ".join(ps_quote(address) for address in servers)
    script = (
        "$ErrorActionPreference = 'Stop'; "
        f"Set-DnsClientServerAddress -InterfaceAlias {ps_quote(interface_name)} "
        f"-ServerAddresses @({addresses}) -ErrorAction Stop"
    )
    run_powershell(script)
    print(f"DNS settings updated for '{interface_name}'.")
    for index, address in enumerate(servers, start=1):
        label = "Primary" if index == 1 else f"DNS {index}"
        print(f"  {label}: {address}")
