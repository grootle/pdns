from __future__ import annotations

import argparse
import ipaddress
import json
import random
import re
import socket
import struct
import subprocess
from typing import Any

from utils import (
    AppConfig,
    DnsProfile,
    choose_interface,
    fail,
    find_profile,
    ps_quote,
    run_powershell,
)


def normalize_address_family(value: Any) -> str:
    """Convert Windows address-family values to readable labels."""
    family = str(value).casefold()

    if family in ("2", "ipv4", "internetwork", "af_inet"):
        return "IPv4"

    if family in ("23", "ipv6", "internetworkv6", "af_inet6"):
        return "IPv6"

    return str(value)


def get_dns_servers(interface_name: str) -> list[tuple[str, str]]:
    script = (
        "$ErrorActionPreference = 'Stop'; "
        f"Get-DnsClientServerAddress -InterfaceAlias {ps_quote(interface_name)} | "
        "Where-Object { $_.ServerAddresses.Count -gt 0 } | "
        "Select-Object AddressFamily, ServerAddresses | ConvertTo-Json -Compress"
    )
    output = run_powershell(script)
    if not output:
        return []
    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        fail(f"Could not parse DNS information: {exc}")
    if isinstance(data, dict):
        data = [data]

    result: list[tuple[str, str]] = []
    for item in data:
        family = normalize_address_family(
            item.get("AddressFamily", "IP")
        )

        servers = item.get("ServerAddresses", [])
        if isinstance(servers, str):
            servers = [servers]

        for server in servers:
            try:
                normalized_server = str(
                    ipaddress.ip_address(str(server))
                )
            except ValueError:
                normalized_server = str(server)

            result.append((family, normalized_server))

    return result


def run_netsh(*arguments: str) -> str:
    """Execute a netsh command and return its output."""

    result = subprocess.run(
        ["netsh", *arguments],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()
        fail(
            f"netsh command failed: "
            f"{details or 'unknown error'}"
        )

    return result.stdout.strip()


def get_dns_source(
    interface_name: str,
    family: str,
) -> str:
    """Return Static, DHCP, None or Unknown for one interface address family.
    
    Netsh's source labels are localized by Windows. English labels are parsed
    here; on a localized Windows installation the source safely falls back to
    Unknown rather than guessing.
    """

    family = family.casefold()

    if family not in ("ipv4", "ipv6"):
        raise ValueError("family must be ipv4 or ipv6")

    output = run_netsh(
        "interface",
        family,
        "show",
        "dnsservers",
        f'name="{interface_name}"',
    )

    static_match = re.search(
        r"^\s*Statically Configured DNS Servers\s*:\s*(.*)$",
        output,
        flags=re.IGNORECASE | re.MULTILINE,
    )

    dhcp_match = re.search(
        r"^\s*DNS servers configured through DHCP\s*:\s*(.*)$",
        output,
        flags=re.IGNORECASE | re.MULTILINE,
    )

    if (
        static_match
        and static_match.group(1).strip().casefold() not in {"none", ""}
    ):
        return "Static"

    if (
        dhcp_match
        and dhcp_match.group(1).strip().casefold() not in {"none", ""}
    ):
        return "DHCP"

    if static_match or dhcp_match:
        return "None"

    return "Unknown"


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


def profile_matches_current_dns(
    profile: DnsProfile,
    current: list[tuple[str, str]],
    sources: dict[str, str],
) -> bool:
    """Check whether current static DNS values match a saved profile."""

    expected: dict[str, list[str]] = {
        "IPv4": [],
        "IPv6": [],
    }

    actual: dict[str, list[str]] = {
        "IPv4": [],
        "IPv6": [],
    }

    for server in profile.servers:
        family = (
            "IPv4"
            if ipaddress.ip_address(server).version == 4
            else "IPv6"
        )
        expected[family].append(server)

    for family, server in current:
        if family in actual:
            actual[family].append(server)

    for family in ("IPv4", "IPv6"):
        if expected[family]:
            if (
                sources.get(family) != "Static"
                or actual[family] != expected[family]
            ):
                return False

        elif sources.get(family) not in {"DHCP", "None"}:
            return False

    return True


def find_matching_profile(
    config: AppConfig,
    current: list[tuple[str, str]],
    sources: dict[str, str],
) -> DnsProfile | None:

    # Prefer the configured default if multiple profiles contain identical servers.
    profiles = list(config.profiles.values())

    if config.default in config.profiles:
        profiles.sort(
            key=lambda item: item.id != config.default
        )

    for profile in profiles:
        if profile_matches_current_dns(
            profile,
            current,
            sources,
        ):
            return profile

    return None


def print_dns_test(
    server: str,
    domain: str,
    timeout: float,
    indent: str = "    ",
) -> None:

    status, detail = dns_query_test(
        server,
        domain=domain,
        timeout=timeout,
    )

    print(f"{indent}Test: {status} - {detail}")


def command_status(
    args: argparse.Namespace,
    config: AppConfig,
):
    try:
        encode_dns_name(args.domain)
    except ValueError as exc:
        fail(f"Invalid domain '{args.domain}': {exc}")

    print(
        f"DNS test domain: {args.domain} | "
        f"Timeout per server: {args.timeout:g}s"
    )

    # Mode 1: Test provided profiles and/or IP addresses

    if args.targets:
        if args.interface:
            fail(
                "--interface can only be used with "
                "'pydns status' without targets."
            )

        for target in args.targets:
            # First, check whether the input is an IP address.
            try:
                server = str(ipaddress.ip_address(target))
            except ValueError:
                # Otherwise, try to find a saved DNS profile.
                profile = find_profile(config, target)

                if profile is None:
                    fail(
                        f"'{target}' is neither a valid IPv4/IPv6 "
                        "address nor a saved profile ID/name. "
                        "Run 'pydns list' to see saved profiles."
                    )

                print(
                    f"\nProfile: {profile.name if profile.name else '—'} "
                    f"(ID: {profile.id})"
                )

                if profile.description:
                    print(f"  Description: {profile.description}")

                for profile_server in profile.servers:
                    print(f"  DNS server: {profile_server}")

                    print_dns_test(
                        profile_server,
                        args.domain,
                        args.timeout,
                    )
            else:
                # Direct IP address testing.
                print(f"\nDNS server: {server}")

                print_dns_test(
                    server,
                    args.domain,
                    args.timeout,
                )

        return

    # Mode 2: Check DNS servers currently configured
    # on the selected Windows network interface.

    interface_name = choose_interface(args.interface)

    current = get_dns_servers(interface_name)

    sources = {
        "IPv4": get_dns_source(interface_name, "ipv4"),
        "IPv6": get_dns_source(interface_name, "ipv6"),
    }

    print(
        f"\nWindows DNS configuration for '{interface_name}':"
    )

    # Display DNS configuration source.
    print("  Configuration source:")

    for family in ("IPv4", "IPv6"):

        source = sources[family]

        description = {
            "Static": "Static (manual)",
            "DHCP": "Automatic (DHCP)",
            "None": "No DNS server configured",
            "Unknown": "Unknown (Windows output format/language not recognized)",
        }.get(source, source)

        print(f"    {family}: {description}")

    # Determine overall DNS configuration mode.
    non_empty_sources = [
        source
        for source in sources.values()
        if source != "None"
    ]

    if (
        non_empty_sources
        and all(source == "DHCP" for source in non_empty_sources)
    ):
        print("  Overall mode: Automatic (DHCP)")

    elif (
        non_empty_sources
        and all(source == "Static" for source in non_empty_sources)
    ):
        print("  Overall mode: Static")

    elif (
        "Static" in non_empty_sources
        and "DHCP" in non_empty_sources
    ):
        print("  Overall mode: Mixed (Static + DHCP)")

    elif "Unknown" in non_empty_sources:
        print("  Overall mode: Could not determine")

    # Check whether current DNS settings match a saved profile.
    matched_profile = find_matching_profile(
        config,
        current,
        sources,
    )

    if matched_profile:
        print(
            f"  Saved profile match: {matched_profile.name} "
            f"(ID: {matched_profile.id})"
        )
    else:
        print("  Saved profile match: none")

    # No DNS servers configured.
    if not current:
        print(
            "\nNo DNS server addresses were reported "
            "for this interface."
        )
        return

    # Test all currently configured DNS servers.
    print("\nCurrent DNS servers:")

    for family, server in current:
        print(f"  {family}: {server}")

        print_dns_test(
            server,
            args.domain,
            args.timeout,
        )
