from __future__ import annotations

import argparse
import ipaddress
import json
import re
import subprocess
from typing import Any

from .utils import (
    AppConfig,
    DnsProfile,
    choose_interface,
    dns_query_test,
    encode_dns_name,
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
