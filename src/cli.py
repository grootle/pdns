from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from utils import CONFIG_VERSION, AppConfig, DnsProfile, fail, validate_profile_id


def find_profile(config: AppConfig, query: str) -> DnsProfile | None:
    """Resolve a profile by ID or case-insensitive display name."""
    for profile in config.profiles.values():
        if profile.id.casefold() == query.casefold():
            return profile
    return None


def validate_servers(values: list[str]) -> list[str]:
    if not values:
        fail("At least one DNS server address is required.")

    result: list[str] = []
    for value in values:
        try:
            address = str(ipaddress.ip_address(value.strip()))
        except ValueError:
            fail(f"'{value}' is not a valid IPv4 or IPv6 address.")
        if address not in result:
            result.append(address)
    return result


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


def reset_dns(interface_name: str):
    script = (
        "$ErrorActionPreference = 'Stop'; "
        f"Set-DnsClientServerAddress -InterfaceAlias {ps_quote(interface_name)} "
        "-ResetServerAddresses -ErrorAction Stop"
    )
    run_powershell(script)
    print(f"DNS settings for '{interface_name}' have been reset to automatic configuration.")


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


def positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "must be a number"
        ) from exc

    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError(
            "must be a finite number greater than zero"
        )

    return number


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


def toml_string(value: str) -> str:
    """Serialize a Python string as a TOML basic string."""
    return json.dumps(value, ensure_ascii=False)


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


def save_config(path: Path, config: AppConfig):
    """Write TOML atomically without requiring an additional TOML writer package."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"version = {CONFIG_VERSION}"]
    if config.default is not None:
        lines.append(f"default = {toml_string(config.default)}")
    lines.extend(["", "# Each profile can contain one or more IPv4/IPv6 DNS server addresses."])

    for profile_id, profile in config.profiles.items():
        lines.extend([
            "",
            f"[profiles.{profile_id}]",
            f"name = {toml_string(profile.name)}",
            "servers = [" + ", ".join(toml_string(x) for x in profile.servers) + "]",
            f"description = {toml_string(profile.description)}",
        ])

    content = "\n".join(lines) + "\n"
    temp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", newline="\n", dir=path.parent,
            prefix=path.name + ".", suffix=".tmp", delete=False
        ) as temp_file:
            temp_name = temp_file.name
            temp_file.write(content)
            temp_file.flush()
            os.fsync(temp_file.fileno())
        os.replace(temp_name, path)
    except OSError as exc:
        if temp_name:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
        fail(f"Could not save config file '{path}': {exc}")


def command_on(args: argparse.Namespace, config: AppConfig):
    target_servers: list[str]
    selected_profile: DnsProfile | None = None

    if not args.target:
        if not config.default:
            fail("No default DNS profile is configured. Run 'pdns list' or set one with 'pdns default <id>'.")
        selected_profile = config.profiles[config.default]
        target_servers = selected_profile.servers
    elif len(args.target) == 1:
        selected_profile = find_profile(config, args.target[0])
        if selected_profile:
            target_servers = selected_profile.servers
        else:
            target_servers = validate_servers(args.target)
    else:
        target_servers = validate_servers(args.target)

    interface_name = choose_interface(args.interface)
    if selected_profile:
        print(f"Using profile: {selected_profile.name} (ID: {selected_profile.id})")
        if selected_profile.description:
            print(f"  {selected_profile.description}")
    apply_dns(interface_name, target_servers)


def command_off(args: argparse.Namespace):
    interface_name = choose_interface(args.interface)
    reset_dns(interface_name)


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


def command_list(args: argparse.Namespace, config: AppConfig, config_path: Path):
    print(f"Config file: {config_path}\n")
    if not config.profiles:
        print("No DNS profiles saved yet. Add one with 'pdns add <id> <dns1> [dns2 ...]'.")
        return

    profiles = []
    for id in args.ids:
        profile_id = validate_profile_id(id)
        profile = config.profiles.get(profile_id)
        if not profile:
            fail(f"Profile '{id}' was not found. Run 'pdns list' to see saved profiles.")

        if profile not in profiles:
            profiles.append(profile)

    print("Saved DNS profiles:" if not profiles else "Selected DNS profiles:")
    for profile in (profiles or config.profiles.values()):
        marker = " * default" if profile.id == config.default else ""
        profile_name = f" — {profile.name}" if profile.name else ""
        print(f"\n  {profile.id}{profile_name}{marker}")
        print(f"    DNS: {', '.join(profile.servers)}")
        if profile.description:
            print(f"    Description: {profile.description}")


def command_add(args: argparse.Namespace, config: AppConfig, path: Path):
    profile_id = validate_profile_id(args.id)
    if profile_id in config.profiles:
        fail(f"A profile with ID '{profile_id}' already exists. Use 'edit' to update it.")

    name = (args.name or "").strip()
    servers = validate_servers(args.dns)
    config.profiles[profile_id] = DnsProfile(
        profile_id,
        name,
        servers,
        args.description or ""
    )

    if args.set_default or config.default is None:
        config.default = profile_id

    save_config(path, config)

    print(f"Profile '{profile_id}' saved successfully.")
    if config.default == profile_id:
        print("This profile is now the default DNS profile.")


def command_edit(args: argparse.Namespace, config: AppConfig, path: Path):
    profile_id = validate_profile_id(args.id)
    profile = config.profiles.get(profile_id)
    if not profile:
        fail(f"Profile '{args.id}' was not found. Run 'pdns list' to see saved profiles.")

    if args.dns:
        profile.servers = validate_servers(args.dns)
    if args.name is not None:
        name = args.name.strip()
        profile.name = name
    if args.description is not None:
        profile.description = args.description

    save_config(path, config)
    print(f"Profile '{profile.id}' updated successfully.")


def command_remove(args: argparse.Namespace, config: AppConfig, path: Path):
    profile_id = validate_profile_id(args.id)
    profile = config.profiles.get(profile_id)
    if not profile:
        fail(f"Profile '{args.id}' was not found.")

    if not args.yes:
        profile_name = f" ({profile.name})" if profile.name else ""
        answer = input(f"Delete profile '{profile.id}'{profile_name}? [y/N]: ").strip().casefold()
        if answer not in ("y", "yes"):
            print("Cancelled.")
            return

    del config.profiles[profile.id]
    if config.default == profile.id:
        config.default = None

    save_config(path, config)

    print(f"Profile '{profile.id}' deleted.")
    if config.default is None and config.profiles:
        print("There is no default profile now. Set one with 'pdns default <id>'.")


def command_default(args: argparse.Namespace, config: AppConfig, path: Path):
    if args.id is None:
        if config.default is None:
            print("There is no default profile. You can set one with 'pdns default <id>'.")
            return

        profile = config.profiles[config.default]
        profile_name = f" — {profile.name}" if profile.name else ""
        print(f"{profile.id}{profile_name}")
        print(f"  DNS: {', '.join(profile.servers)}")
        if profile.description:
            print(f"  Description: {profile.description}")
        return

    profile_id = validate_profile_id(args.id)
    if profile_id not in config.profiles:
        fail(f"Profile '{args.id}' was not found. Run 'pdns list' to see available IDs.")

    config.default = profile_id
    save_config(path, config)
    profile_name = (
        f" ({config.profiles[profile_id].name})"
        if config.profiles[profile_id].name
        else ""
    )
    print(f"Default DNS profile set to '{profile_id}'{profile_name}.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pdns",
        description="Manage saved DNS profiles and Windows DNS settings.",
        epilog=(
            "Examples:\n"
            "  pdns add cloudflare 1.1.1.1 1.0.0.1 --name \"Cloudflare DNS\" --description \"Public DNS\" --set-default\n"
            "  pdns on cloudflare\n"
            "  pdns on 9.9.9.9 149.112.112.112\n"
            "  pdns on\n"
            "  pdns off\n"
            "  pdns status\n"
            "  pdns status cloudflare google\n"
            "  pdns status 1.1.1.1 8.8.8.8 --timeout 5 --domain google.com\n"
            "  pdns list"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--config", type=Path, help="Use a custom TOML config file.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    on_parser = subparsers.add_parser("on", help="Activate a saved profile or specify DNS IP addresses directly.")
    on_parser.add_argument("target", nargs="*", metavar="PROFILE_OR_DNS")
    on_parser.add_argument("--interface", help="Network interface name, e.g. Wi-Fi or Ethernet.")

    off_parser = subparsers.add_parser("off", help="Reset DNS to automatic configuration.")
    off_parser.add_argument("--interface", help="Network interface name.")

    status_parser = subparsers.add_parser(
        "status",
        help="Test current Windows DNS servers, saved profiles, or explicit DNS IP addresses.",
    )
    status_parser.add_argument(
        "targets",
        nargs="*",
        metavar="PROFILE_OR_IP",
        help="Optional saved profile ID/name and/or DNS IP addresses to test directly.",
    )
    status_parser.add_argument(
        "--interface",
        help="Network interface to inspect (only when no targets are supplied).",
    )
    status_parser.add_argument(
        "--timeout",
        type=positive_float,
        default=2.5,
        help="Timeout in seconds for each DNS query (default: 2.5).",
    )
    status_parser.add_argument(
        "--domain",
        default="example.com",
        help="Domain to query with an A-record lookup (default: example.com).",
    )

    add_parser = subparsers.add_parser("add", help="Save a new DNS profile.")
    add_parser.add_argument("id", help="Unique profile ID (letters, numbers, '_' and '-').")
    add_parser.add_argument("dns", nargs="+", metavar="DNS_IP", help="One or more IPv4/IPv6 DNS addresses.")
    add_parser.add_argument("--name", help="Human-readable profile name (defaults to the ID).")
    add_parser.add_argument("--description", default="", help="Optional profile description.")
    add_parser.add_argument("--set-default", action="store_true", help="Make this profile the default.")

    edit_parser = subparsers.add_parser("edit", help="Edit a saved profile.")
    edit_parser.add_argument("id", help="Profile ID to edit.")
    edit_parser.add_argument("dns", nargs="*", metavar="DNS_IP", help="Replacement DNS addresses (omit to keep current ones).")
    edit_parser.add_argument("--name", help="New display name (use \"\" to clear it).")
    edit_parser.add_argument("--description", help="New description (use \"\" to clear it).")

    remove_parser = subparsers.add_parser("remove", help="Delete a saved profile.")
    remove_parser.add_argument("id", help="Profile ID to delete.")
    remove_parser.add_argument("-y", "--yes", action="store_true", help="Do not ask for confirmation.")

    default_parser = subparsers.add_parser("default", help="Choose the default profile used by 'pdns on'.")
    default_parser.add_argument("id", nargs='?', help="Profile ID to make default.")

    list_parser = subparsers.add_parser("list", help="List saved profiles and show the config path.")
    list_parser.add_argument("ids", nargs='*', help="Profile IDs to display.")

    return parser
