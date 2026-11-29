from __future__ import annotations

import argparse
import ipaddress
import json
import os
import random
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
        family = str(item.get("AddressFamily", "IP"))
        servers = item.get("ServerAddresses", [])
        if isinstance(servers, str):
            servers = [servers]
        for server in servers:
            result.append((family, str(server)))
    return result


def dns_query_test(server: str, domain: str = "example.com", timeout: float = 2.5) -> tuple[bool, str]:
    """Send a small DNS A query directly to a server (more useful than ping)."""
    try:
        ip = ipaddress.ip_address(server)
        transaction_id = random.randrange(0, 65536)
        labels = domain.rstrip(".").split(".")
        qname = b"".join(
            bytes([len(label.encode("ascii"))])
            + label.encode("ascii")
            for label in labels
        ) + b"\x00"
        packet = (
            struct.pack(
                "!HHHHHH",
                transaction_id,
                0x0100,
                1,  # Questions
                0,  # Answers
                0,  # Authority
                0   # Additional
            )
            + qname
            + struct.pack("!HH", 1, 1)
        )
        family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        destination: Any = (
            (server, 53, 0, 0)
            if ip.version == 6
            else (server, 53)
        )

        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, destination)
            response, _ = sock.recvfrom(4096)

        if len(response) < 12:
            return False, "invalid DNS response"

        response_id, flags = struct.unpack("!HH", response[:4])
        if response_id != transaction_id or not (flags & 0x8000):
            return False, "unexpected DNS response"

        rcode = flags & 0x000F
        if rcode == 0:
            return True, "DNS query succeeded"

        rcode_names = {
            1: "FORMERR",
            2: "SERVFAIL",
            3: "NXDOMAIN",
            4: "NOTIMP",
            5: "REFUSED"
        }
        return False, f"DNS server replied with {rcode_names.get(rcode, f'RCODE {rcode}')}"
    except TimeoutError:
        return False, "no response (timeout)"
    except (OSError, ValueError, UnicodeEncodeError, struct.error) as exc:
        return False, str(exc)


def toml_string(value: str) -> str:
    """Serialize a Python string as a TOML basic string."""
    return json.dumps(value, ensure_ascii=False)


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


def command_status(args: argparse.Namespace):
    interface_name = choose_interface(args.interface)
    current = get_dns_servers(interface_name)
    print(f"Current DNS servers for '{interface_name}':")
    if not current:
        print("  No DNS servers were reported.")
        return

    for family, server in current:
        print(f"  {family}: {server}")
        ok, detail = dns_query_test(server)
        marker = "OK" if ok else "FAIL"
        print(f"    Test: {marker} - {detail}")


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

    status_parser = subparsers.add_parser("status", help="Show and test the DNS servers currently configured.")
    status_parser.add_argument("--interface", help="Network interface name.")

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
