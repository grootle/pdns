from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import tempfile
from pathlib import Path

from utils import (
    CONFIG_VERSION,
    AppConfig,
    DnsProfile,
    choose_interface,
    fail,
    find_profile,
    ps_quote,
    run_powershell,
    validate_profile_id,
)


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


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "must be an integer"
        ) from exc

    if number < 1:
        raise argparse.ArgumentTypeError(
            "must be at least 1"
        )

    return number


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
        aliases=["s"],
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

    benchmark_parser = subparsers.add_parser(
        "benchmark",
        aliases=["b", "bench"],
        help="Benchmark saved DNS profiles and/or explicit DNS IP addresses.",
    )
    benchmark_parser.add_argument(
        "targets",
        nargs="*",
        metavar="PROFILE_OR_IP",
        help=(
            "Profile IDs/names and/or IPv4/IPv6 addresses. "
            "Omit to benchmark all saved profiles."
        ),
    )
    benchmark_parser.add_argument(
        "--timeout",
        type=positive_float,
        default=2.5,
        help="Timeout per DNS query in seconds (default: 2.5).",
    )
    benchmark_parser.add_argument(
        "--rounds",
        type=positive_int,
        default=3,
        help="Number of tests per domain for each DNS server (default: 3).",
    )
    benchmark_parser.add_argument(
        "--domain",
        dest="domains",
        action="append",
        help="Domain to test. Repeat this option to test multiple domains.",
    )

    add_parser = subparsers.add_parser(
        "add",
        aliases=["a"],
        help="Save a new DNS profile."
    )
    add_parser.add_argument("id", help="Unique profile ID (letters, numbers, '_' and '-').")
    add_parser.add_argument("dns", nargs="+", metavar="DNS_IP", help="One or more IPv4/IPv6 DNS addresses.")
    add_parser.add_argument("--name", help="Human-readable profile name (defaults to the ID).")
    add_parser.add_argument("--description", default="", help="Optional profile description.")
    add_parser.add_argument("--set-default", action="store_true", help="Make this profile the default.")

    edit_parser = subparsers.add_parser(
        "edit",
        aliases=["e"],
        help="Edit a saved profile."
    )
    edit_parser.add_argument("id", help="Profile ID to edit.")
    edit_parser.add_argument("dns", nargs="*", metavar="DNS_IP", help="Replacement DNS addresses (omit to keep current ones).")
    edit_parser.add_argument("--name", help="New display name (use \"\" to clear it).")
    edit_parser.add_argument("--description", help="New description (use \"\" to clear it).")

    remove_parser = subparsers.add_parser(
        "remove",
        aliases=["r"],
        help="Delete a saved profile."
    )
    remove_parser.add_argument("id", help="Profile ID to delete.")
    remove_parser.add_argument("-y", "--yes", action="store_true", help="Do not ask for confirmation.")

    default_parser = subparsers.add_parser(
        "default",
        aliases=["d"],
        help="Choose the default profile used by 'pdns on'."
    )
    default_parser.add_argument("id", nargs='?', help="Profile ID to make default.")

    list_parser = subparsers.add_parser(
        "list",
        aliases=["l"],
        help="List saved profiles and show the config path."
    )
    list_parser.add_argument("ids", nargs='*', help="Profile IDs to display.")

    return parser
