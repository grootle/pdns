from __future__ import annotations

import ctypes
import ipaddress
import os
import subprocess
import sys
import tomllib
from pathlib import Path

from .benchmark import command_benchmark
from .cli import (
    build_parser,
    command_add,
    command_default,
    command_edit,
    command_list,
    command_off,
    command_on,
    command_remove,
)
from .status_cmd import command_status
from .utils import (
    APP_NAME,
    CONFIG_VERSION,
    AppConfig,
    DnsProfile,
    fail,
    validate_profile_id,
)


def default_config_path() -> Path:
    """Return the per-user configuration path on Windows."""
    appdata = os.environ.get("APPDATA")
    if appdata:
        base = Path(appdata)
    else:
        base = Path.home() / "AppData" / "Roaming"
    return base / APP_NAME / "config.toml"


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin():
    """Relaunch this command with UAC elevation, preserving argument quoting."""
    if os.name != "nt":
        fail("Changing Windows DNS settings is only supported on Windows.")

    if getattr(sys, "frozen", False):
        executable = sys.executable
        parameters = subprocess.list2cmdline(sys.argv[1:])
    else:
        executable = sys.executable
        script_and_args = [str(Path(sys.argv[0]).resolve()), *sys.argv[1:]]
        parameters = subprocess.list2cmdline(script_and_args)

    try:
        ctypes.windll.shell32.ShellExecuteW.restype = ctypes.c_void_p
        result = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", executable, parameters, str(Path.cwd()), 1
        )
    except Exception as exc:
        fail(f"Could not request administrator privileges: {exc}")

    if result <= 32:
        fail("Administrator permission was not granted or the elevated process could not start.")
    raise SystemExit(0)


def require_admin():
    if not is_admin():
        print("Requesting administrator privileges...")
        relaunch_as_admin()


def load_config(path: Path) -> AppConfig:
    if not path.exists():
        return AppConfig(profiles={})
    if tomllib is None:
        fail("Python 3.11+ is required, or install the 'tomli' package on Python 3.10.")

    try:
        with path.open("rb") as file:
            raw = tomllib.load(file)
    except Exception as exc:
        fail(f"Could not read config file '{path}': {exc}")

    version = raw.get("version", CONFIG_VERSION)
    if version != CONFIG_VERSION:
        fail(f"Unsupported config version: {version!r}.")

    raw_profiles = raw.get("profiles", {})
    if not isinstance(raw_profiles, dict):
        fail("Invalid config: [profiles] must be a TOML table.")

    profiles: dict[str, DnsProfile] = {}
    for profile_id, item in raw_profiles.items():
        normalized_id = validate_profile_id(str(profile_id))
        if normalized_id in profiles:
            fail(f"Duplicate profile ID (IDs are case-insensitive): '{profile_id}'.")
        if not isinstance(item, dict):
            fail(f"Invalid profile '{profile_id}': expected a TOML table.")

        name = item.get("name", str(profile_id))
        servers = item.get("servers", [])
        description = item.get("description", "")
        if not isinstance(name, str):
            fail(f"Invalid profile '{profile_id}': name must be a string.")
        if not isinstance(servers, list) or not all(isinstance(x, str) for x in servers):
            fail(f"Invalid profile '{profile_id}': servers must be an array of IP strings.")
        if not isinstance(description, str):
            fail(f"Invalid profile '{profile_id}': description must be a string.")
        try:
            clean_servers = [str(ipaddress.ip_address(x.strip())) for x in servers]
        except ValueError as exc:
            fail(f"Invalid DNS address in profile '{profile_id}': {exc}")
        if not clean_servers:
            fail(f"Invalid profile '{profile_id}': at least one DNS server is required.")

        key = normalized_id
        profiles[key] = DnsProfile(
            key,
            name.strip(),
            list(dict.fromkeys(clean_servers)),
            description
        )

    default = raw.get("default")
    if default is not None:
        if not isinstance(default, str):
            fail("Invalid config: 'default' must refer to an existing profile ID.")
        default = default.lower()
        if default not in profiles:
            fail("Invalid config: 'default' must refer to an existing profile ID.")

    return AppConfig(profiles=profiles, default=default)


def main():
    parser = build_parser()
    args = parser.parse_args()
    config_path = (args.config or default_config_path()).expanduser()

    # Profile/configuration commands can also be used off Windows.
    if args.command in ("on", "off", "status", "s") and os.name != "nt":
        fail("Applying or checking Windows DNS settings is only supported on Windows.")

    # Elevate only commands that actually change Windows network settings.
    if args.command in ("on", "off"):
        require_admin()
    elif args.command in ("benchmark", "bench", "b") and args.apply_best:
        if os.name != "nt":
            fail("--apply-best is only supported on Windows.")
        require_admin()

    config = load_config(config_path)

    if args.command == "on":
        command_on(args, config)
    elif args.command == "off":
        command_off(args)
    elif args.command in ("status", "s"):
        command_status(args, config)
    elif args.command in ("benchmark", "bench", "b"):
        command_benchmark(args, config)
    elif args.command in ("list", "l"):
        command_list(args, config, config_path)
    elif args.command in ("add", "a"):
        command_add(args, config, config_path)
    elif args.command in ("edit", "e"):
        command_edit(args, config, config_path)
    elif args.command in ("remove", "r"):
        command_remove(args, config, config_path)
    elif args.command in ("default", "d"):
        command_default(args, config, config_path)


if __name__ == "__main__":
    main()
