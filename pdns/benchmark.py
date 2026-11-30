from __future__ import annotations

import argparse
import ipaddress
import random
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from .utils import (
    AppConfig,
    DnsProfile,
    apply_dns,
    choose_interface,
    dns_query_test,
    fail,
    find_profile,
)

DEFAULT_BENCHMARK_DOMAINS = (
    "example.com",
    "iana.org",
    "cloudflare.com",
)
MIN_APPLY_RESOLUTION_RATE = 0.80


def validate_benchmark_domain(value: str) -> str:
    domain = value.strip().rstrip(".")

    if not domain or any(char.isspace() for char in domain):
        fail(f"Invalid domain: '{value}'.")

    labels = domain.split(".")

    total_length = 1

    for label in labels:
        if not label:
            fail(f"Invalid domain: '{value}'.")

        try:
            encoded = label.encode("ascii")
        except UnicodeEncodeError:
            fail(
                f"Domain '{value}' must use ASCII or Punycode."
            )

        if len(encoded) > 63:
            fail(f"Invalid domain label: '{label}'.")

        total_length += len(encoded) + 1

    if total_length > 255:
        fail(f"Domain '{value}' is too long.")

    return domain


def collect_benchmark_candidates(
    config: AppConfig,
    targets: list[str],
) -> dict[str, dict[str, Any]]:

    selected_profiles: dict[str, DnsProfile] = {}
    direct_ips: list[str] = []

    # No targets: benchmark every saved profile.
    if not targets:
        if not config.profiles:
            fail(
                "No DNS profiles are saved. "
                "Add profiles first or provide DNS IP addresses."
            )

        selected_profiles = dict(config.profiles)

    else:
        for target in targets:

            # Check whether the argument is an IP address.
            try:
                address = str(ipaddress.ip_address(target))

            except ValueError:

                # Otherwise, resolve it as a profile ID or name.
                profile = find_profile(config, target)

                if profile is None:
                    fail(
                        f"'{target}' is neither a valid DNS IP "
                        "nor a saved profile ID/name."
                    )

                selected_profiles[profile.id] = profile

            else:
                direct_ips.append(address)

    candidates: dict[str, dict[str, Any]] = {}

    def add_candidate(
        server: str,
        source: str,
        profile_id: str | None = None,
        direct: bool = False,
    ):
        item = candidates.setdefault(
            server,
            {
                "server": server,
                "sources": [],
                "profile_ids": [],
                "direct": False,
                "attempts": 0,
                "resolved": 0,
                "responded": 0,
                "latencies": [],
                "errors": {},
            },
        )

        if source not in item["sources"]:
            item["sources"].append(source)

        if profile_id and profile_id not in item["profile_ids"]:
            item["profile_ids"].append(profile_id)

        if direct:
            item["direct"] = True

    # Collect saved profiles.
    for profile in selected_profiles.values():

        source = f"{profile.name} ({profile.id})"

        for server in profile.servers:
            normalized = str(ipaddress.ip_address(server))

            add_candidate(
                normalized,
                source,
                profile_id=profile.id,
            )

    # Collect direct IP addresses.
    for server in direct_ips:
        add_candidate(
            server,
            "direct IP",
            direct=True,
        )

    if not candidates:
        fail("No DNS servers were found to benchmark.")

    return candidates


def select_best_dns_servers(
    config: AppConfig,
    ranked: list[dict[str, Any]],
    candidates: dict[str, dict[str, Any]],
) -> tuple[list[str], str]:
    """
    Select DNS servers for --apply-best.

    - Prefer a saved profile when the winner belongs to one.
    - Select up to two reliable servers per IP family.
    - For standalone IPs, select only the single best IP.
    - Never combine unrelated providers automatically.
    """

    def is_qualified(item: dict[str, Any]) -> bool:
        attempts = item["attempts"]

        if attempts == 0:
            return False

        success_rate = item["resolved"] / attempts

        return success_rate >= MIN_APPLY_RESOLUTION_RATE

    # Only use servers with at least 80% resolution success.
    qualified = [
        item for item in ranked
        if is_qualified(item)
    ]

    if not qualified:
        fail(
            "No DNS server achieved the minimum resolution "
            f"success rate of {MIN_APPLY_RESOLUTION_RATE:.0%}. "
            "DNS settings were not changed."
        )

    # The first qualified candidate is the best overall server.
    winner = qualified[0]

    # Rank position of each server.
    rank_positions = {
        item["server"]: index
        for index, item in enumerate(ranked)
    }

    # CASE 1: Best server belongs to a saved profile.

    profile_ids = winner.get("profile_ids", [])

    if profile_ids:

        def profile_priority(
            profile_id: str,
        ) -> tuple[int, tuple[int, ...], str]:

            profile = config.profiles[profile_id]

            positions = []

            for server in profile.servers:

                item = candidates.get(server)

                if item and is_qualified(item):
                    positions.append(
                        rank_positions[server]
                    )

            positions.sort()

            # Prefer profiles with more reliable servers,
            # then prefer their better ranking positions.
            return (
                -len(positions),
                tuple(positions),
                profile_id,
            )

        selected_profile_id = min(
            profile_ids,
            key=profile_priority,
        )

        profile = config.profiles[selected_profile_id]

        source_description = (
            f"Profile: {profile.name} ({profile.id})"
        )

        # Only use servers from the selected profile.
        server_pool = profile.servers

    # CASE 2: Best server is a standalone IP.

    else:

        # Do not assume unrelated standalone IPs belong
        # to the same DNS provider.
        return (
            [winner["server"]],
            f"Standalone DNS: {winner['server']}",
        )

    # Select up to two best servers per address family.

    family_servers: dict[int, list[str]] = {
        4: [],
        6: [],
    }

    for server in server_pool:

        normalized = str(ipaddress.ip_address(server))

        item = candidates.get(normalized)

        if not item or not is_qualified(item):
            continue

        version = ipaddress.ip_address(normalized).version

        family_servers[version].append(normalized)

    selected_servers: list[str] = []

    for version in (4, 6):

        servers = family_servers[version]

        # Sort by benchmark ranking.
        servers.sort(
            key=lambda server: rank_positions[server]
        )

        # Preferred + Alternate for each address family.
        selected_servers.extend(servers[:2])

    if not selected_servers:
        fail(
            "The selected profile has no reliable DNS servers. "
            "DNS settings were not changed."
        )

    return selected_servers, source_description


def benchmark_one_query(
    server: str,
    domain: str,
    timeout: float,
) -> tuple[bool, bool, float, str]:
    """Return resolution status, response status, latency and detail."""

    started = time.perf_counter()

    result, detail = dns_query_test(
        server,
        domain=domain,
        timeout=timeout,
    )

    elapsed_ms = (time.perf_counter() - started) * 1000

    status = result.upper()

    resolved = status == "RESOLVED"
    responded = status in {"RESOLVED", "RESPONDED"}

    return resolved, responded, elapsed_ms, detail


def command_benchmark(
    args: argparse.Namespace,
    config: AppConfig,
) -> None:

    domains = args.domains or list(DEFAULT_BENCHMARK_DOMAINS)

    domains = list(dict.fromkeys(
        validate_benchmark_domain(domain)
        for domain in domains
    ))

    candidates = collect_benchmark_candidates(
        config,
        args.targets,
    )

    total_queries_per_server = args.rounds * len(domains)

    # Limit concurrency to avoid generating excessive traffic.
    worker_count = min(8, len(candidates))

    print("\nDNS Benchmark")
    print(f"  DNS servers: {len(candidates)} unique")
    print(f"  Domains: {', '.join(domains)}")
    print(f"  Rounds per domain: {args.rounds}")
    print(f"  Timeout per query: {args.timeout:g}s")
    print(f"  Queries per server: {total_queries_per_server}")
    print(
        "  Ranking: resolution rate, response rate, "
        "then median response latency"
    )

    # Build randomized jobs to reduce order-related bias.
    jobs: list[tuple[str, str]] = []

    for _ in range(args.rounds):

        round_domains = domains.copy()
        random.shuffle(round_domains)

        for domain in round_domains:

            round_servers = list(candidates)
            random.shuffle(round_servers)

            jobs.extend(
                (server, domain)
                for server in round_servers
            )

    future_map = {}

    # Execute DNS queries concurrently.
    with ThreadPoolExecutor(max_workers=worker_count) as executor:

        for server, domain in jobs:

            future = executor.submit(
                benchmark_one_query,
                server,
                domain,
                args.timeout,
            )

            future_map[future] = (server, domain)

        for future in as_completed(future_map):

            server, domain = future_map[future]

            item = candidates[server]
            item["attempts"] += 1

            try:
                resolved, responded, elapsed_ms, detail = (
                    future.result()
                )

            except Exception as exc:
                resolved = False
                responded = False
                elapsed_ms = 0.0
                detail = str(exc)

            if resolved:
                item["resolved"] += 1

            if responded:
                item["responded"] += 1
                item["latencies"].append(elapsed_ms)

            else:
                error_key = f"{domain}: {detail}"

                item["errors"][error_key] = (
                    item["errors"].get(error_key, 0) + 1
                )

    # Rank DNS servers.
    def ranking_key(
        item: dict[str, Any],
    ) -> tuple[float, float, float]:

        attempts = item["attempts"] or 1

        resolution_rate = item["resolved"] / attempts
        response_rate = item["responded"] / attempts

        median_latency = (
            statistics.median(item["latencies"])
            if item["latencies"]
            else float("inf")
        )

        return (
            -resolution_rate,
            -response_rate,
            median_latency,
        )

    ranked = sorted(
        candidates.values(),
        key=ranking_key,
    )

    # Display results.
    print("\nResults (best first):")

    for rank, item in enumerate(ranked, start=1):
        attempts = item["attempts"]
        resolved = item["resolved"]
        responded = item["responded"]

        resolution_pct = (
            resolved / attempts * 100
            if attempts else 0
        )

        response_pct = (
            responded / attempts * 100
            if attempts else 0
        )

        print(f"\n{rank}. {item['server']}")

        print(
            f"   Source: {', '.join(item['sources'])}"
        )

        print(
            f"   Resolution: {resolved}/{attempts} "
            f"({resolution_pct:.1f}%)"
        )

        print(
            f"   DNS responses: {responded}/{attempts} "
            f"({response_pct:.1f}%)"
        )

        latencies = item["latencies"]

        if latencies:

            print(
                f"   Latency: "
                f"median {statistics.median(latencies):.2f} ms | "
                f"average {statistics.mean(latencies):.2f} ms | "
                f"min {min(latencies):.2f} ms | "
                f"max {max(latencies):.2f} ms"
            )

        else:
            print("   Latency: no valid DNS responses")

        # Display up to three most frequent errors.
        if item["errors"]:

            error_summary = sorted(
                item["errors"].items(),
                key=lambda pair: pair[1],
                reverse=True,
            )

            for message, count in error_summary[:3]:
                print(
                    f"   Failure: {message} ({count}x)"
                )

    # Identify the best candidate.
    best = ranked[0]

    if best["resolved"] > 0:
        median_latency = statistics.median(
            best["latencies"]
        )

        print(
            f"\nBest overall: {best['server']} "
            f"(median {median_latency:.2f} ms, "
            f"resolution rate "
            f"{best['resolved']}/{best['attempts']})."
        )
    elif best["responded"] > 0:
        print(
            "\nNo DNS server successfully resolved the test domains. "
            f"Most responsive server: {best['server']}."
        )
    else:
        print(
            "\nNo DNS server returned a valid DNS response."
        )

    # Apply the best DNS servers if requested.

    if not args.apply_best:
        return

    # Select the best DNS servers.
    selected_servers, selection_source = select_best_dns_servers(
        config,
        ranked,
        candidates,
    )

    print("\nApply Best DNS")
    print(f"  Selected source: {selection_source}")

    # Show selected DNS addresses by address family.
    for version in (4, 6):
        family = (
            "IPv4" if version == 4 else "IPv6"
        )

        family_list = [
            server
            for server in selected_servers
            if ipaddress.ip_address(server).version == version
        ]

        if not family_list:
            continue

        print(f"\n  {family}:")

        for index, server in enumerate(family_list):
            label = (
                "Preferred DNS"
                if index == 0
                else "Alternate DNS"
            )

            print(f"    {label}: {server}")

    # Select the network interface.
    interface_name = choose_interface(args.interface)

    # Ask for confirmation before modifying network settings.
    if not args.yes:
        if not sys.stdin.isatty():
            fail(
                "Confirmation is required in non-interactive mode. "
                "Use --yes to apply automatically."
            )

        answer = input(
            "\nApply these DNS settings? [y/N]: "
        ).strip().casefold()

        if answer not in ("y", "yes"):
            print("Cancelled. DNS settings were not changed.")
            return

    # Apply selected servers to Windows.
    apply_dns(
        interface_name,
        selected_servers,
    )
