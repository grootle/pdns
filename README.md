# pdns

`pdns` is a command-line DNS manager. It lets you save multiple DNS profiles in a TOML configuration file, switch the DNS servers used by a network adapter, inspect the current DNS configuration, and benchmark DNS servers.

## Features

- Save multiple DNS profiles with an ID, optional display name, server addresses, and description.
- Use a saved profile or provide DNS IP addresses directly.
- Set and inspect a default profile.
- View all profiles or select specific profiles by ID.
- Check the DNS servers currently configured on a Windows network adapter.
- Benchmark saved profiles and custom IPv4/IPv6 addresses.
- Optionally apply the best benchmark result to a network adapter.

## Requirements

- Python 3.11 or later

Changing adapter DNS settings requires administrator privileges. `pdns` requests elevation when needed.

## Installation

From the project directory, install the package:

```shell
py -m pip install .
```

The package installs a `pdns` command through its `pyproject.toml` console-script entry point.

If `pdns` cannot be found, add the Scripts directory of the Python installation used for `pip install .` to your user `PATH`, then open a new terminal.

For development, use an editable install:

```shell
py -m pip install -e .
```

## DNS profiles

Profiles are stored in the application's TOML configuration file. A profile has an ID, a list of DNS servers, and optional metadata:

```toml
version = 1
default = "cloudflare"

[profiles.cloudflare]
name = "Cloudflare"
servers = ["1.1.1.1", "1.0.0.1"]
description = "Cloudflare public DNS"

[profiles.google]
name = "Google DNS"
servers = ["8.8.8.8", "8.8.4.4"]
description = "Google public DNS"
```

The profile ID is the identifier used by commands. The display name is optional and is not used as a command identifier.

## Commands

Run `pdns --help` for the full command list and `pdns <command> --help` for command-specific options.

### Switch DNS

Use the configured default profile:

```shell
pdns on
```

Use a saved profile by ID:

```shell
pdns on cloudflare
```

Provide DNS addresses directly (primary and secondary):

```shell
pdns on 1.1.1.1 1.0.0.1
```

Select a network adapter explicitly when supported:

```shell
pdns on cloudflare --interface "Wi-Fi"
```

Return the adapter's DNS configuration to automatic mode (DHCP):

```shell
pdns off
```

> `off` switches DNS back to automatic configuration; it does not restore a previously saved custom DNS configuration.

### Manage profiles

Add a profile:

```shell
pdns add cloudflare 1.1.1.1 1.0.0.1 --name "Cloudflare" --description "Cloudflare public DNS"
```

Set a new profile as the default while adding it:

```shell
pdns add google 8.8.8.8 8.8.4.4 --name "Google DNS" --set-default
```

Edit a profile:

```shell
pdns edit cloudflare 1.1.1.1 1.0.0.1
pdns edit cloudflare --name "Cloudflare Public DNS"
pdns edit cloudflare --description "My preferred DNS"
```

Remove a profile:

```shell
pdns remove google
```

Skip the removal confirmation:

```shell
pdns remove google --yes
```

List every saved profile:

```shell
pdns list
```

List selected profiles by ID, in the order provided:

```shell
pdns list google cloudflare
```

Show the configured default profile:

```shell
pdns default
```

Set the default profile:

```shell
pdns default cloudflare
```

### Check DNS status

With no targets, `status` reports and tests the DNS servers currently configured on the selected network adapter:

```shell
pdns status
pdns status --interface "Wi-Fi"
```

Provide profile IDs and/or IP addresses to test those DNS servers directly, without changing the adapter configuration:

```shell
pdns status cloudflare
pdns status cloudflare 8.8.8.8
pdns status 1.1.1.1 8.8.8.8
```

Choose the DNS test timeout and query domain:

```shell
pdns status cloudflare --timeout 5 --domain google.com
```

The status test reports one of these outcomes:

- `RESOLVED` — a DNS response contained an answer.
- `RESPONDED` — the server replied, but the query did not produce an answer.
- `UNREACHABLE` — no usable DNS response was received, for example because of a timeout.

### Benchmark DNS servers

With no targets, benchmark all saved profiles:

```shell
pdns benchmark
```

Benchmark selected profiles, direct IP addresses, or a mixture:

```shell
pdns benchmark cloudflare google
pdns benchmark 1.1.1.1 8.8.8.8
pdns benchmark cloudflare 8.8.8.8
```

Control the number of rounds and timeout:

```shell
pdns benchmark --rounds 5 --timeout 5
```

Specify one or more query domains by repeating `--domain`:

```shell
pdns benchmark --domain google.com --domain wikipedia.org --rounds 5
```

Benchmark and offer to apply the best result:

```shell
pdns benchmark --apply-best
```

Choose the adapter and skip the confirmation prompt:

```shell
pdns benchmark --apply-best --interface "Wi-Fi" --yes
```

Benchmark results include resolution and response rates, plus median, average, minimum, and maximum response times. Servers are ranked primarily by resolution success, then response rate, and then median latency.

`--apply-best` only applies a result that meets the program's minimum reliability threshold. When the best server belongs to a saved profile, the program selects up to two eligible servers from that profile for each address family. When the best server is a standalone IP, only that IP is applied. Applying settings requires administrator privileges and does not change the saved profiles or default profile.

## Notes

- DNS status checks and benchmarks send standard DNS queries over UDP port 53 and request an IPv4 (`A`) record for the selected test domain.
- Benchmark timings reflect the current network and may be affected by DNS caching, routing, and temporary network conditions. Run multiple rounds for a more representative comparison.
- `status` and `benchmark` are diagnostic operations; they do not change DNS settings unless `benchmark` is run with `--apply-best`.
