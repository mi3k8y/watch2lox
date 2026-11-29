# watch2lox - token watchdog, LoxBerry health and network inventory for Loxone

> **Tested on LoxBerry 4.0.1 (Raspberry Pi, armv7, Debian bullseye)** with Rituals2Lox, BMW CarData
> and instar2lox as token sources. No root rights, no extra packages - pure Perl on the LoxBerry SDK.


LoxBerry plugin that reports three kinds of health to the Loxone Miniserver over one Virtual UDP Input:

1. **Token watchdog** - checks that other plugins keep renewing their access tokens.
2. **LoxBerry health** - runs LoxBerry's built-in `sbin/healthcheck.pl` and forwards every check plus raw system values (CPU temperature, load, RAM, disk, log tmpfs, uptime).
3. **Network inventory** - lists every device in the home network and identifies what it is.

All problem values follow one rule: `0` = fine, so a Miniserver restart never raises a false alarm. Values are sent only when they change.

## Token sources

Detected automatically when the plugin is installed:

| Plugin | Check | Alarm |
|---|---|---|
| rituals2lox | `token.json` -> `expires_at` | expired > 40 min (its cron renews every 30 min with a 45 min TTL) |
| bmw-cardata | `accounts/*/tokens.json` file age | not rewritten for 2 h |
| bmw-cardata | `accounts/*/tokens.json` -> `refresh_expires_at` | less than 3 days left |
| bmw-cardata | `token-refresh.log` | "Refresh token has expired" / "Token refresh failed" in the last 20 lines |
| instar2lox | `cloud_state.json` -> `token_exp` | expired > 15 min (only with Cloud AI enabled) |

Any other source can be added: JSON expiry field (epoch s/ms or ISO 8601, dotted path), file age, or a regex in a log. Wildcards are allowed; the worst file counts.

## Network identification

No root rights needed: UDP + ping sweep fills the ARP table (also finds devices that ignore ping), then reverse DNS, mDNS/Bonjour (legacy unicast, works next to avahi), SSDP/UPnP device descriptions, NetBIOS names, a short TCP port probe, HTTP titles and the IEEE MAC vendor registry (bundled, updatable from the UI). IPs referenced in other plugins' configurations and the Miniservers are labelled automatically.

## Loxone

Settings > Values to Loxone: **summary** (default) sends one input for all tokens (`token.problem_count`) and one for the whole healthcheck (`health.worst`); **detail** adds every token, every check and the system values. Network values are sent in both modes.

Notifications: a LoxBerry notification (bell icon, mail / MQTT if configured in LoxBerry) is created when a token is not renewed and when it is OK again; optionally also for healthcheck errors.

Download the Virtual UDP Input template on the Loxone tab (default port 7089).

| Command | Meaning |
|---|---|
| `watch2lox.token.<id>.state` | 0 OK, 1 not renewed, 2 source missing, 3 error in log |
| `watch2lox.token.problem_count` | number of token sources with a problem |
| `watch2lox.health.<check>` | 0 OK, 1 warning, 2 error, 3 unknown |
| `watch2lox.health.worst / errors / warnings` | summary |
| `watch2lox.health.cpu_temp / load1 / mem_pct / rootfs_pct / logfs_pct / uptime_h` | system values |
| `watch2lox.net.online_count / unknown_count / new_device` | network counters |
| `watch2lox.net.<name>.online` / `.offline` | per watched device |

The plugin also registers its own check in LoxBerry System > Healthcheck.

## Installation

LoxBerry > Plugin Management > install `watch2lox-vX.Y.Z.zip` from the
[Releases](https://github.com/mi3k8y/watch2lox/releases). Then: Tokens > *Detect token sources*,
Network > *Scan now*, Loxone > *Download VIU template*.

## Support

watch2lox is free and open source. If it saves you time:
[![Buy me a coffee](https://img.shields.io/badge/Buy%20me%20a%20coffee-jan__hajek-FFDD00?logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/jan_hajek)

## License

MIT
