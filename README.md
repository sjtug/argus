# Argus (`github.com/sjtug/argus`)

A lean, high-throughput Caddy v2 request gatekeeper, general MMDB lookup engine, and persistent download bandwidth quota module for SJTUG Mirrors.

Argus unites four focused Caddy modules onto a single shared Caddy App (`argus`):

1. **`http.handlers.argus`** — request-only security middleware with hot-reloadable IP/CIDR blacklists & whitelists, DNS/Host blacklist, JSON/YAML request-metadata rules, general hot-reloadable MaxMind DB lookups (`mmdb <name> { ... }`), and shared dynamic global bans. **Zero `http.ResponseWriter` wrapping** on allowed requests (preserving Linux `sendfile(2)` zero-copy) and **decision-only JSON logging** (no per-request allow chatter).
2. **`http.handlers.bandwidth_quota`** — persistent bbolt rolling download-byte quotas with async history loading, periodic compaction/rotation, hot-reloadable `whitelist_file`, multi-policy scoping (`policy <name>`), and **strike-ladder repeat-offender auto-banning** (`strike_ban`).
3. **`argus` (Shared Caddy App)** — deduplicates `fsnotify` watchers (parent-directory watching handles both in-place edits and atomic renames), MMDB readers, and dynamic global bans across handlers.
4. **`admin.api.argus` (`/argus/bans`)** — inspect (`GET`), add (`POST`), or lift (`DELETE`) dynamic bans via Caddy's local admin API without restarting Caddy.

## Example Caddyfile

```caddyfile
{
    order argus before bandwidth_quota
    order bandwidth_quota before encode
}

https://mirror.example.edu.cn {
    argus {
        rule_file /etc/caddy/argus/crawler-policy.json
        ip_blacklist_file /etc/caddy/argus/blacklist/crawler-ip-blacklist.txt
        ip_whitelist_file /etc/caddy/argus/blacklist/bandwidth-quota-whitelist.txt
        dns_blacklist_file /etc/caddy/argus/blacklist/dns-blacklist.txt
        mmdb bandream {
            db_path /etc/caddy/ban-dream/report.mmdb
            database_type BanDream
            field reasons_str
            delimiter :
            mode monitor
        }
        # Any other MMDB (e.g. GeoLite2-ASN / GeoLite2-Country / custom reputation DB):
        # mmdb asn {
        #     db_path /etc/caddy/mmdb/GeoLite2-ASN.mmdb
        #     field autonomous_system_number
        #     mode enforce
        #     match_value 4134 4837
        # }
        log_path /var/log/caddy/argus/argus.log
        log_roll {
            size_mb 100
            keep 10
            keep_days 14
            compression gzip
        }
        redact_sensitive_data
    }

    # Tightened ISO policy: any /32 (v4) or /64 (v6) hitting 15 GiB/24h a second time
    # receives an automatic permanent (or decaying TTL) ban across the site.
    @iso_downloads {
        method GET
        path /ubuntu-releases/* /ubuntu-cd/* /archlinux/iso/* /debian-cd/*
    }
    bandwidth_quota @iso_downloads {
        policy iso
        state_path /data/bandwidth-quota.db
        whitelist_file /etc/caddy/argus/blacklist/bandwidth-quota-whitelist.txt
        ipv4_prefix 32
        ipv6_prefix 64
        window 24h 15GiB
        strike_ban {
            threshold 2
            cooldown 24h
            window 30d
            ban_duration permanent # or e.g. 30d / 90d decaying TTL
            scope global           # "policy" (ISO paths only) or "global" (enforced by argus too)
            status_code 403
        }
        log_path /var/log/caddy/argus/argus.log
    }

    # General repository quota sharing the same compacted bbolt state_path.
    @repo_downloads {
        method GET
        path /debian/* /ubuntu/* /archlinux/*
    }
    bandwidth_quota @repo_downloads {
        state_path /data/bandwidth-quota.db
        whitelist_file /etc/caddy/argus/blacklist/bandwidth-quota-whitelist.txt
        ipv4_prefix 24
        ipv6_prefix 64
        window 5h 30GiB
        window 168h 150GiB
        window 720h 500GiB
        rotation backup {
            interval 24h
            directory /data/bandwidth-quota-backups
            keep 3
            compression zstd:3
        }
    }
}
```

## Prometheus Metrics

- `caddy_argus_decisions_total{component,action,reason}`
- `caddy_bandwidth_quota_counted_bytes_total`, `caddy_bandwidth_quota_policy_counted_bytes_total{policy}`
- `caddy_bandwidth_quota_blocked_requests_total`, `caddy_bandwidth_quota_policy_blocked_requests_total{policy,reason}`
- `caddy_bandwidth_quota_strikes_total{policy}`, `caddy_bandwidth_quota_bans_total{policy,scope}`, `caddy_bandwidth_quota_active_bans{state_path,policy}`
- `caddy_bandwidth_quota_state_{persistent,loaded,file_bytes,last_rotation_timestamp_seconds}{state_path}`

## Admin API (`/argus/bans`)

```bash
# List active dynamic bans
curl -s http://localhost:2019/argus/bans

# Manually add a global ban (permanent or finite duration like "30d")
curl -s -X POST http://localhost:2019/argus/bans \
  -d '{"prefix":"198.51.100.44/32","policy":"iso","scope":"global","duration":"30d","reason":"manual_pcdn"}'

# Lift a ban (and optionally clear accumulated strikes)
curl -s -X DELETE 'http://localhost:2019/argus/bans?prefix=198.51.100.44/32&policy=iso&clear_strikes=true'
```

## Testing

```bash
go test -race ./...
```
