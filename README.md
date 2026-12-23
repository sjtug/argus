# Argus (`github.com/sjtug/argus`)

A lean, high-throughput Caddy v2 request gatekeeper, general MMDB lookup engine, and persistent download bandwidth quota module for SJTUG Mirrors.

Argus unites four focused Caddy modules onto a single shared Caddy App (`argus`):

1. **`http.handlers.argus`** — request-only security middleware with hot-reloadable IP/CIDR blacklists & whitelists, DNS/Host blacklist, JSON v1/v2 request & cross-signal rules, general hot-reloadable MaxMind DB lookups (`mmdb <name> { ... }` with optional `expiry_field`), and shared dynamic global bans. **Zero `http.ResponseWriter` wrapping** on allowed requests (preserving Linux `sendfile(2)` zero-copy) and **decision-only JSON logging** (no per-request allow chatter).
2. **`http.handlers.bandwidth_quota`** — persistent bbolt rolling download-byte quotas with async history loading, periodic compaction/rotation, hot-reloadable `whitelist_file`, multi-policy scoping (`policy <name>`), and **strike-ladder repeat-offender auto-banning** (`strike_ban`).
3. **`argus` (Shared Caddy App)** — deduplicates `fsnotify` watchers (parent-directory watching handles both in-place edits and atomic renames), MMDB readers, and dynamic global bans across handlers.
4. **`admin.api.argus` (`/argus/bans`)** — inspect (`GET`), add (`POST`), or lift (`DELETE`) dynamic bans via Caddy's local admin API without restarting Caddy.

## Example Caddyfile

```caddyfile
{
    order argus before bandwidth_quota
    order bandwidth_quota before encode
}

https://example.com {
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

    # Tightened policy
    @iso_downloads {
        method GET
        path /ubuntu-releases/* /archlinux/iso/*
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

    # General repository quota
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

## Request identity and shared resources

- Whitelisted IPs skip **all** `argus` checks, including request rules. Set `enforce_rules_for_whitelist` in `argus` to keep evaluating request rules for those IPs. `bandwidth_quota` has its own `whitelist_file`.
- When the client IP matches `ip_whitelist_file` or `whitelist_ip`, `argus` adds `"whitelisted": true` to the Caddy access log. The field is absent for non-matches. It records membership, not the outcome: a rule can still block the request with `enforce_rules_for_whitelist` enabled. A match alone does not produce an Argus decision log entry.
- Both handlers use the direct TCP peer by default. Behind a proxy, configure Caddy's `trusted_proxies` first, then enable `trust_caddy_client_ip` in **each** handler that should use Caddy's verified `client_ip`. Missing or invalid values fall back to the peer. Neither handler reads `X-Forwarded-For` directly.
- Both switches default to `false`. Use a bare directive or an explicit `true`/`false` in the Caddyfile, or a boolean with the same name in JSON.
- Routes sharing a `state_path` use one quota database. Identical ordered `rule_file` lists share compiled rules and watchers. Routes sharing a `log_path` use one writer and roller; the first opener sets rotation until the file is released. Keep rotation settings consistent. Severity and query redaction remain per route.

## JSON v2 Rules & Multi-Node MMDB Signals

- Rule files accept legacy v1 JSON arrays (`[...]`) or strict structured v2 JSON objects (`{"version": 2, "defaults": {...}, "rules": [...]}`; normative schema in [schema/rules-v2.schema.json](schema/rules-v2.schema.json)). Empty files are rejected on reload; pass `[]` or `{"version": 2, "rules": []}` to intentionally clear rules.
- V2 rules support compound `all` / `any` / `not` predicates over HTTP fields (`path`, `uri`, `query`, `method`, `host`, `user_agent`, `referer`, `header.<name>`, `headers`, `client_ip`, `var.<name>`), MMDB matches (`mmdb.<name>`, `mmdb.<name>.matched`), and live `bandwidth_quota` policy signals (`quota.strikes.<policy>`, `quota.ratio.<policy>`, `quota.ratio.<policy>.<window>`). Unregistered or exempt quota signals are explicitly absent (never coerced to `0` on numeric comparisons).
- Actions include `block`, `allow` (short-circuit), `monitor`, `score`, and `set_var` (`set_vars` plus monotonic `max_vars` for driving downstream Caddy matchers or handlers via request variables).
- `mmdb` blocks load files up to 64 MiB as immutable copies (immune to external in-place overwrites; larger mmap'd DBs require atomic `rename(2)` publication) and accept optional `expiry_field <dot.path>` (Unix seconds or RFC3339; `0` or absent = permanent) so fleet-synced ban MMDBs expire entries on the exact second even between rebuilds.
- Admin API `POST` / `DELETE /argus/bans` emit structured `ban` / `unban` JSON audit events to the shared decision log sink for fleet ClickHouse reconciliation.

### Optional rule metadata

A v2 rule can attach literal string pairs in `extra`, independently of its action:

```json
{
  "version": 2,
  "rules": [{
    "id": "local-policy",
    "when": { "field": "path", "equals": "/restricted" },
    "action": "block",
    "extra": { "ban_reason": "site.example", "category": "downloads" }
  }]
}
```

Keys must match `^[A-Za-z_][A-Za-z0-9_.-]*$` and values must be non-empty strings.
Unknown fields outside `extra` remain invalid. Use public labels, not secrets: when
Argus logs a rule decision, the rule's own metadata appears under `extra`. It never
replaces built-in fields, changes which decisions are logged, or adds metric labels.

For access logs, choose which keys to publish in the Caddyfile:

```caddyfile
log_append local_reasons {http.vars.argus_extra.ban_reason}
```

Each `argus_extra.<key>` request variable is a string array, even for a single
match. Values are distinct and follow evaluation order, including the rule that
stops evaluation. Unmatched keys are unset. Variables are published after rule
evaluation, before returning a denial or calling the next handler. To influence
other rules in the same evaluation, use the `set_var` action instead.

## Prometheus Metrics

- `caddy_argus_decisions_total{component,action,reason}` — MMDB reasons are configured matching prefixes/values, `mmdb_inverted`, or `mmdb_match`. Full matched values remain in the JSON log and `<var_prefix>_values`.
- `caddy_argus_mmdb_build_epoch{name}` (Unix seconds), `caddy_argus_mmdb_nodes{name}` — by configured MMDB name.
- `caddy_argus_list_entries{kind,name}` — `ip_blacklist`, `ip_whitelist`, `dns_blacklist`, `rules`, or `global_bans`. Names identify absolute list paths, inline list fingerprints, ordered rule paths, or `global` for active global bans.
- `caddy_argus_reload_errors_total{kind,name}` — failed file reloads by list or `mmdb` name. The previous snapshot stays active.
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
