# Changelog

## Unreleased

- Add the boolean `whitelisted` field to Caddy access logs for Argus IP whitelist matches, including when `enforce_rules_for_whitelist` is enabled.

## v1.0.0-rc2

- Add optional `extra` string metadata to JSON v2 rules. Rule decision logs include the matching rule's own metadata, and Caddy can log selected keys via `{http.vars.argus_extra.<key>}` as distinct values in match order. Existing rules require no changes.

## v1.0.0-rc1

Initial standalone release of **Argus** (`github.com/sjtug/argus`), replacing SJTUG's legacy `caddy-waf` fork with a lean, clean-slate Caddy v2 plugin suite:

- **Shared `argus` Caddy App & `/argus/bans` Admin API**: deduplicates `fsnotify` watchers (parent-directory hot-reload supporting both in-place writes and atomic renames), MMDB readers, and dynamic global bans across all handler instances.
- **Request-only `http.handlers.argus` (`argus` directive)**: hot-reloadable IP/CIDR blacklists & whitelists (peer-IP only, immune to `X-Forwarded-For` spoofing), normalized DNS/Host blacklist, JSON v1/v2 request & cross-signal rules, zero `http.ResponseWriter` wrapping (preserving Linux `sendfile(2)`), native `caddy_argus_decisions_total` Prometheus metrics, and decision-only structured JSON event logging with Caddy file-writer rotation.
- **General Hot-Reloadable MMDB Lookup (`mmdb <name> { ... }`)**: schema-agnostic MaxMind DB engine supporting dot-path field extraction, delimiter splitting, optional `database_type` validation, match/ignore filters, allow-list inversion, presence-only lookup, `monitor`/`enforce` modes, and Caddy request variables.
- **Policy-Scoped `http.handlers.bandwidth_quota` with Strike-Ladder Auto-Banning (`strike_ban`)**: retains persistent bbolt rolling 1s buckets, async history loading, and atomic rotation/compression while adding hot-reloadable `whitelist_file`, multi-policy namespacing (`policy <name>`), and repeat-offender auto-banning (`threshold`, `cooldown`, rolling strike `window`, `permanent` or decaying TTL `ban_duration`, `min_window`, and `policy` or `global` ban scope).
