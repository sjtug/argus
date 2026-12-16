// Package argus implements Argus, a lean request-only Web Application
// Firewall, general hot-reloadable MMDB lookup engine, and persistent download
// bandwidth quota with strike-based repeat-offender banning for Caddy v2.
//
// Registered Caddy modules:
//   - argus (shared Caddy App for hot-reloadable IP/DNS/MMDB state and global bans)
//   - admin.api.argus (Caddy admin endpoints under /argus/bans)
//   - http.handlers.argus (request-only handler with zero ResponseWriter wrapping)
//   - http.handlers.bandwidth_quota (persistent rolling byte quotas + strike bans)
package argus
