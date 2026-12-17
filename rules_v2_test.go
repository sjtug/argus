package argus

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func reqWithCaddyVars(method, target, remote string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = remote
	ctx := context.WithValue(req.Context(), caddyhttp.VarsCtxKey, map[string]any{})
	return req.WithContext(ctx)
}

func TestRulesV2PredicatesActionsAndMonotonicMaxVars(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "bandream.mmdb")
	writeTestMMDB(t, dbPath, "BanDream", netip.MustParseAddr("198.51.100.77"), map[string]any{
		"reasons_str": "mirrorz.crawler:mirrorz.scraper",
	})

	rulePath := filepath.Join(dir, "rules-v2.json")
	if err := os.WriteFile(rulePath, []byte(`{
  "version": 2,
  "defaults": { "anomaly_threshold": 10 },
  "rules": [
    {
      "id": "allow-healthcheck",
      "priority": 300,
      "when": {
        "all": [
          { "field": "path", "equals": "/healthz" },
          { "field": "client_ip", "cidr": ["198.51.100.0/24"] }
        ]
      },
      "action": "allow"
    },
    {
      "id": "block-pcdn-legacy-curl",
      "priority": 250,
      "when": {
        "all": [
          { "field": "path", "prefix": ["/ubuntu-releases/", "/archlinux/iso/"] },
          { "field": "user_agent", "regex": "^curl/7\\.66\\.0$" }
        ]
      },
      "action": "block",
      "status": 451
    },
    {
      "id": "bandream-pow-base",
      "priority": 200,
      "when": {
        "all": [
          { "field": "mmdb.bandream", "prefix": ["mirrorz.crawler"] },
          { "not": { "field": "path", "prefix": "/challenge/" } }
        ]
      },
      "action": "set_var",
      "max_vars": { "challenge_difficulty": 7 },
      "set_vars": { "argus_tag": "bandream_crawler" },
      "log": "monitor"
    },
    {
      "id": "bandream-pow-lower-must-not-downgrade",
      "priority": 180,
      "when": { "field": "mmdb.bandream.matched", "exists": true },
      "action": "set_var",
      "max_vars": { "challenge_difficulty": 5 }
    },
    {
      "id": "score-hdr-a",
      "priority": 120,
      "when": { "field": "header.X-Score-A", "equals": "yes", "ignore_case": true },
      "action": "score",
      "score": 6
    },
    {
      "id": "score-hdr-b",
      "priority": 110,
      "when": { "field": "header.X-Score-B", "contains": "hit" },
      "action": "score",
      "score": 5
    },
    {
      "id": "block-healthz-fallback",
      "priority": 50,
      "when": { "field": "path", "equals": "/healthz" },
      "action": "block"
    }
  ]
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(dir, "argus.log")
	m := &Argus{
		RuleFiles: []string{rulePath},
		MMDBs: []MMDBConfig{
			{
				Name:      "bandream",
				DBPath:    dbPath,
				Field:     "reasons_str",
				Delimiter: ":",
				Mode:      "monitor",
			},
		},
		LogPath:     logPath,
		LogSeverity: "info",
		LogJSON:     true,
		LogRoll:     LogRollConfig{Disabled: true},
	}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()

	nextOK := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})

	// 1. Allow rule short-circuits lower-priority block rule for matching CIDR.
	rec := httptest.NewRecorder()
	req := reqWithCaddyVars(http.MethodGet, "https://mirror.test/healthz", "198.51.100.12:1234")
	if err := m.ServeHTTP(rec, req, nextOK); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("allow rule: status=%d err=%v want 200", rec.Code, err)
	}
	// Outside CIDR falls through to lower-priority block rule.
	rec = httptest.NewRecorder()
	req = reqWithCaddyVars(http.MethodGet, "https://mirror.test/healthz", "203.0.113.12:1234")
	if err := m.ServeHTTP(rec, req, nextOK); err != nil || rec.Code != http.StatusForbidden {
		t.Fatalf("non-CIDR /healthz: status=%d err=%v want 403", rec.Code, err)
	}

	// 2. Compound path + UA block with custom status 451.
	rec = httptest.NewRecorder()
	req = reqWithCaddyVars(http.MethodGet, "https://mirror.test/archlinux/iso/arch.iso", "203.0.113.20:1234")
	req.Header.Set("User-Agent", "curl/7.66.0")
	if err := m.ServeHTTP(rec, req, nextOK); err != nil || rec.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("pcdn legacy curl: status=%d err=%v want 451", rec.Code, err)
	}

	// 3. MMDB match drives monotonic max_vars (7 wins over later rule's 5) + set_vars.
	rec = httptest.NewRecorder()
	req = reqWithCaddyVars(http.MethodGet, "https://mirror.test/ubuntu/dists/InRelease", "198.51.100.77:1234")
	if err := m.ServeHTTP(rec, req, nextOK); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("bandream pow rule: status=%d err=%v want 200", rec.Code, err)
	}
	if got := caddyhttp.GetVar(req.Context(), "challenge_difficulty"); got != "7" {
		t.Fatalf("challenge_difficulty=%v want \"7\" (monotonic max_vars)", got)
	}
	if got := caddyhttp.GetVar(req.Context(), "argus_tag"); got != "bandream_crawler" {
		t.Fatalf("argus_tag=%v want \"bandream_crawler\"", got)
	}

	// Same IP on /challenge/ path is excluded by `not` condition -> only the lower rule sets 5.
	rec = httptest.NewRecorder()
	req = reqWithCaddyVars(http.MethodGet, "https://mirror.test/challenge/answer", "198.51.100.77:1234")
	if err := m.ServeHTTP(rec, req, nextOK); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("challenge path: status=%d err=%v want 200", rec.Code, err)
	}
	if got := caddyhttp.GetVar(req.Context(), "challenge_difficulty"); got != "5" {
		t.Fatalf("challenge_difficulty on /challenge/ = %v want \"5\"", got)
	}

	// 4. Anomaly score rules use file defaults.anomaly_threshold (10).
	rec = httptest.NewRecorder()
	req = reqWithCaddyVars(http.MethodGet, "https://mirror.test/debian/", "203.0.113.30:1234")
	req.Header.Set("X-Score-A", "YES")
	if err := m.ServeHTTP(rec, req, nextOK); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("partial score 6/10: status=%d err=%v want 200", rec.Code, err)
	}
	rec = httptest.NewRecorder()
	req = reqWithCaddyVars(http.MethodGet, "https://mirror.test/debian/", "203.0.113.30:1234")
	req.Header.Set("X-Score-A", "YES")
	req.Header.Set("X-Score-B", "trigger-hit")
	if err := m.ServeHTTP(rec, req, nextOK); err != nil || rec.Code != http.StatusForbidden {
		t.Fatalf("combined score 11/10: status=%d err=%v want 403", rec.Code, err)
	}
}

func TestRulesV2QuotaSignalsStrikesAndRatios(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "quota.db")
	wlPath := filepath.Join(dir, "wl.txt")
	if err := os.WriteFile(wlPath, []byte("198.51.100.250/32\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	bw := &BandwidthQuota{
		Policy:        "iso",
		StatePath:     statePath,
		WhitelistFile: wlPath,
		IPv4Prefix:    32,
		IPv6Prefix:    64,
		Windows: []BandwidthQuotaWindow{
			{Duration: caddy.Duration(time.Hour), Bytes: 1000},
			{Duration: caddy.Duration(24 * time.Hour), Bytes: 2000},
		},
		StrikeBan: &StrikeBanConfig{
			Threshold:   3,
			Cooldown:    caddy.Duration(time.Hour),
			Window:      caddy.Duration(7 * 24 * time.Hour),
			BanDuration: "permanent",
			Scope:       banScopeGlobal,
			MinWindow:   caddy.Duration(time.Hour),
		},
	}
	if err := bw.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer bw.Cleanup()

	rulePath := filepath.Join(dir, "quota-rules.json")
	if err := os.WriteFile(rulePath, []byte(`{
  "version": 2,
  "rules": [
    {
      "id": "iso-ratio-1h-pow",
      "priority": 200,
      "when": { "field": "quota.ratio.iso.1h", "gte": 0.75 },
      "action": "set_var",
      "max_vars": { "challenge_difficulty": 6 }
    },
    {
      "id": "iso-ratio-any-pow",
      "priority": 180,
      "when": { "field": "quota.ratio.iso", "gte": 0.50 },
      "action": "set_var",
      "max_vars": { "challenge_difficulty": 5 }
    },
    {
      "id": "iso-strike-pow",
      "priority": 150,
      "when": { "field": "quota.strikes.iso", "gte": 1 },
      "action": "set_var",
      "max_vars": { "challenge_difficulty": 8 }
    }
  ]
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	m := &Argus{RuleFiles: []string{rulePath}}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()

	nextOK := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})

	// Fresh IP: no quota var set.
	req := reqWithCaddyVars(http.MethodGet, "https://mirror.test/ubuntu-releases/a.iso", "198.51.100.40:1234")
	if err := m.ServeHTTP(httptest.NewRecorder(), req, nextOK); err != nil {
		t.Fatal(err)
	}
	if got := caddyhttp.GetVar(req.Context(), "challenge_difficulty"); got != nil {
		t.Fatalf("fresh IP got challenge_difficulty=%v want nil", got)
	}

	// Record 800 bytes on iso policy (80% of 1h 1000B limit, 40% of 24h 2000B limit).
	usageKey := policyUsagePrefix("iso", "198.51.100.40/32")
	bw.manager.record(usageKey, 800)

	req = reqWithCaddyVars(http.MethodGet, "https://mirror.test/ubuntu-releases/a.iso", "198.51.100.40:1234")
	if err := m.ServeHTTP(httptest.NewRecorder(), req, nextOK); err != nil {
		t.Fatal(err)
	}
	if got := caddyhttp.GetVar(req.Context(), "challenge_difficulty"); got != "6" {
		t.Fatalf("80%% 1h ratio got challenge_difficulty=%v want \"6\"", got)
	}

	// Whitelisted IP on policy stays at 0 ratio even if usage exists.
	bw.manager.record(policyUsagePrefix("iso", "198.51.100.250/32"), 900)
	req = reqWithCaddyVars(http.MethodGet, "https://mirror.test/ubuntu-releases/a.iso", "198.51.100.250:1234")
	if err := m.ServeHTTP(httptest.NewRecorder(), req, nextOK); err != nil {
		t.Fatal(err)
	}
	if got := caddyhttp.GetVar(req.Context(), "challenge_difficulty"); got != nil {
		t.Fatalf("whitelisted IP got challenge_difficulty=%v want nil", got)
	}

	// Record 1 strike on iso policy -> escalates challenge_difficulty to 8.
	out := bw.manager.recordStrike("iso", "198.51.100.40/32", bw.strikePolicy, "curl/8.0")
	if !out.StrikeRecorded || out.StrikeCount != 1 {
		t.Fatalf("expected 1st strike, got %+v", out)
	}
	req = reqWithCaddyVars(http.MethodGet, "https://mirror.test/debian/", "198.51.100.40:1234")
	if err := m.ServeHTTP(httptest.NewRecorder(), req, nextOK); err != nil {
		t.Fatal(err)
	}
	if got := caddyhttp.GetVar(req.Context(), "challenge_difficulty"); got != "8" {
		t.Fatalf("after 1 strike got challenge_difficulty=%v want \"8\"", got)
	}
}

func TestRulesV2ValidationRejectsMalformedRules(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"unsupported_version", `{"version": 3, "rules": []}`},
		{"numeric_op_on_string", `{"version": 2, "rules": [{"id":"bad","when":{"field":"path","gte":1},"action":"block"}]}`},
		{"string_op_on_numeric", `{"version": 2, "rules": [{"id":"bad","when":{"field":"quota.strikes.iso","prefix":"1"},"action":"block"}]}`},
		{"cidr_on_non_ip", `{"version": 2, "rules": [{"id":"bad","when":{"field":"host","cidr":"10.0.0.0/8"},"action":"block"}]}`},
		{"bad_quota_window", `{"version": 2, "rules": [{"id":"bad","when":{"field":"quota.ratio.iso.notaduration","gte":0.5},"action":"block"}]}`},
		{"set_var_empty", `{"version": 2, "rules": [{"id":"bad","when":{"field":"path","equals":"/"},"action":"set_var"}]}`},
		{"ambiguous_condition", `{"version": 2, "rules": [{"id":"bad","when":{"all":[{"field":"path","equals":"/"}],"field":"host","equals":"x"},"action":"block"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "rules.json")
			if err := os.WriteFile(p, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := loadRuleFile(p); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestMMDBExpiryField(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	cfg := MMDBConfig{
		Name:        "fleet_bans",
		DBPath:      "/tmp/dummy.mmdb",
		Field:       "reason",
		ExpiryField: "expires_at",
		Mode:        mmdbModeEnforce,
	}
	if err := cfg.normalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	// Permanent (0) -> active match.
	if res := cfg.evaluateAt(map[string]any{"reason": "quota_repeat_offender", "expires_at": uint64(0)}, now); !res.Matched || !res.ShouldEnforce {
		t.Fatalf("permanent entry should match: %+v", res)
	}
	// Missing expiry -> permanent -> active match.
	if res := cfg.evaluateAt(map[string]any{"reason": "manual_ban"}, now); !res.Matched {
		t.Fatalf("entry without expiry should match: %+v", res)
	}
	// Future Unix timestamp -> active match.
	if res := cfg.evaluateAt(map[string]any{"reason": "fleet_ban", "expires_at": int64(now.Unix() + 60)}, now); !res.Matched {
		t.Fatalf("future entry should match: %+v", res)
	}
	// Expired Unix timestamp (<= now) -> ignored.
	if res := cfg.evaluateAt(map[string]any{"reason": "fleet_ban", "expires_at": int64(now.Unix())}, now); res.Matched {
		t.Fatalf("expired entry should not match: %+v", res)
	}
	// Expired RFC3339 string -> ignored.
	if res := cfg.evaluateAt(map[string]any{"reason": "fleet_ban", "expires_at": now.Add(-time.Second).Format(time.RFC3339)}, now); res.Matched {
		t.Fatalf("expired RFC3339 entry should not match: %+v", res)
	}
	// Future RFC3339 string -> matches.
	if res := cfg.evaluateAt(map[string]any{"reason": "fleet_ban", "expires_at": now.Add(time.Minute).Format(time.RFC3339)}, now); !res.Matched {
		t.Fatalf("future RFC3339 entry should match: %+v", res)
	}
	// Inverted allow-list: expired allow-list entry stops being allow-listed and triggers inverted match.
	invCfg := cfg
	invCfg.Invert = true
	if res := invCfg.evaluateAt(map[string]any{"reason": "vip", "expires_at": int64(now.Unix() - 10)}, now); !res.Matched || res.MetricReason != "mmdb_inverted" {
		t.Fatalf("expired inverted allow-list entry should trigger inverted match: %+v", res)
	}
}

func TestAdminAPIAuditLogsBanAndUnban(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")

	app := &App{}
	app.initMaps()
	defer app.Stop()

	sink, err := app.AcquireLogWriter(logPath, LogRollConfig{Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	defer app.ReleaseLogWriter(sink)

	api := AdminAPI{app: app}

	// POST /argus/bans -> emits action="ban" with bare client_ip + ban_prefix CIDR.
	postReq := httptest.NewRequest(http.MethodPost, "http://localhost:2019/argus/bans", strings.NewReader(`{
		"prefix": "198.51.100.88",
		"policy": "iso",
		"scope": "global",
		"duration": "24h",
		"reason": "fleet_test"
	}`))
	postRec := httptest.NewRecorder()
	if err := api.handleBans(postRec, postReq); err != nil {
		t.Fatalf("POST /argus/bans: %v", err)
	}
	if postRec.Code != http.StatusCreated {
		t.Fatalf("POST status=%d want 201", postRec.Code)
	}
	var created banRecord
	if err := json.Unmarshal(postRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode POST response: %v", err)
	}
	if created.Prefix != "198.51.100.88/32" || created.Policy != "iso" {
		t.Fatalf("expected canonicalized POST response, got %+v", created)
	}

	// DELETE /argus/bans -> emits action="unban".
	delReq := httptest.NewRequest(http.MethodDelete, "http://localhost:2019/argus/bans?prefix=198.51.100.88&policy=iso&clear_strikes=true", nil)
	delRec := httptest.NewRecorder()
	if err := api.handleBans(delRec, delReq); err != nil {
		t.Fatalf("DELETE /argus/bans: %v", err)
	}
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE status=%d want 200", delRec.Code)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 audit log lines (ban + unban), got %d:\n%s", len(lines), string(raw))
	}
	var ev1, ev2 map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &ev1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &ev2); err != nil {
		t.Fatal(err)
	}
	if ev1["component"] != "argus" || ev1["action"] != "ban" || ev1["client_ip"] != "198.51.100.88" || ev1["client_prefix"] != "198.51.100.88/32" || ev1["source"] != "admin_api" {
		t.Fatalf("unexpected ban audit log: %#v", ev1)
	}
	if ev2["component"] != "argus" || ev2["action"] != "unban" || ev2["client_ip"] != "198.51.100.88" || ev2["client_prefix"] != "198.51.100.88/32" || ev2["clear_strikes"] != true {
		t.Fatalf("unexpected unban audit log: %#v", ev2)
	}
	if bytes.Contains(raw, []byte("REDACTED")) {
		t.Fatalf("unexpected redaction in audit log: %s", string(raw))
	}
}
