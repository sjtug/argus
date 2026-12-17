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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/prometheus/client_golang/prometheus"
)

func metricValue(t *testing.T, reg *prometheus.Registry, name string, labels ...string) (float64, bool) {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
	metrics:
		for _, m := range f.Metric {
			if len(m.Label)*2 != len(labels) {
				continue
			}
			for _, l := range m.Label {
				found := false
				for i := 0; i < len(labels); i += 2 {
					if labels[i] == l.GetName() && labels[i+1] == l.GetValue() {
						found = true
						break
					}
				}
				if !found {
					continue metrics
				}
			}
			if m.Counter != nil {
				return m.Counter.GetValue(), true
			}
			return m.Gauge.GetValue(), true
		}
	}
	return 0, false
}

func checkMetric(t *testing.T, reg *prometheus.Registry, name string, want float64, labels ...string) {
	t.Helper()
	if got, ok := metricValue(t, reg, name, labels...); !ok || got != want {
		t.Fatalf("%s%v = %v (present %t); want %v", name, labels, got, ok, want)
	}
}

func TestMMDBMetricReasonsAndRawDecisionValues(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tags.mmdb")
	ip := netip.MustParseAddr("203.0.113.8")
	writeTestMMDB(t, path, "tags", ip, map[string]any{"tags": "bot.123:org.456"})
	for _, tc := range []struct {
		name   string
		cfg    MMDBConfig
		reason string
		raw    string
	}{
		{"any", MMDBConfig{}, "mmdb_match", "bot.123:org.456"},
		{"prefix", MMDBConfig{MatchPrefixes: []string{"missing", "bot.", "org."}}, "bot.", "bot.123:org.456"},
		{"exact", MMDBConfig{MatchValues: []string{"org.456"}}, "org.456", "org.456"},
		{"ignore", MMDBConfig{IgnoreValues: []string{"bot.123"}, MatchPrefixes: []string{"org."}}, "org.", "org.456"},
		{"inverted", MMDBConfig{Invert: true, MatchValues: []string{"other"}}, "mmdb_inverted", "bot.123:org.456"},
	} {
		for _, mode := range []string{mmdbModeMonitor, mmdbModeEnforce} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				ctx := testContext(t)
				cfg := tc.cfg
				cfg.Name, cfg.DBPath, cfg.Mode, cfg.Field, cfg.Delimiter, cfg.VarPrefix = "tags", path, mode, "tags", ":", "lookup"
				h := &Argus{MMDBs: []MMDBConfig{cfg}, LogPath: filepath.Join(t.TempDir(), "events.json"), LogRoll: LogRollConfig{Disabled: true}}
				if err := h.Provision(ctx); err != nil {
					t.Fatal(err)
				}
				defer h.Cleanup()
				r := httptest.NewRequest(http.MethodGet, "https://example.org/", nil)
				r = r.WithContext(context.WithValue(r.Context(), caddyhttp.VarsCtxKey, map[string]any{}))
				r.RemoteAddr = ip.String() + ":80"
				w := httptest.NewRecorder()
				if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error { w.WriteHeader(204); return nil })); err != nil {
					t.Fatal(err)
				}
				action, status := "monitor", 204
				if mode == mmdbModeEnforce {
					action, status = "block", 403
				}
				if got := caddyhttp.GetVar(r.Context(), "lookup_values"); got != tc.raw || w.Code != status {
					t.Fatalf("values %v, status %d", got, w.Code)
				}
				checkMetric(t, ctx.GetMetricsRegistry(), "caddy_argus_decisions_total", 1, "component", "mmdb:tags", "action", action, "reason", tc.reason)
				if tc.raw != tc.reason {
					if _, ok := metricValue(t, ctx.GetMetricsRegistry(), "caddy_argus_decisions_total", "component", "mmdb:tags", "action", action, "reason", tc.raw); ok {
						t.Fatal("raw values leaked into metric")
					}
				}
				data, err := os.ReadFile(h.LogPath)
				if err != nil {
					t.Fatal(err)
				}
				var ev struct {
					Component, Reason, Action string
					Values                    []string `json:"mmdb_values"`
				}
				if err := json.Unmarshal(bytes.TrimSpace(data), &ev); err != nil || ev.Component != "mmdb:tags" || ev.Reason != tc.raw || ev.Action != action || !slices.Equal(ev.Values, strings.Split(tc.raw, ":")) {
					t.Fatalf("decision lost raw values: %s (%v)", data, err)
				}
			})
		}
	}
}

func TestAppHealthMetricsAndWatcherFailures(t *testing.T) {
	dir := t.TempDir()
	black, white := filepath.Join(dir, "deny"), filepath.Join(dir, "allow")
	dns, rules := filepath.Join(dir, "dns"), filepath.Join(dir, "rules.json")
	db := filepath.Join(dir, "test.mmdb")
	writeConfig(t, black, "192.0.2.1\n192.0.2.2\n")
	writeConfig(t, white, "10.0.0.0/8\n")
	writeConfig(t, dns, "example.org\nEXAMPLE.ORG\n")
	writeConfig(t, rules, `[{"id":"a","path_prefix":"/"},{"id":"b","enabled":false}]`)
	ip := netip.MustParseAddr("192.0.2.1")
	writeTestMMDB(t, db, "test", ip, map[string]any{"value": "retained"})
	ctx := testContext(t)
	for _, name := range []string{"one", "one", "two"} {
		h := &Argus{IPWhitelistFile: white, IPBlacklistFile: black, DNSBlacklistFile: dns, RuleFiles: []string{rules}, MMDBs: []MMDBConfig{{Name: name, DBPath: db}}}
		if err := h.Provision(ctx); err != nil {
			t.Fatal(err)
		}
		defer h.Cleanup()
	}
	a := acquireApp(ctx)
	// Use a separate pedantic registry to exercise repeated collector setup.
	reg := prometheus.NewPedanticRegistry()
	for range 3 {
		if _, err := registerAppMetrics(reg, a); err != nil {
			t.Fatal(err)
		}
	}
	a.UpsertGlobalBan(banRecord{Policy: "test", Prefix: "192.0.2.1/32", Permanent: true})
	defer a.RemoveGlobalBan("test", "192.0.2.1/32")
	checkMetric(t, reg, "caddy_argus_list_entries", 1, "kind", "global_bans", "name", "global")
	lists := map[string]string{"ip_blacklist": black, "ip_whitelist": white, "dns_blacklist": dns, "rules": rules}
	checkActive := func() {
		for kind, name := range lists {
			want := 1.0
			if kind == "ip_blacklist" {
				want = 2
			}
			checkMetric(t, reg, "caddy_argus_list_entries", want, "kind", kind, "name", name)
		}
		for _, name := range []string{"one", "two"} {
			checkMetric(t, reg, "caddy_argus_mmdb_nodes", 128, "name", name)
			if value, ok := metricValue(t, reg, "caddy_argus_mmdb_build_epoch", "name", name); !ok || value <= 0 {
				t.Fatalf("missing build epoch for %s", name)
			}
		}
	}
	checkActive()
	// Trigger real watcher failures. The bad MMDB must replace the file, not
	// truncate the inode still mapped by the active reader.
	writeConfig(t, white, "invalid CIDR")
	writeConfig(t, rules, "[")
	for _, path := range []string{black, dns} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig(t, db+".new", "invalid mmdb")
	if err := os.Rename(db+".new", db); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	waitFailure := func(kind, name string) {
		t.Helper()
		for {
			n, ok := metricValue(t, reg, "caddy_argus_reload_errors_total", "kind", kind, "name", name)
			if ok && n >= 1 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("no reload failure for %s %s", kind, name)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	for kind, name := range lists {
		waitFailure(kind, name)
	}
	for _, name := range []string{"one", "two"} {
		waitFailure("mmdb", name)
	}
	checkActive()
	writeConfig(t, white, "192.0.2.1\n192.0.2.2\n")
	for {
		if n, ok := metricValue(t, reg, "caddy_argus_list_entries", "kind", "ip_whitelist", "name", white); ok && n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("gauge did not follow successful reload")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
