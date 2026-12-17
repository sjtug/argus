package argus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap/zapcore"
)

func testContext(t *testing.T) caddy.Context {
	t.Helper()
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	return ctx
}

func testQuota(path string) *BandwidthQuota {
	return &BandwidthQuota{
		StatePath: path, IPv4Prefix: 32, IPv6Prefix: 64,
		Windows: []BandwidthQuotaWindow{{Duration: caddy.Duration(time.Hour), Bytes: 1}},
	}
}

func writeConfig(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPooledResourcesAcrossRoutes(t *testing.T) {
	ctx := testContext(t)
	dir := t.TempDir()
	logFile := filepath.Join(dir, "events.json")
	state := filepath.Join(dir, "usage.db")
	first, second := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")
	writeConfig(t, first, `[{"id":"a","path_prefix":"/"}]`)
	writeConfig(t, second, `[{"id":"b","path_prefix":"/"}]`)
	arg := &Argus{LogPath: logFile, RedactSensitiveData: true, RuleFiles: []string{first, second}}
	other := &Argus{LogPath: dir + "/./events.json", RuleFiles: []string{dir + "/./a.json", second}}
	quota := testQuota(state)
	quota.LogPath, quota.LogSeverity = dir+"/sub/../events.json", "warn"
	peer := testQuota(dir + "/./usage.db")
	peer.Policy = "another"
	for _, h := range []interface {
		caddy.Provisioner
		caddy.CleanerUpper
	}{arg, other, quota, peer} {
		if err := h.Provision(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := h.Cleanup(); err != nil {
				t.Error(err)
			}
		})
	}
	a := arg.app
	sink := arg.decisions.sink
	if sink == nil || other.decisions.sink != sink || quota.decisions.sink != sink || a.logWriters[logFile].refs != 3 {
		t.Fatal("routes did not share a single log writer")
	}
	if arg.rules != other.rules || a.ruleSets[arg.rulesKey].refs != 2 {
		t.Fatal("identical ordered paths did not share a rule set")
	}
	reverse, key, err := a.AcquireRuleSet([]string{second, first})
	if err != nil {
		t.Fatal(err)
	}
	defer a.ReleaseRuleSet(key)
	req := httptest.NewRequest(http.MethodGet, "https://example.org/?token=secret", nil)
	if reverse == arg.rules || reverse.Evaluate(req, 1).MatchedRule.raw.ID != "b" || arg.rules.Evaluate(req, 1).MatchedRule.raw.ID != "a" {
		t.Fatal("rule pool ignored file order")
	}
	// Failed provisioning must drop only its own leases.
	bad := &Argus{LogPath: logFile, RuleFiles: []string{filepath.Join(dir, "missing.json")}}
	if err := bad.Provision(ctx); err == nil || a.logWriters[logFile].refs != 3 {
		t.Fatal("failed route leaked a writer reference")
	}
	manager := quota.manager
	if manager != peer.manager || !manager.waitLoaded(testLoadTimeout) || a.managers[state].refs != 2 {
		t.Fatal("state path is not shared")
	}
	arg.decisions.Log(req, securityEvent{Level: zapcore.InfoLevel, Component: "argus", Action: "monitor"})
	quota.decisions.Log(req, securityEvent{Level: zapcore.InfoLevel, Component: "bandwidth_quota", Action: "monitor"})
	if err := arg.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if other.rules.Count() != 2 || a.ruleSets[other.rulesKey].refs != 1 {
		t.Fatal("premature rule release")
	}
	rulesKey := other.rulesKey
	if err := other.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if a.ruleSets[rulesKey] != nil || a.logWriters[logFile].refs != 1 {
		t.Fatal("incorrect final rule/partial log release")
	}
	quota.decisions.Log(req, securityEvent{Level: zapcore.WarnLevel, Component: "bandwidth_quota", Action: "throttle"})
	if err := quota.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Write([]byte("late")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("log still open: %v", err)
	}
	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("per-route severity lost: %s", data)
	}
	for i, want := range []struct{ component, uri string }{{"argus", "/?token=REDACTED"}, {"bandwidth_quota", "/?token=secret"}} {
		var line struct{ Component, URI string }
		if err := json.Unmarshal(lines[i], &line); err != nil || line.Component != want.component || line.URI != want.uri {
			t.Fatalf("log line %d: %s (%v)", i, lines[i], err)
		}
	}
	if err := a.AddManualBan(banRecord{Policy: peer.Policy, Prefix: "192.0.2.4", Scope: banScopePolicy, Permanent: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := peer.manager.checkBan(peer.Policy, "192.0.2.4/32"); !ok {
		t.Fatal("first route cleanup disconnected the admin API")
	}
	reg := ctx.GetMetricsRegistry()
	checkMetric(t, reg, "caddy_bandwidth_quota_active_bans", 1, "policy", peer.Policy, "state_path", state)
	checkMetric(t, reg, "caddy_bandwidth_quota_state_persistent", 1, "state_path", state)
	if err := peer.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if a.usageManager(state) != nil || manager.currentDB() != nil {
		t.Fatal("last release did not close the state DB")
	}
	checkMetric(t, reg, "caddy_bandwidth_quota_active_bans", 0, "policy", peer.Policy, "state_path", state)
	checkMetric(t, reg, "caddy_bandwidth_quota_state_persistent", 0, "state_path", state)
}

func TestAppStopAndOverlappingOwnership(t *testing.T) {
	dir := t.TempDir()
	path, logFile := filepath.Join(dir, "usage.db"), filepath.Join(dir, "events.log")
	// Start just the App, without listeners, the admin server or autosave.
	// Provision the next generation while this one is still active.
	if err := caddy.Load([]byte(`{"admin":{"disabled":true,"config":{"persist":false}},"apps":{"argus":{}}}`), true); err != nil {
		t.Fatal(err)
	}
	defer caddy.Stop()
	var api AdminAPI
	if err := api.Provision(caddy.ActiveContext()); err != nil {
		t.Fatal(err)
	}
	old := api.app
	if old == fallbackApp() {
		t.Fatal("admin router did not resolve the configured App")
	}
	m, err := old.AcquireUsageManager(path, time.Hour, rotationPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if !m.waitLoaded(testLoadTimeout) {
		t.Fatal("load timed out")
	}
	m.record("192.0.2.3/32", 7)
	m.upsertBan(banRecord{Prefix: "192.0.2.4/32", Policy: "p", Scope: banScopeGlobal, Permanent: true})
	w, err := old.AcquireLogWriter(logFile, LogRollConfig{Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewPedanticRegistry()
	if _, err := registerMetrics(reg, old, path, "p"); err != nil {
		t.Fatal(err)
	}
	// As in Caddy's provision-new-before-stop-old lifecycle, share only the
	// pool for exclusive files. Registry reuse must retarget old callbacks.
	next := new(App)
	if err := next.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer next.Stop()
	if got, err := next.AcquireUsageManager(path, time.Hour, rotationPolicy{}); err != nil || got != m {
		t.Fatalf("reopened locked bbolt database: %v", err)
	}
	if nextWriter, err := next.AcquireLogWriter(logFile, LogRollConfig{}); err != nil || nextWriter != w {
		t.Fatalf("log was reopened: %v", err)
	}
	if _, err := registerMetrics(reg, next, path, "p"); err != nil {
		t.Fatal(err)
	}
	if err := caddy.Stop(); err != nil {
		t.Fatal(err)
	}
	old.ReleaseUsageManager(path, m)
	if err := old.ReleaseLogWriter(w); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("retained\n")); err != nil {
		t.Fatal(err)
	}
	if got := usedBytes(m, "192.0.2.3/32"); got != 7 {
		t.Fatalf("usage after reload: %d", got)
	}
	if _, ok := next.CheckGlobalBan(netip.MustParseAddr("192.0.2.4"), time.Now()); !ok {
		t.Fatal("new App did not import active bans")
	}
	checkMetric(t, reg, "caddy_bandwidth_quota_active_bans", 1, "state_path", path, "policy", "p")
	checkMetric(t, reg, "caddy_bandwidth_quota_state_loaded", 1, "state_path", path)
	file := filepath.Join(dir, "rules.json")
	writeConfig(t, file, "[]")
	rs, key, err := next.AcquireRuleSet([]string{file})
	if err != nil {
		t.Fatal(err)
	}
	if err := next.Stop(); err != nil {
		t.Fatal(err)
	}
	next.ReleaseRuleSet(key)
	for _, watcher := range rs.watchers {
		select {
		case <-watcher.done:
		default:
			t.Fatal("rule watcher not stopped")
		}
	}
	if _, err := w.Write(nil); !errors.Is(err, io.ErrClosedPipe) || m.currentDB() != nil || next.banHub != nil {
		t.Fatal("Stop leaked resources")
	}
	checkMetric(t, reg, "caddy_bandwidth_quota_state_loaded", 0, "state_path", path)
	reopened, err := next.AcquireUsageManager(path, time.Hour, rotationPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	defer next.ReleaseUsageManager(path, reopened)
	if !reopened.waitLoaded(testLoadTimeout) || usedBytes(reopened, "192.0.2.3/32") != 7 {
		t.Fatal("Stop did not persist usage")
	}
	checkMetric(t, reg, "caddy_bandwidth_quota_active_bans", 1, "state_path", path, "policy", "p")
}

func TestClientIPFlagsAndWhitelistSemantics(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	writeConfig(t, path, `[{"id":"blocked","path_prefix":"/blocked"}]`)
	deny := filepath.Join(t.TempDir(), "deny")
	writeConfig(t, deny, "192.0.2.10\n")
	arg := &Argus{IPWhitelist: []string{"192.0.2.10"}, IPBlacklistFile: deny, RuleFiles: []string{path}}
	if err := arg.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer arg.Cleanup()
	quota := testQuota(filepath.Join(t.TempDir(), "quota.db"))
	if err := quota.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer quota.Cleanup()
	quota.manager.record("192.0.2.11/32", 1)
	call := func(h caddyhttp.MiddlewareHandler, peer string, variable any) int {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "https://example.org/blocked", nil)
		r.RemoteAddr = peer + ":5555"
		r.Header.Set("X-Forwarded-For", "192.0.2.10")
		vars := map[string]any{}
		if variable != nil {
			vars[caddyhttp.ClientIPVarKey] = variable
		}
		r = r.WithContext(context.WithValue(r.Context(), caddyhttp.VarsCtxKey, vars))
		w := httptest.NewRecorder()
		if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { w.WriteHeader(204); return nil })); err != nil {
			t.Fatal(err)
		}
		return w.Code
	}
	const exempt, blocked = "192.0.2.10", "192.0.2.11"
	if call(arg, exempt, blocked) != 204 || call(arg, blocked, exempt) != 403 || call(quota, blocked, exempt) != 429 || call(quota, exempt, blocked) != 204 {
		t.Fatal("direct-peer defaults or whitelist short circuit failed")
	}
	arg.EnforceRulesForWhitelist = true
	if call(arg, exempt, nil) != 403 {
		t.Fatal("rule not enforced for whitelisted peer")
	}
	arg.EnforceRulesForWhitelist = false
	arg.TrustCaddyClientIP = true
	quota.TrustCaddyClientIP = true
	if call(arg, blocked, "::ffff:"+exempt) != 204 || call(arg, exempt, blocked) != 403 || call(quota, blocked, exempt) != 204 || call(quota, exempt, blocked) != 429 {
		t.Fatal("verified client_ip not honored")
	}
	for _, v := range []any{nil, "not-an-address", 42, "192.0.2.10:80"} {
		if call(arg, blocked, v) != 403 || call(quota, blocked, v) != 429 {
			t.Fatalf("invalid client_ip %v did not fall back to peer", v)
		}
	}
}

func TestClientIPFlagConfiguration(t *testing.T) {
	for _, val := range []string{"", " true", " false", " invalid", " true false"} {
		var a Argus
		var h BandwidthQuota
		aerr := a.UnmarshalCaddyfile(caddyfile.NewTestDispenser("argus {\n trust_caddy_client_ip" + val + "\n enforce_rules_for_whitelist" + val + "\n}"))
		herr := h.UnmarshalCaddyfile(caddyfile.NewTestDispenser("bandwidth_quota {\n trust_caddy_client_ip" + val + "\n}"))
		bad := val == " invalid" || val == " true false"
		want := val != " false"
		if (aerr != nil) != bad || (herr != nil) != bad || (!bad && (a.TrustCaddyClientIP != want || a.EnforceRulesForWhitelist != want || h.TrustCaddyClientIP != want)) {
			t.Errorf("flag %q: argus %v quota %v", val, aerr, herr)
		}
	}
	var a Argus
	var q BandwidthQuota
	if err := json.Unmarshal([]byte(`{"trust_caddy_client_ip":true,"enforce_rules_for_whitelist":true}`), &a); err != nil || !a.TrustCaddyClientIP || !a.EnforceRulesForWhitelist {
		t.Fatalf("Argus JSON flags: %v", err)
	}
	if err := json.Unmarshal([]byte(`{"trust_caddy_client_ip":true}`), &q); err != nil || !q.TrustCaddyClientIP {
		t.Fatalf("quota JSON flag: %v", err)
	}
}

func TestConcurrentResourceLeases(t *testing.T) {
	dir := t.TempDir()
	path, logFile, file := filepath.Join(dir, "state"), filepath.Join(dir, "log"), filepath.Join(dir, "rules.json")
	writeConfig(t, file, `[]`)
	a := new(App)
	defer a.Stop()
	m, err := a.AcquireUsageManager(path, time.Hour, rotationPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	w, err := a.AcquireLogWriter(logFile, LogRollConfig{Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	rs, _, err := a.AcquireRuleSet([]string{file})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			for range 20 {
				mgr, err := a.AcquireUsageManager(path, time.Hour, rotationPolicy{})
				if err != nil {
					t.Error(err)
					return
				}
				writer, err := a.AcquireLogWriter(logFile, LogRollConfig{})
				if err != nil {
					t.Error(err)
					return
				}
				rules, key, err := a.AcquireRuleSet([]string{file})
				if err != nil || mgr != m || writer != w || rules != rs {
					t.Errorf("incorrect pooled lease: %v", err)
					return
				}
				if _, err := writer.Write([]byte("one\n")); err != nil {
					t.Error(err)
				}
				a.ReleaseRuleSet(key)
				if err := a.ReleaseLogWriter(writer); err != nil {
					t.Error(err)
				}
				a.ReleaseUsageManager(path, mgr)
			}
		})
	}
	wg.Wait()
	if a.managers[path].refs != 1 || a.ruleSets[file].refs != 1 || a.logWriters[logFile].refs != 1 {
		t.Fatal("unbalanced resource references")
	}
}
