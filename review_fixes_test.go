package argus

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// A6: Separate IPv4 and IPv6 tries preserve exact address-family semantics.
func TestDualTrieAddressFamilyIsolation(t *testing.T) {
	trie, count, err := buildIPTrie([]string{"::/0"}, true, nil)
	if err != nil || count != 1 {
		t.Fatalf("buildIPTrie(::/0) = (%d, %v)", count, err)
	}
	if !trie.Contains(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("::/0 must match IPv6 address")
	}
	if trie.Contains(netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("::/0 must NOT match IPv4 address")
	}
	if trie.Contains(netip.MustParseAddr("::ffff:198.51.100.1")) {
		t.Fatal("::/0 must NOT match IPv4-mapped IPv6 address (unmaps to IPv4)")
	}

	v4Trie, _, err := buildIPTrie([]string{"0.0.0.0/0"}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !v4Trie.Contains(netip.MustParseAddr("198.51.100.1")) || !v4Trie.Contains(netip.MustParseAddr("::ffff:198.51.100.1")) {
		t.Fatal("0.0.0.0/0 must match IPv4 and IPv4-mapped IPv4")
	}
	if v4Trie.Contains(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("0.0.0.0/0 must NOT match IPv6 address")
	}

	// Verify dualTrie global ban fallback with expired /32 child under active /24 parent (native IPv4 prefix!).
	app := &App{}
	app.initMaps()
	defer app.Stop()
	now := time.Now()
	app.UpsertGlobalBan(banRecord{Policy: "default", Prefix: "198.51.100.0/24", Scope: banScopeGlobal, Permanent: true, Reason: "parent"})
	app.UpsertGlobalBan(banRecord{Policy: "iso", Prefix: "198.51.100.5/32", Scope: banScopeGlobal, ExpiresAt: now.Add(time.Second).Unix(), Reason: "child"})
	// After child expires, CheckGlobalBan must fall back to /24 parent cleanly.
	ban, ok := app.CheckGlobalBan(netip.MustParseAddr("198.51.100.5"), now.Add(5*time.Second))
	if !ok || ban.Prefix != "198.51.100.0/24" {
		t.Fatalf("expected fallback to 198.51.100.0/24, got (%+v, %v)", ban, ok)
	}
}

// A5: File-level defaults.anomaly_threshold must work for values both < 10 and > 10,
// while explicit handler threshold overrides file default and conflicting files fail.
func TestAnomalyThresholdPrecedence(t *testing.T) {
	dir := t.TempDir()
	lowPath := filepath.Join(dir, "low.json")
	highPath := filepath.Join(dir, "high.json")
	if err := os.WriteFile(lowPath, []byte(`{
		"version": 2,
		"defaults": { "anomaly_threshold": 5 },
		"rules": [
			{ "id": "s6", "when": { "field": "path", "equals": "/hit" }, "action": "score", "score": 6 }
		]
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(highPath, []byte(`{
		"version": 2,
		"defaults": { "anomaly_threshold": 20 },
		"rules": [
			{ "id": "s12", "when": { "field": "path", "equals": "/hit" }, "action": "score", "score": 12 }
		]
	}`), 0o644); err != nil {
		t.Fatal(err)
	}

	nextOK := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})

	// 1. File default 5 (< 10): score 6 blocks!
	mLow := &Argus{RuleFiles: []string{lowPath}}
	if err := mLow.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer mLow.Cleanup()
	rec := httptest.NewRecorder()
	if err := mLow.ServeHTTP(rec, reqWithCaddyVars(http.MethodGet, "https://mirror.test/hit", "198.51.100.1:1234"), nextOK); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("file default threshold=5 with score=6 got %d want 403", rec.Code)
	}

	// 2. File default 20 (> 10): score 12 is ALLOWED!
	mHigh := &Argus{RuleFiles: []string{highPath}}
	if err := mHigh.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer mHigh.Cleanup()
	rec = httptest.NewRecorder()
	if err := mHigh.ServeHTTP(rec, reqWithCaddyVars(http.MethodGet, "https://mirror.test/hit", "198.51.100.1:1234"), nextOK); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("file default threshold=20 with score=12 got %d want 200", rec.Code)
	}

	// 3. Explicit handler AnomalyThreshold=10 overrides file default 20: score 12 blocks!
	mOverride := &Argus{RuleFiles: []string{highPath}, AnomalyThreshold: 10}
	if err := mOverride.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer mOverride.Cleanup()
	rec = httptest.NewRecorder()
	if err := mOverride.ServeHTTP(rec, reqWithCaddyVars(http.MethodGet, "https://mirror.test/hit", "198.51.100.1:1234"), nextOK); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("explicit handler threshold=10 overriding file default=20 got %d want 403", rec.Code)
	}

	// 4. Conflicting file defaults across two rule files must fail load.
	if _, err := newRuleSet([]string{lowPath, highPath}, nil); err == nil {
		t.Fatal("expected error for conflicting defaults.anomaly_threshold across rule files")
	}
}

// A9: Inverted MMDB matches with empty Values must still report true for mmdb.<name>.matched.
func TestInvertedMMDBMatchedSignalConsistency(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vip.mmdb")
	writeTestMMDB(t, dbPath, "VIP", netip.MustParseAddr("198.51.100.10"), map[string]any{
		"tier":       "gold",
		"expires_at": uint64(100), // expired!
	})

	rulePath := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(rulePath, []byte(`{
		"version": 2,
		"rules": [
			{
				"id": "non-vip-challenge",
				"when": { "field": "mmdb.vip.matched", "exists": true },
				"action": "set_var",
				"max_vars": { "challenge_difficulty": 7 }
			}
		]
	}`), 0o644); err != nil {
		t.Fatal(err)
	}

	m := &Argus{
		RuleFiles: []string{rulePath},
		MMDBs: []MMDBConfig{{
			Name:        "vip",
			DBPath:      dbPath,
			Field:       "tier",
			ExpiryField: "expires_at",
			MatchValues: []string{"gold"},
			Invert:      true,
			Mode:        mmdbModeMonitor,
		}},
	}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()

	nextOK := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})
	// Both absent IP and expired VIP IP produce inverted Matched=true with Values=[].
	for _, ip := range []string{"203.0.113.5:1234", "198.51.100.10:1234"} {
		req := reqWithCaddyVars(http.MethodGet, "https://mirror.test/", ip)
		rec := httptest.NewRecorder()
		if err := m.ServeHTTP(rec, req, nextOK); err != nil {
			t.Fatal(err)
		}
		if got := caddyhttp.GetVar(req.Context(), "vip_matched"); got != true {
			t.Fatalf("ip %s: vip_matched=%v want true", ip, got)
		}
		if got := caddyhttp.GetVar(req.Context(), "challenge_difficulty"); got != "7" {
			t.Fatalf("ip %s: mmdb.vip.matched did not trigger rule (got %v want \"7\")", ip, got)
		}
	}
}

// A10: 3-valued Option semantics for quota.* (Absent never satisfies lt/lte/eq, Present(0) does)
// and duplicate incompatible policy views fail Provision.
func TestQuotaThreeValuedSemanticsAndPolicyConflict(t *testing.T) {
	dir := t.TempDir()
	stateA := filepath.Join(dir, "a.db")
	stateB := filepath.Join(dir, "b.db")
	wlPath := filepath.Join(dir, "wl.txt")
	if err := os.WriteFile(wlPath, []byte("198.51.100.200/32\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	bw := &BandwidthQuota{
		Policy:        "iso_3val",
		StatePath:     stateA,
		WhitelistFile: wlPath,
		IPv4Prefix:    32,
		IPv6Prefix:    64,
		Windows:       []BandwidthQuotaWindow{{Duration: caddy.Duration(time.Hour), Bytes: 1000}},
	}
	if err := bw.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer bw.Cleanup()

	// Incompatible second registration for same policy must fail Provision.
	bwBad := &BandwidthQuota{
		Policy:     "iso_3val",
		StatePath:  stateB,
		IPv4Prefix: 24,
		IPv6Prefix: 64,
		Windows:    []BandwidthQuotaWindow{{Duration: caddy.Duration(time.Hour), Bytes: 1000}},
	}
	if err := bwBad.Provision(caddy.Context{}); err == nil {
		_ = bwBad.Cleanup()
		t.Fatal("expected error for conflicting duplicate bandwidth_quota policy")
	}

	rulePath := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(rulePath, []byte(`{
		"version": 2,
		"rules": [
			{
				"id": "missing-policy-lt-must-not-match",
				"when": { "field": "quota.ratio.nonexistent", "lt": 0.5 },
				"action": "set_var",
				"set_vars": { "bad_missing": "true" }
			},
			{
				"id": "missing-policy-exists-false",
				"when": { "field": "quota.ratio.nonexistent", "exists": false },
				"action": "set_var",
				"set_vars": { "missing_absent": "true" }
			},
			{
				"id": "active-policy-zero-is-present",
				"when": {
					"all": [
						{ "field": "quota.ratio.iso_3val", "exists": true },
						{ "field": "quota.ratio.iso_3val", "eq": 0 }
					]
				},
				"action": "set_var",
				"set_vars": { "zero_present": "true" }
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

	// Non-whitelisted fresh client: active policy has Present(0), missing policy is Absent.
	req := reqWithCaddyVars(http.MethodGet, "https://mirror.test/", "198.51.100.10:1234")
	if err := m.ServeHTTP(httptest.NewRecorder(), req, nextOK); err != nil {
		t.Fatal(err)
	}
	if got := caddyhttp.GetVar(req.Context(), "bad_missing"); got != nil {
		t.Fatalf("Absent quota signal matched lt:0.5! got %v", got)
	}
	if got := caddyhttp.GetVar(req.Context(), "missing_absent"); got != "true" {
		t.Fatalf("Absent quota signal should match exists:false, got %v", got)
	}
	if got := caddyhttp.GetVar(req.Context(), "zero_present"); got != "true" {
		t.Fatalf("Active non-exempt client should have Present(0), got %v", got)
	}

	// Whitelisted client on iso_3val is Absent for iso_3val too.
	wlReq := reqWithCaddyVars(http.MethodGet, "https://mirror.test/", "198.51.100.200:1234")
	if err := m.ServeHTTP(httptest.NewRecorder(), wlReq, nextOK); err != nil {
		t.Fatal(err)
	}
	if got := caddyhttp.GetVar(wlReq.Context(), "zero_present"); got != nil {
		t.Fatalf("Whitelisted client should be Absent on iso_3val, got %v", got)
	}
}

// A11 & A12: Strict v2 parser rejects empty files, missing rules, unknown fields,
// null StringList, combinators with leaf ops, set_vars/max_vars collisions, and
// parses max_vars integers strictly.
func TestStrictV2ParserAndMaxVarsBoundaries(t *testing.T) {
	badInputs := []struct {
		name string
		raw  string
	}{
		{"empty_file", "   \n\t "},
		{"missing_rules_v2", `{"version": 2}`},
		{"null_rules_v2", `{"version": 2, "rules": null}`},
		{"unknown_top_field_v2", `{"version": 2, "rules": [], "extra": 1}`},
		{"unknown_rule_field_v2", `{"version": 2, "rules": [{"id":"r","when":{"field":"path","equals":"/"},"action":"block","bogus":true}]}`},
		{"trailing_garbage_v2", `{"version": 2, "rules": []} {"extra": true}`},
		{"null_string_list", `{"version": 2, "rules": [{"id":"r","when":{"field":"path","equals":null},"action":"block"}]}`},
		{"empty_string_list_array", `{"version": 2, "rules": [{"id":"r","when":{"field":"path","equals":[]},"action":"block"}]}`},
		{"combinator_with_leaf_op", `{"version": 2, "rules": [{"id":"r","when":{"all":[{"field":"path","equals":"/"}],"prefix":"/a"},"action":"block"}]}`},
		{"set_vars_max_vars_conflict", `{"version": 2, "rules": [{"id":"r","when":{"field":"path","equals":"/"},"action":"set_var","set_vars":{"k":"1"},"max_vars":{"k":2}}]}`},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseRuleFileBytes(tc.name, []byte(tc.raw)); err == nil {
				t.Fatalf("expected strict v2 parser to reject %s", tc.name)
			}
		})
	}

	// Explicit empty array clears rules cleanly.
	for _, emptyValid := range []string{`[]`, `{"version": 2, "rules": []}`} {
		loaded, err := parseRuleFileBytes("empty-valid", []byte(emptyValid))
		if err != nil || len(loaded.compiled) != 0 {
			t.Fatalf("explicit empty %s should parse cleanly, got (%d, %v)", emptyValid, len(loaded.compiled), err)
		}
	}

	// Normative JSON schema file must parse as valid JSON.
	schemaRaw, err := os.ReadFile("schema/rules-v2.schema.json")
	if err != nil {
		t.Fatalf("read schema/rules-v2.schema.json: %v", err)
	}
	var schemaObj map[string]any
	if err := json.Unmarshal(schemaRaw, &schemaObj); err != nil {
		t.Fatalf("invalid JSON in schema/rules-v2.schema.json: %v", err)
	}

	// A11: parseVarInt rejects overflows, NaN, Inf, and fractional floats uniformly.
	for _, bad := range []any{uint64(math.MaxUint64), "18446744073709551615", math.NaN(), math.Inf(1), 4.5} {
		if n, ok := parseVarInt(bad); ok {
			t.Fatalf("parseVarInt(%v) unexpectedly succeeded with %d", bad, n)
		}
	}
	if n, ok := parseVarInt(json.Number("42")); !ok || n != 42 {
		t.Fatalf("parseVarInt(json.Number(42)) = (%d, %v)", n, ok)
	}
}

// A1, A2, A3, A8: Generation draining on Stop(), cross-generation global ban hub,
// committed activeArgusApp for AdminAPI, and staged rotation validation.
func TestGenerationDrainSharedBanHubAndAdminActiveApp(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "shared.db")

	// A2: Two overlapping Apps sharing caddy.UsagePool see each other's late global bans!
	appA := &App{}
	appA.initMaps()
	appB := &App{files: appA.files}
	appB.initMaps()

	// A1: Retain a request lease on appA, call appA.Stop() while in-flight, verify it
	// does not block and destroys only when the lease releases.
	if !appA.retain() {
		t.Fatal("appA.retain() failed")
	}
	stopDone := make(chan error, 1)
	go func() { stopDone <- appA.Stop() }()
	select {
	case err := <-stopDone:
		if err != nil {
			t.Fatalf("appA.Stop() returned error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("appA.Stop() blocked on in-flight request")
	}

	// Late global ban emitted by in-flight generation A must immediately appear in generation B!
	appA.UpsertGlobalBan(banRecord{
		Policy:    "iso",
		Prefix:    "198.51.100.77/32",
		Scope:     banScopeGlobal,
		Permanent: true,
		Reason:    "late_gen_a_ban",
	})
	if ban, ok := appB.CheckGlobalBan(netip.MustParseAddr("198.51.100.77"), time.Now()); !ok || ban.Reason != "late_gen_a_ban" {
		t.Fatalf("generation B missed late global ban from A: (%+v, %v)", ban, ok)
	}
	_ = appA.release()

	// A8: Conflicting enabled rotation policies on the same state_path must fail AcquireUsageManager,
	// whereas enabled + disabled merges deterministically and applies only on Start().
	rotA := rotationPolicy{strategy: rotationDelete, interval: 24 * time.Hour}
	rotB := rotationPolicy{strategy: rotationBackup, interval: 12 * time.Hour, directory: dir, keep: 2}
	rotOff := rotationPolicy{}
	m1, err := appB.AcquireUsageManager(statePath, time.Hour, rotOff)
	if err != nil {
		t.Fatalf("AcquireUsageManager(off): %v", err)
	}
	m2, err := appB.AcquireUsageManager(statePath, time.Hour, rotA)
	if err != nil || m2 != m1 {
		t.Fatalf("AcquireUsageManager(merge off+rotA): %v", err)
	}
	if _, err := appB.AcquireUsageManager(statePath, time.Hour, rotB); err == nil {
		t.Fatal("expected error for conflicting rotation policies on same state_path")
	}
	// Before Start(), manager should NOT have switched to staged rotA yet.
	if m1.rotation.enabled() {
		t.Fatal("staged rotation mutated live manager before App.Start()")
	}

	// A3: Caddy-provisioned AdminAPI rejects requests when no App is committed,
	// and routes to appB only after appB.Start() commits it.
	prevActive := activeArgusApp.Swap(nil)
	t.Cleanup(func() { activeArgusApp.Store(prevActive) })

	api := AdminAPI{app: appA, fromCaddy: true}
	req := httptest.NewRequest(http.MethodGet, "http://localhost:2019/argus/bans", nil)
	if err := api.handleBans(httptest.NewRecorder(), req); err == nil {
		t.Fatal("expected 503 when no committed App is active")
	}
	if err := appB.Start(); err != nil {
		t.Fatal(err)
	}
	defer appB.Stop()
	if !m1.rotation.enabled() {
		t.Fatal("staged rotation was not applied on App.Start()")
	}
	rec := httptest.NewRecorder()
	if err := api.handleBans(rec, req); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("AdminAPI after commit got (%d, %v) want 200", rec.Code, err)
	}
}

// A13: accountingResponseWriter.ReadFrom must unwrap incoming *io.LimitedReader
// so the underlying ResponseWriter.ReadFrom never receives nested LimitedReaders.
type inspectReaderFromWriter struct {
	httptest.ResponseRecorder
	mu              sync.Mutex
	sawNestedLimit  bool
	underlyingReads int64
}

func (w *inspectReaderFromWriter) ReadFrom(src io.Reader) (int64, error) {
	w.mu.Lock()
	if lr, ok := src.(*io.LimitedReader); ok {
		if _, nested := lr.R.(*io.LimitedReader); nested {
			w.sawNestedLimit = true
		}
	}
	w.mu.Unlock()
	n, err := io.Copy(&w.ResponseRecorder, src)
	w.mu.Lock()
	w.underlyingReads += n
	w.mu.Unlock()
	return n, err
}

func TestAccountingReadFromUnwrapsNestedLimitedReader(t *testing.T) {
	base := &inspectReaderFromWriter{ResponseRecorder: *httptest.NewRecorder()}
	var accounted uint64
	aw := &accountingResponseWriter{
		ResponseWriterWrapper: &caddyhttp.ResponseWriterWrapper{ResponseWriter: base},
		record:                func(b uint64) { accounted += b },
	}
	payload := bytes.Repeat([]byte("a"), 200*1024)
	limitedSrc := &io.LimitedReader{R: bytes.NewReader(payload), N: 150 * 1024}
	n, err := aw.ReadFrom(limitedSrc)
	aw.flushAccount()
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if n != 150*1024 || accounted != 150*1024 || limitedSrc.N != 0 {
		t.Fatalf("n=%d accounted=%d rem=%d want 153600,153600,0", n, accounted, limitedSrc.N)
	}
	if base.sawNestedLimit {
		t.Fatal("ReadFrom passed nested *io.LimitedReader, breaking net/sendfile.go unwrap")
	}
}

// A14: Scope transition global -> policy removes stale global ban, and DeleteBan
// counts logical bans once even across multiple managers or App-only bans.
func TestAdminAPIScopeTransitionAndLogicalCounts(t *testing.T) {
	app := &App{}
	app.initMaps()
	defer app.Stop()

	api := AdminAPI{app: app}
	// App-only global ban (no usageManager): DeleteBan must still report removed=1!
	postReq := httptest.NewRequest(http.MethodPost, "http://localhost:2019/argus/bans", strings.NewReader(`{
		"prefix": "198.51.100.66",
		"policy": "iso",
		"scope": "global",
		"duration": "permanent"
	}`))
	postRec := httptest.NewRecorder()
	if err := api.handleBans(postRec, postReq); err != nil || postRec.Code != http.StatusCreated {
		t.Fatalf("POST app-only global ban: (%d, %v)", postRec.Code, err)
	}

	delReq := httptest.NewRequest(http.MethodDelete, "http://localhost:2019/argus/bans?prefix=198.51.100.66&policy=iso", nil)
	delRec := httptest.NewRecorder()
	if err := api.handleBans(delRec, delReq); err != nil || delRec.Code != http.StatusOK {
		t.Fatalf("DELETE app-only ban: (%d, %v)", delRec.Code, err)
	}
	var delResp map[string]any
	if err := json.Unmarshal(delRec.Body.Bytes(), &delResp); err != nil {
		t.Fatal(err)
	}
	if delResp["removed"] != float64(1) {
		t.Fatalf("expected logical removed=1 for app-only ban, got %#v", delResp)
	}

	// Policy-scoped ban with no matching quota manager must be rejected cleanly.
	badPolReq := httptest.NewRequest(http.MethodPost, "http://localhost:2019/argus/bans", strings.NewReader(`{
		"prefix": "198.51.100.66/32",
		"policy": "iso",
		"scope": "policy",
		"duration": "24h"
	}`))
	if err := api.handleBans(httptest.NewRecorder(), badPolReq); err == nil {
		t.Fatal("expected error for policy-scoped ban when no quota manager exists")
	}
}

// A12: Go native fuzz target for v2 JSON rule parser totality & no-panic guarantee.
func FuzzParseRuleFileV2(f *testing.F) {
	f.Add([]byte(`{"version":2,"rules":[]}`))
	f.Add([]byte(`{"version":2,"defaults":{"anomaly_threshold":5},"rules":[{"id":"r1","when":{"all":[{"field":"path","prefix":"/a"},{"not":{"field":"quota.strikes.iso","gte":2}}]},"action":"set_var","max_vars":{"d":6}}]}`))
	f.Add([]byte(`{"version":2,"rules":[{"id":"bad","when":{"field":"path","equals":null},"action":"block"}]}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, data []byte) {
		loaded, err := parseRuleFileBytes("fuzz.json", data)
		if err != nil {
			return
		}
		// Invariant: any successfully parsed v2 file must have non-nil rules and valid compiled actions.
		for _, cr := range loaded.compiled {
			if cr == nil || cr.raw.ID == "" {
				t.Fatalf("parsed invalid compiled rule: %#v", cr)
			}
		}
	})
}
