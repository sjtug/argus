package argus

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
)

func TestUnmarshalStrikeBanCaddyfile(t *testing.T) {
	dispenser := caddyfile.NewTestDispenser(`
bandwidth_quota {
	policy iso
	state_path /tmp/quota.db
	whitelist_file /tmp/whitelist.txt
	ipv4_prefix 32
	ipv6_prefix 64
	window 24h 15GiB
	strike_ban {
		threshold 2
		cooldown 24h
		window 30d
		ban_duration permanent
		scope global
		status_code 403
		min_window 24h
	}
}
`)
	h := new(BandwidthQuota)
	if err := h.UnmarshalCaddyfile(dispenser); err != nil {
		t.Fatal(err)
	}
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	if h.Policy != "iso" || h.IPv4Prefix != 32 || h.IPv6Prefix != 64 {
		t.Fatalf("unexpected handler config: %#v", h)
	}
	if h.StrikeBan == nil || h.StrikeBan.Threshold != 2 || h.StrikeBan.Scope != banScopeGlobal {
		t.Fatalf("unexpected strike_ban config: %#v", h.StrikeBan)
	}
	sp, err := h.StrikeBan.resolve([]quotaWindow{{duration: 24 * time.Hour, limit: 15 * humanGiB, label: "24h0m0s"}})
	if err != nil {
		t.Fatal(err)
	}
	if !sp.enabled || !sp.permanent || sp.cooldown != 24*time.Hour || sp.strikeWindow != 30*24*time.Hour || sp.minWindow != 24*time.Hour {
		t.Fatalf("unexpected resolved strike policy: %#v", sp)
	}
}

type syncClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *syncClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *syncClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
	return c.t
}

func TestStrikeBanSecondBreachPermanentAndGlobalSync(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "quota.db")
	clock := &syncClock{t: time.Unix(1_700_000_000, 0)}

	app := &App{logger: zap.NewNop()}
	app.initMaps()

	manager := buildUsageManager(dbPath, minimumRetention, rotationPolicy{}, zap.NewNop())
	manager.now = clock.Now
	manager.lastNow = clock.Now().Unix()
	if err := manager.open(); err != nil {
		t.Fatal(err)
	}
	manager.start()
	manager.waitLoaded(time.Second)
	closed := false
	defer func() {
		if !closed {
			manager.close()
		}
	}()
	app.RegisterManager(dbPath, manager)

	sp, err := (&StrikeBanConfig{
		Threshold:   2,
		Cooldown:    caddy.Duration(24 * time.Hour),
		Window:      caddy.Duration(30 * 24 * time.Hour),
		BanDuration: "permanent",
		Scope:       banScopeGlobal,
		StatusCode:  http.StatusForbidden,
	}).resolve([]quotaWindow{{duration: 24 * time.Hour, limit: 100, label: "24h0m0s"}})
	if err != nil {
		t.Fatal(err)
	}

	isoHandler := &BandwidthQuota{
		app:           app,
		policyName:    "iso",
		IPv4Prefix:    32,
		IPv6Prefix:    64,
		manager:       manager,
		windows:       []quotaWindow{{duration: 24 * time.Hour, limit: 100, label: "24h0m0s"}},
		strikePolicy:  sp,
		logger:        zap.NewNop(),
		decisions:     &decisionLogger{logger: zap.NewNop()},
		lastBlockLogs: make(map[string]time.Time),
		metrics: quotaMetrics{
			countedBytes: prometheus.NewCounter(prometheus.CounterOpts{Name: "t_cb"}),
			blocked:      prometheus.NewCounter(prometheus.CounterOpts{Name: "t_bl"}),
		},
	}

	doGet := func(remoteAddr string, payload string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://mirror.test/ubuntu-releases/24.04/ubuntu.iso", nil)
		req.RemoteAddr = remoteAddr
		req.Header.Set("User-Agent", "curl/7.86.0")
		err := isoHandler.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
			_, werr := io.WriteString(w, payload)
			return werr
		}))
		if err != nil {
			t.Fatalf("ServeHTTP error: %v", err)
		}
		return rec
	}

	// Day 1: IP exhausts its 24h limit (100 bytes) in one request.
	if rec := doGet("115.239.235.62:1111", string(make([]byte, 100))); rec.Code != http.StatusOK {
		t.Fatalf("day1 initial request status=%d, want 200", rec.Code)
	}
	// Next request hits Strike #1 -> 429 Too Many Requests (not banned yet).
	if rec := doGet("115.239.235.62:1112", "x"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("day1 strike 1 status=%d, want 429", rec.Code)
	}
	// Retry 2 hours later (inside 24h cooldown) must NOT advance to Strike #2!
	clock.Advance(2 * time.Hour)
	if rec := doGet("115.239.235.62:1113", "x"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("day1 retry inside cooldown status=%d, want 429", rec.Code)
	}
	// Different /32 in the SAME /24 must remain completely unaffected!
	if rec := doGet("115.239.235.99:2222", "ok"); rec.Code != http.StatusOK {
		t.Fatalf("sibling /32 status=%d, want 200", rec.Code)
	}

	// Day 2 (25h after Day 1 start): 24h window rolls over; IP hits limit a 2nd time.
	clock.Advance(23 * time.Hour)
	if rec := doGet("115.239.235.62:1114", string(make([]byte, 100))); rec.Code != http.StatusOK {
		t.Fatalf("day2 fresh window request status=%d, want 200", rec.Code)
	}
	// Next request triggers Strike #2 -> IMMEDIATE 403 Permanent Ban!
	if rec := doGet("115.239.235.62:1115", "x"); rec.Code != http.StatusForbidden {
		t.Fatalf("day2 strike 2 status=%d, want 403 permanent ban", rec.Code)
	}

	// Global ban must be immediately visible in the shared Argus handler on any route.
	argusHandler := &Argus{
		app:               app,
		logger:            zap.NewNop(),
		decisions:         &decisionLogger{logger: zap.NewNop()},
		enforceGlobalBans: true,
		now:               clock.Now,
	}
	argusRec := httptest.NewRecorder()
	argusReq := httptest.NewRequest(http.MethodGet, "https://mirror.test/debian/dists/bookworm/Release", nil)
	argusReq.RemoteAddr = "115.239.235.62:3333"
	if err := argusHandler.ServeHTTP(argusRec, argusReq, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		t.Fatal("globally banned IP reached downstream handler via Argus")
		return nil
	})); err != nil {
		t.Fatal(err)
	}
	if argusRec.Code != http.StatusForbidden {
		t.Fatalf("Argus global ban status=%d, want 403", argusRec.Code)
	}

	// Advance 400 days: permanent ban MUST still be enforced!
	now := clock.Advance(400 * 24 * time.Hour)
	if rec := doGet("115.239.235.62:1116", "x"); rec.Code != http.StatusForbidden {
		t.Fatalf("permanent ban after 400d status=%d, want 403", rec.Code)
	}

	// Verify ban survives database rotation compaction AND full restart.
	manager.rotateAt(now)
	manager.close()
	closed = true

	reopened := buildUsageManager(dbPath, minimumRetention, rotationPolicy{}, zap.NewNop())
	reopened.now = clock.Now
	reopened.lastNow = clock.Now().Unix()
	if err := reopened.open(); err != nil {
		t.Fatal(err)
	}
	// Note: checkBan BEFORE start() / async usage load completes!
	ban, active := reopened.checkBan("iso", "115.239.235.62/32")
	if !active || !ban.Permanent || ban.Scope != banScopeGlobal || ban.Strikes != 2 {
		t.Fatalf("persisted ban after rotation+restart = (%#v, %v)", ban, active)
	}
	reopened.start()
	reopened.close()
}

func TestStrikeBanDecayingTTLAndIPv6Slash64AndMinWindow(t *testing.T) {
	clock := &syncClock{t: time.Unix(1_700_100_000, 0)}
	manager := buildUsageManager("", minimumRetention, rotationPolicy{}, zap.NewNop())
	manager.now = clock.Now
	manager.lastNow = clock.Now().Unix()

	// Two windows: 1h (50B) and 24h (100B), with min_window = 24h so 1h bursts do NOT strike!
	windows := []quotaWindow{
		{duration: time.Hour, limit: 50, label: "1h0m0s"},
		{duration: 24 * time.Hour, limit: 100, label: "24h0m0s"},
	}
	sp, err := (&StrikeBanConfig{
		Threshold:   2,
		Cooldown:    caddy.Duration(24 * time.Hour),
		Window:      caddy.Duration(14 * 24 * time.Hour),
		BanDuration: "30d",
		Scope:       banScopePolicy,
		MinWindow:   caddy.Duration(24 * time.Hour),
	}).resolve(windows)
	if err != nil {
		t.Fatal(err)
	}

	h := &BandwidthQuota{
		policyName:    "iso",
		IPv4Prefix:    32,
		IPv6Prefix:    64,
		manager:       manager,
		windows:       windows,
		strikePolicy:  sp,
		logger:        zap.NewNop(),
		decisions:     &decisionLogger{logger: zap.NewNop()},
		lastBlockLogs: make(map[string]time.Time),
		metrics: quotaMetrics{
			countedBytes: prometheus.NewCounter(prometheus.CounterOpts{Name: "t2_cb"}),
			blocked:      prometheus.NewCounter(prometheus.CounterOpts{Name: "t2_bl"}),
		},
	}

	call := func(remote string, n int) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://mirror.test/archlinux/iso/latest/archlinux.iso", nil)
		req.RemoteAddr = remote
		_ = h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
			_, err := w.Write(make([]byte, n))
			return err
		}))
		return rec.Code
	}

	// Hit 1h window (60 bytes < 100B 24h limit) -> 429, MUST NOT count as a 24h strike.
	if code := call("[2001:db8:cafe:1234::1]:1000", 60); code != http.StatusOK {
		t.Fatalf("got %d want 200", code)
	}
	if code := call("[2001:db8:cafe:1234::2]:1000", 1); code != http.StatusTooManyRequests {
		t.Fatalf("got %d want 429 (1h window)", code)
	}
	if len(manager.strikes) != 0 {
		t.Fatalf("1h breach unexpectedly recorded strike: %#v", manager.strikes)
	}

	// Advance 2h (1h window clears), pull another 50B -> 24h total = 110B >= 100B -> Strike #1!
	clock.Advance(2 * time.Hour)
	if code := call("[2001:db8:cafe:1234::3]:1000", 50); code != http.StatusOK {
		t.Fatalf("got %d want 200", code)
	}
	if code := call("[2001:db8:cafe:1234::4]:1000", 1); code != http.StatusTooManyRequests {
		t.Fatalf("got %d want 429 (strike #1)", code)
	}
	// Advance 25h (24h window clears + cooldown elapsed), pull 100B from a DIFFERENT address in same /64 -> Strike #2 -> 403 ban!
	clock.Advance(25 * time.Hour)
	if code := call("[2001:db8:cafe:1234::dead]:1000", 100); code != http.StatusOK {
		t.Fatalf("got %d want 200", code)
	}
	if code := call("[2001:db8:cafe:1234::beef]:1000", 1); code != http.StatusForbidden {
		t.Fatalf("got %d want 403 (strike #2 ban across /64)", code)
	}

	// After 29 days: still banned.
	clock.Advance(29 * 24 * time.Hour)
	if code := call("[2001:db8:cafe:1234::9999]:1000", 1); code != http.StatusForbidden {
		t.Fatalf("got %d want 403 before 30d expiry", code)
	}
	// After 31 days: decaying TTL ban expires cleanly -> 200 OK again!
	clock.Advance(2 * 24 * time.Hour)
	if code := call("[2001:db8:cafe:1234::9999]:1000", 1); code != http.StatusOK {
		t.Fatalf("got %d want 200 after 30d TTL expiry", code)
	}
}

func TestHotReloadWhitelistUnbansClientImmediately(t *testing.T) {
	dir := t.TempDir()
	wlPath := filepath.Join(dir, "whitelist.txt")
	if err := os.WriteFile(wlPath, []byte("# initial empty\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	clock := time.Unix(1_700_200_000, 0)
	manager := buildUsageManager("", minimumRetention, rotationPolicy{}, zap.NewNop())
	manager.now = func() time.Time { return clock }
	manager.upsertBan(banRecord{
		Prefix:    "198.51.100.7/32",
		Policy:    "iso",
		Scope:     banScopePolicy,
		BannedAt:  clock.Unix(),
		Permanent: true,
		Strikes:   2,
		Reason:    "quota_repeat_offender",
	})

	wl, err := newIPSet("wl", wlPath, nil, true, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer wl.Close()

	h := &BandwidthQuota{
		policyName:    "iso",
		IPv4Prefix:    32,
		IPv6Prefix:    64,
		manager:       manager,
		whitelist:     wl,
		logger:        zap.NewNop(),
		decisions:     &decisionLogger{logger: zap.NewNop()},
		lastBlockLogs: make(map[string]time.Time),
		metrics: quotaMetrics{
			countedBytes: prometheus.NewCounter(prometheus.CounterOpts{Name: "t3_cb"}),
			blocked:      prometheus.NewCounter(prometheus.CounterOpts{Name: "t3_bl"}),
		},
	}

	req := httptest.NewRequest(http.MethodGet, "https://mirror.test/ubuntu-releases/file.iso", nil)
	req.RemoteAddr = "198.51.100.7:4444"
	rec := httptest.NewRecorder()
	_ = h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	}))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 before whitelist hot-reload, got %d", rec.Code)
	}

	// Atomically replace whitelist_file adding 198.51.100.7/32.
	tmp := wlPath + ".tmp"
	if err := os.WriteFile(tmp, []byte("198.51.100.7/32\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, wlPath); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rec = httptest.NewRecorder()
		_ = h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
			w.WriteHeader(http.StatusOK)
			return nil
		}))
		if rec.Code == http.StatusOK {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("whitelisted IP remained blocked after atomic hot-reload (last status=%d)", rec.Code)
}

func TestMultiPolicyIsolationInSharedDatabase(t *testing.T) {
	clock := time.Unix(1_700_300_000, 0)
	manager := buildUsageManager("", minimumRetention, rotationPolicy{}, zap.NewNop())
	manager.now = func() time.Time { return clock }

	// Policy "iso" tracks 203.0.113.5/32; policy "default" tracks 203.0.113.0/24.
	manager.record(policyUsagePrefix("iso", "203.0.113.5/32"), 500)
	if v := manager.check(policyUsagePrefix("iso", "203.0.113.5/32"), []quotaWindow{{duration: time.Hour, limit: 400, label: "1h"}}); len(v) != 1 {
		t.Fatalf("iso policy should be violated: %#v", v)
	}
	if v := manager.check(policyUsagePrefix("default", "203.0.113.0/24"), []quotaWindow{{duration: time.Hour, limit: 400, label: "1h"}}); len(v) != 0 {
		t.Fatalf("default policy unexpectedly affected by iso usage: %#v", v)
	}
}
