package argus

import (
	"bytes"
	"context"
	"encoding/binary"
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
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

func TestModuleRegistrations(t *testing.T) {
	for _, id := range []string{
		"argus",
		"admin.api.argus",
		"http.handlers.argus",
		"http.handlers.bandwidth_quota",
	} {
		if _, err := caddy.GetModule(id); err != nil {
			t.Fatalf("expected Caddy module %q to be registered: %v", id, err)
		}
	}
}

func TestArgusUnmarshalCaddyfile(t *testing.T) {
	d := caddyfile.NewTestDispenser(`
argus {
	rule_file /etc/caddy/argus/crawler-policy.json
	rule_file /etc/caddy/argus/extra.json
	ip_blacklist_file /etc/caddy/argus/blacklist/crawler-ip-blacklist.txt
	ip_whitelist_file /etc/caddy/argus/blacklist/bandwidth-quota-whitelist.txt
	whitelist_ip private_ranges 203.0.113.10
	dns_blacklist_file /etc/caddy/argus/blacklist/dns-blacklist.txt
	mmdb bandream {
		db_path /etc/caddy/ban-dream/report.mmdb
		database_type BanDream
		field reasons_str
		expiry_field expires_at
		delimiter :
		mode monitor
		match_prefix mirrorz.pcdn mirrorz.scanner
		status_code 403
	}
	mmdb country {
		db_path /etc/caddy/mmdb/GeoLite2-Country.mmdb
		field country.iso_code
		mode enforce
		match_value CN
		invert true
		var_prefix geo
	}
	anomaly_threshold 10
	use_dynamic_bans true
	log_severity info
	log_json
	log_path /var/log/caddy/argus/argus.log
	log_roll {
		size_mb 100
		keep 10
		keep_days 14
		compression gzip
	}
	redact_sensitive_data
}
`)
	m := new(Argus)
	if err := m.UnmarshalCaddyfile(d); err != nil {
		t.Fatal(err)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(m.RuleFiles) != 2 || len(m.MMDBs) != 2 || m.MMDBs[0].Name != "bandream" || m.MMDBs[0].Mode != "monitor" || m.MMDBs[0].ExpiryField != "expires_at" || len(m.MMDBs[0].MatchPrefixes) != 2 {
		t.Fatalf("unexpected Argus config: %#v", m)
	}
	if m.MMDBs[1].Name != "country" || m.MMDBs[1].Field != "country.iso_code" || !m.MMDBs[1].Invert || m.MMDBs[1].VarPrefix != "geo" {
		t.Fatalf("unexpected second MMDB config: %#v", m.MMDBs[1])
	}
	if m.LogRoll.SizeMB != 100 || m.LogRoll.Keep != 10 || m.LogRoll.KeepDays != 14 || m.LogRoll.Compress != "gzip" {
		t.Fatalf("unexpected LogRoll config: %#v", m.LogRoll)
	}
}

func TestArgusZeroResponseWriterWrappingAndDecisionOnlyLogging(t *testing.T) {
	dir := t.TempDir()
	rulePath := filepath.Join(dir, "rules.json")
	logPath := filepath.Join(dir, "argus.log")
	if err := os.WriteFile(rulePath, []byte(`[
		{"id":"block-bwfill","pattern":"(?i)^bwfill","targets":["USER_AGENT"],"mode":"block","priority":200,"score":10}
	]`), 0o644); err != nil {
		t.Fatal(err)
	}

	m := &Argus{
		RuleFiles:           []string{rulePath},
		LogPath:             logPath,
		LogSeverity:         "info",
		LogJSON:             true,
		LogRoll:             LogRollConfig{Disabled: true},
		RedactSensitiveData: true,
	}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()

	// 1. Allowed request: ResponseWriter must be passed through untouched (preserving sendfile)
	//    and zero log lines should be written.
	origW := httptest.NewRecorder()
	var seenW http.ResponseWriter
	req := httptest.NewRequest(http.MethodGet, "https://mirror.test/ubuntu/dists/noble/InRelease", nil)
	req.RemoteAddr = "198.51.100.10:12345"
	req.Header.Set("User-Agent", "Debian APT-HTTP/1.3 (2.8.4)")
	if err := m.ServeHTTP(origW, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		seenW = w
		w.WriteHeader(http.StatusOK)
		return nil
	})); err != nil {
		t.Fatal(err)
	}
	if seenW != origW {
		t.Fatal("Argus wrapped http.ResponseWriter on allowed request, breaking sendfile(2)")
	}
	if origW.Code != http.StatusOK {
		t.Fatalf("allowed status=%d want 200", origW.Code)
	}
	rawLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(bytes.TrimSpace(rawLog)) != 0 {
		t.Fatalf("allowed request unexpectedly logged: %s", string(rawLog))
	}

	// 2. Blocked request: emits exactly one canonical JSON decision log with redacted query secret.
	blockedW := httptest.NewRecorder()
	blockedReq := httptest.NewRequest(http.MethodGet, "https://mirror.test/ubuntu-releases/24.04/ubuntu.iso?token=supersecret&ok=1", nil)
	blockedReq.RemoteAddr = "198.51.100.11:54321"
	blockedReq.Header.Set("User-Agent", "bwfill/1.0.0 (+ops)")
	if err := m.ServeHTTP(blockedW, blockedReq, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		t.Fatal("blocked request reached next handler")
		return nil
	})); err != nil {
		t.Fatal(err)
	}
	if blockedW.Code != http.StatusForbidden {
		t.Fatalf("blocked status=%d want 403", blockedW.Code)
	}

	rawLog, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 decision log line, got %d: %s", len(lines), string(rawLog))
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("invalid JSON log line: %v", err)
	}
	if entry["component"] != "argus" || entry["action"] != "block" || entry["rule_id"] != "block-bwfill" || entry["client_ip"] != "198.51.100.11" {
		t.Fatalf("unexpected log fields: %#v", entry)
	}
	uri, _ := entry["uri"].(string)
	if strings.Contains(uri, "supersecret") || !strings.Contains(uri, "token=REDACTED") {
		t.Fatalf("query secret was not redacted: %q", uri)
	}
}

type recordedLogFields map[string]zap.Field

func (fields recordedLogFields) Set(field zap.Field) { fields[field.Key] = field }

func TestArgusWhitelistAccessLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	writeConfig(t, path, `[{"id":"blocked","path_prefix":"/blocked"}]`)
	m := &Argus{IPWhitelist: []string{"192.0.2.0/24", "2001:db8::/48"}, RuleFiles: []string{path}}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusNoContent)
		return nil
	})
	for _, tc := range []struct {
		name, peer     string
		enforce, match bool
		status         int
	}{
		{"bypass", "192.0.2.10:1234", false, true, http.StatusNoContent},
		{"enforce", "[2001:db8::1]:1234", true, true, http.StatusForbidden},
		{"unlisted", "198.51.100.10:1234", false, false, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m.EnforceRulesForWhitelist = tc.enforce
			r := reqWithCaddyVars(http.MethodGet, "https://mirror.test/blocked", tc.peer)
			r.Header.Set("X-Forwarded-For", "192.0.2.10")
			r.Header.Set("Whitelisted", "true")
			fields := recordedLogFields{}
			r = r.WithContext(context.WithValue(r.Context(), caddyhttp.ExtraLogFieldsCtxKey, fields))
			w := httptest.NewRecorder()
			if err := m.ServeHTTP(w, r, next); err != nil {
				t.Fatal(err)
			}
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d", w.Code, tc.status)
			}
			field, ok := fields["whitelisted"]
			if ok != tc.match || (ok && !field.Equals(zap.Bool("whitelisted", true))) {
				t.Fatalf("access log fields = %v, want whitelisted present and true: %t", fields, tc.match)
			}
		})
	}
}

func TestArgusIPListsPrecedenceXFFNonBypassAndJSONHotReload(t *testing.T) {
	dir := t.TempDir()
	blPath := filepath.Join(dir, "ip-bl.txt")
	wlPath := filepath.Join(dir, "ip-wl.txt")
	dnsPath := filepath.Join(dir, "dns-bl.txt")
	rulePath := filepath.Join(dir, "rules.json")

	if err := os.WriteFile(blPath, []byte("# comment\n203.0.113.0/24\n2001:db8:bad::/48\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wlPath, []byte("203.0.113.10/32 # exempt mirror\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dnsPath, []byte("evil.example.org\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulePath, []byte(`{
  "rules": [
    {
      "id": "monitor-iso-curl",
      "mode": "monitor",
      "path_prefix": "/ubuntu-releases/",
      "targets": ["USER_AGENT"],
      "pattern": "^curl/",
      "priority": 100
    },
    {
      "id": "block-custom-hdr",
      "mode": "block",
      "targets": ["HEADER:X-Abuse"],
      "contains": "yes",
      "priority": 200
    }
  ]
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	m := &Argus{
		RuleFiles:        []string{rulePath},
		IPBlacklistFile:  blPath,
		IPWhitelistFile:  wlPath,
		DNSBlacklistFile: dnsPath,
	}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()

	call := func(remote, host, path, ua string, hdr map[string]string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://"+host+path, nil)
		req.Host = host
		req.RemoteAddr = remote
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		_ = m.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
			w.WriteHeader(http.StatusOK)
			return nil
		}))
		return rec.Code
	}

	// Blacklisted IP blocked even if it spoofs X-Forwarded-For to whitelisted IP!
	if code := call("203.0.113.50:1111", "mirror.test", "/", "", map[string]string{"X-Forwarded-For": "203.0.113.10"}); code != http.StatusForbidden {
		t.Fatalf("blacklisted IP with spoofed XFF got %d want 403", code)
	}
	// IPv6 blacklisted prefix blocked.
	if code := call("[2001:db8:bad::42]:1111", "mirror.test", "/", "", nil); code != http.StatusForbidden {
		t.Fatalf("blacklisted IPv6 got %d want 403", code)
	}
	// Whitelisted peer IP exempt from blacklist & DNS blacklist.
	if code := call("203.0.113.10:1111", "evil.example.org:443", "/", "", nil); code != http.StatusOK {
		t.Fatalf("whitelisted peer IP got %d want 200", code)
	}
	// Non-whitelisted IP hitting normalized DNS blacklist host (with port + trailing dot) blocked.
	if code := call("198.51.100.5:1111", "EVIL.EXAMPLE.ORG.:8443", "/", "", nil); code != http.StatusForbidden {
		t.Fatalf("DNS blacklisted host got %d want 403", code)
	}
	// JSON monitor rule allows request; JSON header block rule blocks.
	if code := call("198.51.100.5:1111", "mirror.test", "/ubuntu-releases/24.04/a.iso", "curl/8.5.0", nil); code != http.StatusOK {
		t.Fatalf("monitor rule got %d want 200", code)
	}
	if code := call("198.51.100.5:1111", "mirror.test", "/anything", "Mozilla/5.0", map[string]string{"X-Abuse": "yes"}); code != http.StatusForbidden {
		t.Fatalf("header block rule got %d want 403", code)
	}

	// Hot-reload IP blacklist via atomic rename adding 198.51.100.5.
	tmp := blPath + ".new"
	if err := os.WriteFile(tmp, []byte("203.0.113.0/24\n198.51.100.5/32\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, blPath); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if call("198.51.100.5:1111", "mirror.test", "/", "", nil) == http.StatusForbidden {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("IP blacklist did not hot-reload within 2s")
}

func TestGeneralMMDBLookupMonitorEnforceInvertAndHotReload(t *testing.T) {
	dir := t.TempDir()

	// 1. Delimited string field (e.g. BanDream `reasons_str`) with database_type check + monitor/enforce + hot-reload.
	dbPath := filepath.Join(dir, "report.mmdb")
	writeTestMMDB(t, dbPath, "BanDream", netip.MustParseAddr("198.51.100.99"), map[string]any{
		"reasons_str": "mirrorz.pcdn:mirrorz.scanner",
	})

	// Monitor mode: allows request and sets `<var_prefix>_matched`, `<var_prefix>_values`, `<var_prefix>_action`.
	m := &Argus{
		MMDBs: []MMDBConfig{{
			Name:         "bandream",
			DBPath:       dbPath,
			DatabaseType: "BanDream",
			Field:        "reasons_str",
			Delimiter:    ":",
			Mode:         mmdbModeMonitor,
		}},
	}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()

	ctx := context.WithValue(context.Background(), caddyhttp.VarsCtxKey, map[string]any{})
	req := httptest.NewRequest(http.MethodGet, "https://mirror.test/ubuntu/", nil).WithContext(ctx)
	req.RemoteAddr = "198.51.100.99:9999"
	rec := httptest.NewRecorder()
	if err := m.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		if got := caddyhttp.GetVar(r.Context(), "bandream_values"); got != "mirrorz.pcdn:mirrorz.scanner" {
			t.Fatalf("bandream_values var = %v", got)
		}
		if got := caddyhttp.GetVar(r.Context(), "bandream_action"); got != "monitor" {
			t.Fatalf("bandream_action var = %v", got)
		}
		w.WriteHeader(http.StatusOK)
		return nil
	})); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("monitor mode status=%d want 200", rec.Code)
	}

	// Enforce mode with match_prefix + ignore_prefix filtering.
	m2 := &Argus{
		MMDBs: []MMDBConfig{{
			Name:           "bandream",
			DBPath:         dbPath,
			DatabaseType:   "BanDream",
			Field:          "reasons_str",
			Delimiter:      ":",
			Mode:           mmdbModeEnforce,
			MatchPrefixes:  []string{"mirrorz.pcdn"},
			IgnorePrefixes: []string{"mirrorz.scanner"},
			StatusCode:     http.StatusForbidden,
		}},
	}
	if err := m2.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer m2.Cleanup()

	callArgus := func(w *Argus, remote string) int {
		r := httptest.NewRecorder()
		q := httptest.NewRequest(http.MethodGet, "https://mirror.test/ubuntu/", nil).WithContext(
			context.WithValue(context.Background(), caddyhttp.VarsCtxKey, map[string]any{}),
		)
		q.RemoteAddr = remote
		_ = w.ServeHTTP(r, q, caddyhttp.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) error {
			rw.WriteHeader(http.StatusOK)
			return nil
		}))
		return r.Code
	}

	if code := callArgus(m2, "198.51.100.99:9999"); code != http.StatusForbidden {
		t.Fatalf("enforce mode status=%d want 403", code)
	}

	// Database type mismatch must fail validation on provision.
	badType := &Argus{
		MMDBs: []MMDBConfig{{
			Name:         "wrong",
			DBPath:       dbPath,
			DatabaseType: "GeoLite2-Country",
		}},
	}
	if err := badType.Provision(caddy.Context{}); err == nil {
		_ = badType.Cleanup()
		t.Fatal("expected error when MMDB database_type does not match expected")
	}

	// Atomic hot-reload switching matched IP from 198.51.100.99 -> 198.51.100.200.
	tmp := dbPath + ".next"
	writeTestMMDB(t, tmp, "BanDream", netip.MustParseAddr("198.51.100.200"), map[string]any{
		"reasons_str": "mirrorz.pcdn",
	})
	if err := os.Rename(tmp, dbPath); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	reloaded := false
	for time.Now().Before(deadline) {
		if callArgus(m2, "198.51.100.200:9999") == http.StatusForbidden {
			reloaded = true
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !reloaded {
		t.Fatal("MMDB did not hot-reload within 2s")
	}

	// 2. Nested dot-path (`country.iso_code`) + numeric field (`autonomous_system_number`) + invert + presence-only.
	geoPath := filepath.Join(dir, "geo.mmdb")
	writeTestMMDB(t, geoPath, "GeoLite2-Mixed", netip.MustParseAddr("203.0.113.5"), map[string]any{
		"country":                  map[string]any{"iso_code": "CN"},
		"autonomous_system_number": uint32(4538),
	})

	geoArgus := &Argus{
		MMDBs: []MMDBConfig{
			{
				// Allow-list CN via invert=true: non-CN blocked!
				Name:        "geo_allow_cn",
				DBPath:      geoPath,
				Field:       "country.iso_code",
				Mode:        mmdbModeEnforce,
				MatchValues: []string{"CN"},
				Invert:      true,
			},
			{
				// Match exact numeric ASN 4538 in monitor mode.
				Name:        "asn",
				DBPath:      geoPath,
				Field:       "autonomous_system_number",
				Mode:        mmdbModeMonitor,
				MatchValues: []string{"4538"},
			},
		},
	}
	if err := geoArgus.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer geoArgus.Cleanup()

	// 203.0.113.5 is CN (allowed by invert) and ASN 4538 (monitored -> 200).
	if code := callArgus(geoArgus, "203.0.113.5:1234"); code != http.StatusOK {
		t.Fatalf("CN IP under invert allow-list got %d want 200", code)
	}
	// 203.0.113.99 is absent from DB -> not CN -> blocked by invert!
	if code := callArgus(geoArgus, "203.0.113.99:1234"); code != http.StatusForbidden {
		t.Fatalf("non-CN IP under invert allow-list got %d want 403", code)
	}

	// 3. Presence-only lookup (empty Field): any record in DB triggers enforce.
	presenceArgus := &Argus{
		MMDBs: []MMDBConfig{{
			Name:   "presence",
			DBPath: geoPath,
			Mode:   mmdbModeEnforce,
		}},
	}
	if err := presenceArgus.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer presenceArgus.Cleanup()
	if code := callArgus(presenceArgus, "203.0.113.5:1234"); code != http.StatusForbidden {
		t.Fatalf("present IP got %d want 403", code)
	}
	if code := callArgus(presenceArgus, "203.0.113.99:1234"); code != http.StatusOK {
		t.Fatalf("absent IP got %d want 200", code)
	}
}

func TestAdminAPIBansCRUD(t *testing.T) {
	app := &App{logger: zap.NewNop()}
	app.initMaps()
	api := AdminAPI{app: app}

	// POST manual global ban.
	body := `{"prefix":"198.51.100.44","policy":"iso","scope":"global","duration":"permanent","reason":"manual_pcdn"}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/argus/bans", strings.NewReader(body))
	if err := api.handleBans(rec, req); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /argus/bans status=%d want 201", rec.Code)
	}

	// Verify active in App.
	if _, ok := app.CheckGlobalBan(netip.MustParseAddr("198.51.100.44"), time.Now()); !ok {
		t.Fatal("expected manual ban to be active in App")
	}

	// GET list.
	rec = httptest.NewRecorder()
	if err := api.handleBans(rec, httptest.NewRequest(http.MethodGet, "/argus/bans", nil)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.Body.String(), "198.51.100.44/32") {
		t.Fatalf("GET /argus/bans missing prefix: %s", rec.Body.String())
	}

	// DELETE ban.
	rec = httptest.NewRecorder()
	if err := api.handleBans(rec, httptest.NewRequest(http.MethodDelete, "/argus/bans?prefix=198.51.100.44&policy=iso", nil)); err != nil {
		t.Fatal(err)
	}
	if _, ok := app.CheckGlobalBan(netip.MustParseAddr("198.51.100.44"), time.Now()); ok {
		t.Fatal("expected ban to be removed after DELETE")
	}
}

// writeTestMMDB builds a minimal, spec-valid MaxMind DB v2 file containing a
// single IP entry mapped to an arbitrary map record.
func writeTestMMDB(t testing.TB, path, databaseType string, addr netip.Addr, record map[string]any) {
	t.Helper()
	var bits [128]byte
	if addr.Is4() {
		b4 := addr.As4()
		for i := 0; i < 32; i++ {
			bits[96+i] = (b4[i/8] >> (7 - uint(i%8))) & 1
		}
	} else {
		b16 := addr.As16()
		for i := 0; i < 128; i++ {
			bits[i] = (b16[i/8] >> (7 - uint(i%8))) & 1
		}
	}

	const nodeCount = 128
	dataOffset := uint32(nodeCount + 16)
	tree := make([]byte, nodeCount*6)
	for i := 0; i < nodeCount; i++ {
		var left, right uint32 = nodeCount, nodeCount
		nextVal := uint32(i + 1)
		if i == nodeCount-1 {
			nextVal = dataOffset
		}
		if bits[i] == 0 {
			left = nextVal
		} else {
			right = nextVal
		}
		off := i * 6
		tree[off] = byte(left >> 16)
		tree[off+1] = byte(left >> 8)
		tree[off+2] = byte(left)
		tree[off+3] = byte(right >> 16)
		tree[off+4] = byte(right >> 8)
		tree[off+5] = byte(right)
	}

	var data bytes.Buffer
	writeMMDBMap(&data, record)

	var meta bytes.Buffer
	writeMMDBMap(&meta, map[string]any{
		"node_count":                  uint32(nodeCount),
		"record_size":                 uint16(24),
		"ip_version":                  uint16(6),
		"database_type":               databaseType,
		"binary_format_major_version": uint16(2),
		"binary_format_minor_version": uint16(0),
		"build_epoch":                 uint64(time.Now().Unix()),
	})

	var out bytes.Buffer
	out.Write(tree)
	out.Write(make([]byte, 16))
	out.Write(data.Bytes())
	out.Write([]byte("\xab\xcd\xefMaxMind.com"))
	out.Write(meta.Bytes())

	if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeMMDBString(w *bytes.Buffer, s string) {
	// type 2 = utf8_string
	writeMMDBControl(w, 2, len(s))
	w.WriteString(s)
}

func writeMMDBControl(w *bytes.Buffer, typ byte, size int) {
	if size < 29 {
		w.WriteByte((typ << 5) | byte(size))
		return
	}
	if size < 285 {
		w.WriteByte((typ << 5) | 29)
		w.WriteByte(byte(size - 29))
		return
	}
	w.WriteByte((typ << 5) | 30)
	v := uint16(size - 285)
	w.WriteByte(byte(v >> 8))
	w.WriteByte(byte(v))
}

func writeMMDBMap(w *bytes.Buffer, m map[string]any) {
	// extended type: top 3 bits = 0, payload size = len(m), next byte = 7 - 7 = 0 for map!
	// MMDB type 7 (map) is encoded as control byte (0<<5 | size) + extended byte (0).
	writeMMDBControl(w, 0, len(m))
	w.WriteByte(0) // extended type 7 - 7 = 0 (map)
	for k, v := range m {
		writeMMDBString(w, k)
		switch val := v.(type) {
		case map[string]any:
			writeMMDBMap(w, val)
		case string:
			writeMMDBString(w, val)
		case uint16:
			var b [2]byte
			binary.BigEndian.PutUint16(b[:], val)
			trimmed := bytes.TrimLeft(b[:], "\x00")
			writeMMDBControl(w, 5, len(trimmed))
			w.Write(trimmed)
		case uint32:
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], val)
			trimmed := bytes.TrimLeft(b[:], "\x00")
			writeMMDBControl(w, 6, len(trimmed))
			w.Write(trimmed)
		case uint64:
			var b [8]byte
			binary.BigEndian.PutUint64(b[:], val)
			trimmed := bytes.TrimLeft(b[:], "\x00")
			writeMMDBControl(w, 0, len(trimmed))
			w.WriteByte(2) // extended type 9 - 7 = 2 (uint64)
			w.Write(trimmed)
		}
	}
}
