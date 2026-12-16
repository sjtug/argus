package argus

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/phemmer/go-iptrie"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(new(App))
	caddy.RegisterModule(AdminAPI{})
}

// App is the shared Caddy App (`argus`) that coordinates hot-reloadable IP/DNS
// lists, general MMDB readers, and dynamic global strike bans across all
// `argus` and `bandwidth_quota` handler instances.
type App struct {
	logger *zap.Logger

	mu      sync.Mutex
	ipSets  map[string]*refEntry[*ipSet]
	dnsSets map[string]*refEntry[*dnsSet]
	mmdbs   map[string]*refEntry[*mmdbReader]

	banMu         sync.Mutex
	globalBans    map[string]banRecord // key: policy + "\x00" + prefix
	globalBanSnap atomic.Pointer[dynamicBanSnapshot]
	managers      map[string]*usageManager // registered state_path -> manager for admin API
}

type refEntry[T any] struct {
	val  T
	refs int
}

type dynamicBanSnapshot struct {
	trie    *iptrie.Trie
	exact   map[netip.Prefix]banRecord
	records []banRecord
}

var (
	_ caddy.Module      = (*App)(nil)
	_ caddy.App         = (*App)(nil)
	_ caddy.Provisioner = (*App)(nil)
)

// CaddyModule returns the Caddy module information for the shared Argus App.
func (*App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "argus",
		New: func() caddy.Module { return new(App) },
	}
}

func (a *App) Provision(ctx caddy.Context) error {
	a.logger = ctx.Logger(a)
	a.initMaps()
	return nil
}

func (a *App) initMaps() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ipSets == nil {
		a.ipSets = make(map[string]*refEntry[*ipSet])
	}
	if a.dnsSets == nil {
		a.dnsSets = make(map[string]*refEntry[*dnsSet])
	}
	if a.mmdbs == nil {
		a.mmdbs = make(map[string]*refEntry[*mmdbReader])
	}
	a.banMu.Lock()
	if a.globalBans == nil {
		a.globalBans = make(map[string]banRecord)
	}
	if a.managers == nil {
		a.managers = make(map[string]*usageManager)
	}
	a.banMu.Unlock()
}

func (a *App) Start() error {
	return nil
}

func (a *App) Stop() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, e := range a.ipSets {
		e.val.Close()
		delete(a.ipSets, k)
	}
	for k, e := range a.dnsSets {
		e.val.Close()
		delete(a.dnsSets, k)
	}
	for k, e := range a.mmdbs {
		e.val.Close()
		delete(a.mmdbs, k)
	}
	return nil
}

// AcquireIPSet returns a reference-counted hot-reloading IP set. Inline entries
// create an unshared set; file-only sets are deduplicated by canonical path and
// strictness so multiple handlers share one trie and one fsnotify watcher.
func (a *App) AcquireIPSet(name, path string, inline []string, strict bool) (*ipSet, string, error) {
	a.initMaps()
	if len(inline) > 0 || path == "" {
		s, err := newIPSet(name, path, inline, strict, a.logger)
		return s, "", err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, "", fmt.Errorf("resolve IP list path %q: %w", path, err)
	}
	key := fmt.Sprintf("%t:%s", strict, abs)

	a.mu.Lock()
	defer a.mu.Unlock()
	if e, ok := a.ipSets[key]; ok {
		e.refs++
		return e.val, key, nil
	}
	s, err := newIPSet(name, abs, nil, strict, a.logger)
	if err != nil {
		return nil, "", err
	}
	a.ipSets[key] = &refEntry[*ipSet]{val: s, refs: 1}
	return s, key, nil
}

func (a *App) ReleaseIPSet(key string, unshared *ipSet) {
	if key == "" {
		if unshared != nil {
			unshared.Close()
		}
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.ipSets[key]
	if !ok {
		return
	}
	e.refs--
	if e.refs <= 0 {
		e.val.Close()
		delete(a.ipSets, key)
	}
}

func (a *App) AcquireDNSSet(path string) (*dnsSet, string, error) {
	a.initMaps()
	if path == "" {
		return nil, "", nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, "", fmt.Errorf("resolve DNS blacklist path %q: %w", path, err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if e, ok := a.dnsSets[abs]; ok {
		e.refs++
		return e.val, abs, nil
	}
	d, err := newDNSSet(abs, a.logger)
	if err != nil {
		return nil, "", err
	}
	a.dnsSets[abs] = &refEntry[*dnsSet]{val: d, refs: 1}
	return d, abs, nil
}

func (a *App) ReleaseDNSSet(key string) {
	if key == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.dnsSets[key]
	if !ok {
		return
	}
	e.refs--
	if e.refs <= 0 {
		e.val.Close()
		delete(a.dnsSets, key)
	}
}

func (a *App) AcquireMMDB(path, expectedType string) (*mmdbReader, string, error) {
	a.initMaps()
	if path == "" {
		return nil, "", nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, "", fmt.Errorf("resolve MMDB path %q: %w", path, err)
	}
	key := expectedType + "\x00" + abs
	a.mu.Lock()
	defer a.mu.Unlock()
	if e, ok := a.mmdbs[key]; ok {
		e.refs++
		return e.val, key, nil
	}
	db, err := newMMDBReader(abs, expectedType, a.logger)
	if err != nil {
		return nil, "", err
	}
	a.mmdbs[key] = &refEntry[*mmdbReader]{val: db, refs: 1}
	return db, key, nil
}

func (a *App) ReleaseMMDB(key string) {
	if key == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.mmdbs[key]
	if !ok {
		return
	}
	e.refs--
	if e.refs <= 0 {
		e.val.Close()
		delete(a.mmdbs, key)
	}
}

// RegisterManager links a bandwidth_quota usageManager so its global bans sync
// into Argus and the Admin API can inspect/modify bans across all active managers.
func (a *App) RegisterManager(statePath string, m *usageManager) {
	a.initMaps()
	a.banMu.Lock()
	a.managers[statePath] = m
	a.banMu.Unlock()
	if m != nil {
		a.SyncGlobalBans(m.listBans("", time.Now()))
	}
}

func (a *App) UnregisterManager(statePath string, m *usageManager) {
	a.banMu.Lock()
	if a.managers[statePath] == m {
		delete(a.managers, statePath)
	}
	a.banMu.Unlock()
}

// UpsertGlobalBan adds or updates a global dynamic ban enforced by `argus`.
func (a *App) UpsertGlobalBan(rec banRecord) {
	a.initMaps()
	a.banMu.Lock()
	a.globalBans[strikeKey(rec.Policy, rec.Prefix)] = rec
	a.rebuildGlobalBansLocked(time.Now())
	a.banMu.Unlock()
}

// RemoveGlobalBan removes a global dynamic ban by policy and prefix.
func (a *App) RemoveGlobalBan(policy, prefix string) {
	a.initMaps()
	a.banMu.Lock()
	if policy == "" {
		for k, rec := range a.globalBans {
			if rec.Prefix == prefix {
				delete(a.globalBans, k)
			}
		}
	} else {
		delete(a.globalBans, strikeKey(policy, prefix))
	}
	a.rebuildGlobalBansLocked(time.Now())
	a.banMu.Unlock()
}

// SyncGlobalBans imports any active global-scoped bans from a loaded manager.
func (a *App) SyncGlobalBans(records []banRecord) {
	a.initMaps()
	a.banMu.Lock()
	changed := false
	for _, rec := range records {
		if rec.Scope != banScopeGlobal {
			continue
		}
		a.globalBans[strikeKey(rec.Policy, rec.Prefix)] = rec
		changed = true
	}
	if changed {
		a.rebuildGlobalBansLocked(time.Now())
	}
	a.banMu.Unlock()
}

func (a *App) rebuildGlobalBansLocked(now time.Time) {
	trie := iptrie.NewTrie()
	exact := make(map[netip.Prefix]banRecord, len(a.globalBans))
	records := make([]banRecord, 0, len(a.globalBans))
	for k, rec := range a.globalBans {
		if rec.expiredAt(now) {
			delete(a.globalBans, k)
			continue
		}
		p, err := parsePrefixEntry(rec.Prefix)
		if err != nil {
			continue
		}
		trie.Insert(p, struct{}{})
		exact[p] = rec
		records = append(records, rec)
	}
	if len(records) == 0 {
		a.globalBanSnap.Store(nil)
		return
	}
	a.globalBanSnap.Store(&dynamicBanSnapshot{
		trie:    trie,
		exact:   exact,
		records: records,
	})
}

// CheckGlobalBan performs a lock-free check whether addr matches an active global ban.
func (a *App) CheckGlobalBan(addr netip.Addr, now time.Time) (banRecord, bool) {
	if a == nil {
		return banRecord{}, false
	}
	snap := a.globalBanSnap.Load()
	if snap == nil {
		return banRecord{}, false
	}
	addr = addr.Unmap()
	if !snap.trie.Contains(addr) {
		return banRecord{}, false
	}
	// Fast O(1) lookup for /32 (IPv4) and /64 (IPv6).
	if addr.Is4() {
		if rec, ok := snap.exact[netip.PrefixFrom(addr, 32)]; ok && !rec.expiredAt(now) {
			return rec, true
		}
	} else {
		if rec, ok := snap.exact[netip.PrefixFrom(addr, 64).Masked()]; ok && !rec.expiredAt(now) {
			return rec, true
		}
		if rec, ok := snap.exact[netip.PrefixFrom(addr, 128)]; ok && !rec.expiredAt(now) {
			return rec, true
		}
	}
	// Fallback for arbitrary CIDR lengths (e.g. /24, /48).
	for _, rec := range snap.records {
		if rec.expiredAt(now) {
			continue
		}
		if p, err := parsePrefixEntry(rec.Prefix); err == nil && p.Contains(addr) {
			return rec, true
		}
	}
	return banRecord{}, false
}

// ListAllBans collects active bans from all registered usageManagers plus app-only manual bans.
func (a *App) ListAllBans(now time.Time) []banRecord {
	a.initMaps()
	seen := make(map[string]banRecord)
	a.banMu.Lock()
	managers := make([]*usageManager, 0, len(a.managers))
	for _, m := range a.managers {
		managers = append(managers, m)
	}
	for k, rec := range a.globalBans {
		if !rec.expiredAt(now) {
			seen[k] = rec
		}
	}
	a.banMu.Unlock()

	for _, m := range managers {
		for _, rec := range m.listBans("", now) {
			seen[strikeKey(rec.Policy, rec.Prefix)] = rec
		}
	}

	out := make([]banRecord, 0, len(seen))
	for _, rec := range seen {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Policy != out[j].Policy {
			return out[i].Policy < out[j].Policy
		}
		return out[i].Prefix < out[j].Prefix
	})
	return out
}

// AddManualBan adds a manual dynamic ban via the Admin API. It is applied to
// the shared global ban table (when scope == "global") and persisted into all
// registered usageManagers so it survives restarts.
func (a *App) AddManualBan(rec banRecord) error {
	p, err := parsePrefixEntry(rec.Prefix)
	if err != nil {
		return err
	}
	rec.Prefix = p.String()
	if rec.Policy == "" {
		rec.Policy = defaultPolicyName
	}
	if rec.Scope == "" {
		rec.Scope = banScopeGlobal
	}
	if rec.Scope != banScopePolicy && rec.Scope != banScopeGlobal {
		return fmt.Errorf("invalid ban scope %q (must be %q or %q)", rec.Scope, banScopePolicy, banScopeGlobal)
	}
	if rec.BannedAt == 0 {
		rec.BannedAt = time.Now().Unix()
	}
	if rec.Reason == "" {
		rec.Reason = "manual_ban"
	}

	a.initMaps()
	if rec.Scope == banScopeGlobal {
		a.UpsertGlobalBan(rec)
	}
	a.banMu.Lock()
	managers := make([]*usageManager, 0, len(a.managers))
	for _, m := range a.managers {
		managers = append(managers, m)
	}
	a.banMu.Unlock()
	for _, m := range managers {
		m.upsertBan(rec)
	}
	return nil
}

// DeleteBan removes a dynamic ban from the shared app table and all registered
// usageManagers (also clearing strikes for that prefix if clearStrikes is true).
func (a *App) DeleteBan(policy, prefix string, clearStrikes bool) (int, error) {
	p, err := parsePrefixEntry(prefix)
	if err != nil {
		return 0, err
	}
	canonical := p.String()
	a.RemoveGlobalBan(policy, canonical)

	a.banMu.Lock()
	managers := make([]*usageManager, 0, len(a.managers))
	for _, m := range a.managers {
		managers = append(managers, m)
	}
	a.banMu.Unlock()

	removed := 0
	for _, m := range managers {
		removed += m.removeBan(policy, canonical, clearStrikes)
	}
	return removed, nil
}

// Fallback process-local app used when Provision runs in standalone unit tests
// without a full Caddy server context.
var (
	fallbackAppOnce sync.Once
	fallbackAppInst *App
)

func fallbackApp() *App {
	fallbackAppOnce.Do(func() {
		fallbackAppInst = &App{logger: zap.NewNop()}
		fallbackAppInst.initMaps()
	})
	return fallbackAppInst
}

func acquireApp(ctx caddy.Context) *App {
	if ctx.Context != nil {
		if raw, err := ctx.App("argus"); err == nil {
			if app, ok := raw.(*App); ok && app != nil {
				app.initMaps()
				return app
			}
		}
	}
	return fallbackApp()
}

// AdminAPI registers `/argus/bans` on Caddy's local admin server so operators can
// inspect, add, or lift dynamic strike/manual bans without reloading Caddy.
type AdminAPI struct {
	app *App
}

var (
	_ caddy.Module      = AdminAPI{}
	_ caddy.Provisioner = (*AdminAPI)(nil)
	_ caddy.AdminRouter = AdminAPI{}
)

func (AdminAPI) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "admin.api.argus",
		New: func() caddy.Module { return new(AdminAPI) },
	}
}

func (api *AdminAPI) Provision(ctx caddy.Context) error {
	api.app = acquireApp(ctx)
	return nil
}

func (api AdminAPI) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{
		{
			Pattern: "/argus/bans",
			Handler: caddy.AdminHandlerFunc(api.handleBans),
		},
	}
}

type manualBanRequest struct {
	Prefix   string `json:"prefix"`
	Policy   string `json:"policy,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Duration string `json:"duration,omitempty"` // "permanent", "0", or Go/Caddy duration like "720h" / "30d"
	Reason   string `json:"reason,omitempty"`
}

func (api AdminAPI) handleBans(w http.ResponseWriter, r *http.Request) error {
	app := api.app
	if app == nil {
		app = fallbackApp()
	}

	switch r.Method {
	case http.MethodGet:
		bans := app.ListAllBans(time.Now())
		w.Header().Set("Content-Type", "application/json")
		return json.NewEncoder(w).Encode(map[string]any{
			"count": len(bans),
			"bans":  bans,
		})

	case http.MethodPost:
		var req manualBanRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			return caddy.APIError{HTTPStatus: http.StatusBadRequest, Err: fmt.Errorf("decode ban request: %w", err)}
		}
		dur, permanent, err := parseBanDuration(req.Duration)
		if err != nil {
			return caddy.APIError{HTTPStatus: http.StatusBadRequest, Err: err}
		}
		now := time.Now()
		rec := banRecord{
			Prefix:    req.Prefix,
			Policy:    req.Policy,
			Scope:     req.Scope,
			BannedAt:  now.Unix(),
			Permanent: permanent,
			Reason:    req.Reason,
		}
		if !permanent {
			rec.ExpiresAt = now.Add(dur).Unix()
		}
		if err := app.AddManualBan(rec); err != nil {
			return caddy.APIError{HTTPStatus: http.StatusBadRequest, Err: err}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		return json.NewEncoder(w).Encode(rec)

	case http.MethodDelete:
		prefix := strings.TrimSpace(r.URL.Query().Get("prefix"))
		if prefix == "" {
			return caddy.APIError{HTTPStatus: http.StatusBadRequest, Err: fmt.Errorf("query parameter 'prefix' is required")}
		}
		policy := strings.TrimSpace(r.URL.Query().Get("policy"))
		clearStrikes := r.URL.Query().Get("clear_strikes") == "true" || r.URL.Query().Get("clear_strikes") == "1"
		removed, err := app.DeleteBan(policy, prefix, clearStrikes)
		if err != nil {
			return caddy.APIError{HTTPStatus: http.StatusBadRequest, Err: err}
		}
		w.Header().Set("Content-Type", "application/json")
		return json.NewEncoder(w).Encode(map[string]any{
			"prefix":  prefix,
			"policy":  policy,
			"removed": removed,
		})

	default:
		return caddy.APIError{HTTPStatus: http.StatusMethodNotAllowed, Err: fmt.Errorf("method %s not allowed", r.Method)}
	}
}
