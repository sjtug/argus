package argus

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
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

// App owns the file watchers, compiled rules, MMDB readers, quota managers,
// decision log writers and global bans shared by Argus and BandwidthQuota.
// When both locks are needed, take mu before banMu.
type App struct {
	logger *zap.Logger

	mu         sync.Mutex
	ipSets     resourcePool[*ipSet]
	dnsSets    resourcePool[*dnsSet]
	mmdbs      resourcePool[*mmdbReader]
	ruleSets   resourcePool[*ruleSet]
	managers   map[string]*refEntry[*usageManager]
	logWriters map[string]*refEntry[*logWriter]
	// One pool reference per App (not per route) keeps exclusive files open
	// while Caddy provisions a replacement before stopping its predecessor.
	files *caddy.UsagePool

	banMu         sync.Mutex
	globalBans    map[string]banRecord // key: policy + "\x00" + prefix
	globalBanSnap atomic.Pointer[dynamicBanSnapshot]
}

type refEntry[T any] struct {
	val  T
	refs int
}

// resourcePool owns a set of hot-reloadable resources. App.mu protects all
// operations, including creation and closing the last reference.
type resourcePool[T interface{ Close() }] map[string]*refEntry[T]

func (p resourcePool[T]) acquire(key string, open func() (T, error)) (T, string, error) {
	if e := p[key]; e != nil {
		e.refs++
		return e.val, key, nil
	}
	v, err := open()
	if err != nil {
		return v, "", err
	}
	p[key] = &refEntry[T]{val: v, refs: 1}
	return v, key, nil
}

func (p resourcePool[T]) release(key string) {
	if e := p[key]; e != nil {
		e.refs--
		if e.refs == 0 {
			e.val.Close()
			delete(p, key)
		}
	}
}

func (p resourcePool[T]) closeAll() {
	for _, e := range p {
		e.val.Close()
	}
	clear(p)
}

type dynamicBanSnapshot struct {
	trie *iptrie.Trie
	// ContainingNetworks returns IPv6-normalized prefixes, not their values.
	// Only consulted for expired longest matches, never for a miss or live hit.
	networks map[netip.Prefix]*banRecord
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
	if previous, err := caddy.ActiveContext().AppIfConfigured("argus"); err == nil {
		if old, ok := previous.(*App); ok {
			a.files = old.files
		}
	}
	a.initMaps()
	_, err := registerAppMetrics(ctx.GetMetricsRegistry(), a)
	return err
}

func (a *App) initMaps() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ipSets != nil {
		return
	}
	if a.logger == nil {
		a.logger = zap.NewNop()
	}
	if a.files == nil {
		a.files = caddy.NewUsagePool()
	}
	a.ipSets = make(resourcePool[*ipSet])
	a.dnsSets = make(resourcePool[*dnsSet])
	a.mmdbs = make(resourcePool[*mmdbReader])
	a.ruleSets = make(resourcePool[*ruleSet])
	a.managers = make(map[string]*refEntry[*usageManager])
	a.logWriters = make(map[string]*refEntry[*logWriter])
	a.banMu.Lock()
	a.globalBans = make(map[string]banRecord)
	a.banMu.Unlock()
}

func (a *App) Start() error {
	return nil
}

func (a *App) Stop() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ipSets.closeAll()
	a.dnsSets.closeAll()
	a.mmdbs.closeAll()
	a.ruleSets.closeAll()
	var err error
	for k := range a.managers {
		_, closeErr := a.files.Delete(managerPath(k))
		err = errors.Join(err, closeErr)
		delete(a.managers, k)
	}
	for k := range a.logWriters {
		_, closeErr := a.files.Delete(logPath(k))
		err = errors.Join(err, closeErr)
		delete(a.logWriters, k)
	}
	a.banMu.Lock()
	clear(a.globalBans)
	a.globalBanSnap.Store(nil)
	a.banMu.Unlock()
	return err
}

// AcquireIPSet deduplicates identical lists, including any inline additions.
func (a *App) AcquireIPSet(name, path string, inline []string, strict bool) (*ipSet, string, error) {
	a.initMaps()
	var abs string
	if path != "" {
		var err error
		abs, err = filepath.Abs(path)
		if err != nil {
			return nil, "", fmt.Errorf("resolve IP list path %q: %w", path, err)
		}
	}
	key := fmt.Sprintf("%t:%s", strict, abs)
	label := abs
	if len(inline) > 0 {
		hash := sha256.Sum256([]byte(fmt.Sprintf("%q", inline)))
		key += fmt.Sprintf("\x00%x", hash)
		label += fmt.Sprintf("+inline:%x", hash[:6])
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ipSets.acquire(key, func() (*ipSet, error) {
		s, err := newIPSet(name, abs, inline, strict, a.logger)
		if err == nil {
			s.metricName = label
		}
		return s, err
	})
}

func (a *App) ReleaseIPSet(key string, set *ipSet) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.ipSets[key]; e != nil && (set == nil || e.val == set) {
		a.ipSets.release(key)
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
	return a.dnsSets.acquire(abs, func() (*dnsSet, error) { return newDNSSet(abs, a.logger) })
}

func (a *App) ReleaseDNSSet(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.dnsSets.release(key)
}

func (a *App) AcquireMMDB(path, expectedType string) (*mmdbReader, string, error) {
	return a.acquireMMDB(path, expectedType, "")
}

func (a *App) acquireMMDB(path, expectedType, name string) (*mmdbReader, string, error) {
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
	db, key, err := a.mmdbs.acquire(key, func() (*mmdbReader, error) { return newMMDBReader(abs, expectedType, a.logger) })
	if err == nil {
		db.names[name]++
	}
	return db, key, err
}

func (a *App) ReleaseMMDB(key string) {
	a.releaseMMDB(key, "")
}

func (a *App) releaseMMDB(key, name string) {
	if key == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.mmdbs[key]
	if !ok || e.val.names[name] == 0 {
		return
	}
	e.val.names[name]--
	if e.val.names[name] == 0 {
		delete(e.val.names, name)
	}
	a.mmdbs.release(key)
}

// AcquireRuleSet preserves file order: equal-priority rules use it to break ties.
func (a *App) AcquireRuleSet(paths []string) (*ruleSet, string, error) {
	if len(paths) == 0 {
		return nil, "", nil
	}
	canonical := make([]string, len(paths))
	for i, path := range paths {
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, "", fmt.Errorf("resolve rule file path %q: %w", path, err)
		}
		canonical[i] = abs
	}
	key := strings.Join(canonical, "\x00")
	a.initMaps()
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ruleSets.acquire(key, func() (*ruleSet, error) { return newRuleSet(canonical, a.logger) })
}

func (a *App) ReleaseRuleSet(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ruleSets.release(key)
}

// Distinct pool key types keep state files separate from decision log sinks.
type managerPath string
type logPath string

// AcquireUsageManager registers the canonical state path with the admin API
// until the last handler releases it. Only the first owner opens bbolt.
func (a *App) AcquireUsageManager(path string, retention time.Duration, rotation rotationPolicy) *usageManager {
	a.initMaps()
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.managers[path]
	if e == nil {
		// The constructor never returns an error: newUsageManager falls
		// back to in-memory enforcement if persistence is unavailable.
		raw, _, _ := a.files.LoadOrNew(managerPath(path), func() (caddy.Destructor, error) {
			return newUsageManager(path, retention, rotation, a.logger), nil
		})
		e = &refEntry[*usageManager]{val: raw.(*usageManager)}
		a.managers[path] = e
		a.syncGlobalBans(e.val.listBans("", time.Now()))
	}
	e.refs++
	m := e.val
	m.mu.Lock()
	m.retention = max(m.retention, retention)
	m.mu.Unlock()
	m.setRotation(rotation)
	return m
}

func (a *App) ReleaseUsageManager(path string, m *usageManager) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.managers[path]; e != nil && e.val == m {
		e.refs--
		if e.refs == 0 {
			delete(a.managers, path)
			_, _ = a.files.Delete(managerPath(path))
		}
	}
}

func (a *App) usageManager(path string) *usageManager {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.managers[path]; e != nil {
		return e.val
	}
	return nil
}

func (a *App) activeManagers() []*usageManager {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]*usageManager, 0, len(a.managers))
	for _, e := range a.managers {
		out = append(out, e.val)
	}
	return out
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
	a.syncGlobalBans(records)
}

func (a *App) syncGlobalBans(records []banRecord) {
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
	networks := make(map[netip.Prefix]*banRecord, len(a.globalBans))
	for k, rec := range a.globalBans {
		if rec.expiredAt(now) {
			delete(a.globalBans, k)
			continue
		}
		p, err := parsePrefixEntry(rec.Prefix)
		if err != nil {
			continue
		}
		if p.Addr().Is4() {
			p = netip.PrefixFrom(netip.AddrFrom16(p.Addr().As16()), p.Bits()+96)
		}
		// Keep the longest-lived policy per prefix. It cannot expire while a
		// sibling is still active; explicit removals always rebuild the trie.
		if prev, ok := networks[p]; !ok || preferBan(rec, *prev) {
			networks[p] = &rec
		}
	}
	if len(networks) == 0 {
		a.globalBanSnap.Store(nil)
		return
	}
	for p, rec := range networks {
		trie.Insert(p, rec)
	}
	a.globalBanSnap.Store(&dynamicBanSnapshot{trie: trie, networks: networks})
}

func preferBan(next, prev banRecord) bool {
	forever := next.Permanent || next.ExpiresAt <= 0
	if forever != (prev.Permanent || prev.ExpiresAt <= 0) {
		return forever
	}
	if !forever && next.ExpiresAt != prev.ExpiresAt {
		return next.ExpiresAt > prev.ExpiresAt
	}
	return next.Policy < prev.Policy
}

// CheckGlobalBan checks the longest active prefix without locking or parsing.
func (a *App) CheckGlobalBan(addr netip.Addr, now time.Time) (banRecord, bool) {
	if a == nil || !addr.IsValid() {
		return banRecord{}, false
	}
	snap := a.globalBanSnap.Load()
	if snap == nil {
		return banRecord{}, false
	}
	addr = addr.Unmap()
	rec, ok := snap.trie.Find(addr).(*banRecord)
	if !ok {
		return banRecord{}, false
	}
	if !rec.expiredAt(now) {
		return *rec, true
	}
	// Ascending prefix length; skip the expired most-specific match.
	networks := snap.trie.ContainingNetworks(addr)
	for i := len(networks) - 2; i >= 0; i-- {
		if rec := snap.networks[networks[i]]; !rec.expiredAt(now) {
			return *rec, true
		}
	}
	return banRecord{}, false
}

// ListAllBans collects active bans from all registered usageManagers plus app-only manual bans.
func (a *App) ListAllBans(now time.Time) []banRecord {
	a.initMaps()
	seen := make(map[string]banRecord)
	managers := a.activeManagers()
	a.banMu.Lock()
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
	for _, m := range a.activeManagers() {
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
	removed := 0
	for _, m := range a.activeManagers() {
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
	if ctx.Module() == nil {
		// Standalone contexts have no config; ctx.App would dereference it.
		if raw, err := ctx.AppIfConfigured("argus"); err == nil {
			return raw.(*App)
		}
	} else {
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
	// The admin router is provisioned directly on Caddy's root context,
	// before any HTTP handlers (and without a current module). Load the App
	// here even if there is no explicit argus app in the JSON config.
	if ctx.Context == nil {
		api.app = fallbackApp()
		return nil
	}
	raw, err := ctx.App("argus")
	if err != nil {
		return err
	}
	api.app = raw.(*App)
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
