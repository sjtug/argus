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
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func init() {
	caddy.RegisterModule(new(App))
	caddy.RegisterModule(AdminAPI{})
}

// activeArgusApp points to the currently committed Caddy Argus App generation,
// published only in App.Start() after Caddy validates the entire configuration.
// AdminAPI resolves this pointer at request time so a rejected candidate reload
// can never hijack `/argus/bans`.
var activeArgusApp atomic.Pointer[App]

// banHubKey identifies the shared cross-generation global ban table inside
// App.files (caddy.UsagePool), keeping global bans coherent across overlapping
// Caddy configuration reloads.
type banHubKey struct{}

type globalBanHub struct {
	mu   sync.Mutex
	bans map[string]banRecord // key: policy + "\x00" + prefix
	snap atomic.Pointer[dynamicBanSnapshot]
}

func newGlobalBanHub() *globalBanHub {
	return &globalBanHub{
		bans: make(map[string]banRecord),
	}
}

func (h *globalBanHub) Destruct() error {
	h.mu.Lock()
	clear(h.bans)
	h.snap.Store(nil)
	h.mu.Unlock()
	return nil
}

// App owns the file watchers, compiled rules, MMDB readers, quota managers,
// decision log writers and global bans shared by Argus and BandwidthQuota.
// When both locks are needed, take mu before banHub.mu.
type App struct {
	logger *zap.Logger

	mu              sync.Mutex
	ipSets          resourcePool[*ipSet]
	dnsSets         resourcePool[*dnsSet]
	mmdbs           resourcePool[*mmdbReader]
	ruleSets        resourcePool[*ruleSet]
	managers        map[string]*refEntry[*usageManager]
	logWriters      map[string]*refEntry[*logWriter]
	stagedRotations map[string]rotationPolicy
	policyViews     map[string][]*quotaPolicyView
	// One pool reference per App (not per route) keeps exclusive files and the
	// shared global ban hub coherent across overlapping Caddy config reloads.
	files  *caddy.UsagePool
	banHub *globalBanHub

	policyViewSnap atomic.Pointer[map[string]*quotaPolicyView]

	// Generation reference counter: initialized to 1 in initMaps(), incremented on
	// each in-flight request via retain(), decremented on request exit and App.Stop().
	// Resources are destroyed exactly once when refs drops to 0.
	refs        atomic.Int64
	stopOnce    sync.Once
	destroyOnce sync.Once
	destroyErr  error
}

// quotaPolicyView exposes a BandwidthQuota policy's bucketing parameters and
// backing manager to Argus rules for strike-count and utilization-ratio checks.
type quotaPolicyView struct {
	policy       string
	ipv4Prefix   int
	ipv6Prefix   int
	windows      []quotaWindow
	strikeWindow time.Duration
	whitelist    *ipSet
	manager      *usageManager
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
	trie *dualTrie
	// ContainingNetworks returns native IPv4/IPv6 prefixes, not their values.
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
	rawHub, _, _ := a.files.LoadOrNew(banHubKey{}, func() (caddy.Destructor, error) {
		return newGlobalBanHub(), nil
	})
	a.banHub = rawHub.(*globalBanHub)
	a.ipSets = make(resourcePool[*ipSet])
	a.dnsSets = make(resourcePool[*dnsSet])
	a.mmdbs = make(resourcePool[*mmdbReader])
	a.ruleSets = make(resourcePool[*ruleSet])
	a.managers = make(map[string]*refEntry[*usageManager])
	a.logWriters = make(map[string]*refEntry[*logWriter])
	a.stagedRotations = make(map[string]rotationPolicy)
	a.policyViews = make(map[string][]*quotaPolicyView)
	a.refs.Store(1)
}

// retain acquires an in-flight request lease on this App generation. Returns
// false if the generation has already been destroyed.
func (a *App) retain() bool {
	if a == nil {
		return false
	}
	for {
		cur := a.refs.Load()
		if cur <= 0 {
			return false
		}
		if a.refs.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

// release drops a lease acquired by retain() (or the initial App lease on Stop).
// When the last lease exits, pooled resources are closed cleanly.
func (a *App) release() error {
	if a == nil {
		return nil
	}
	if a.refs.Add(-1) == 0 {
		a.destroyOnce.Do(func() {
			a.destroyErr = a.destroyResources()
		})
	}
	return a.destroyErr
}

func (a *App) Start() error {
	a.initMaps()
	// Apply staged rotation policies only once Caddy commits this generation.
	a.mu.Lock()
	type rotApply struct {
		m   *usageManager
		pol rotationPolicy
	}
	var toApply []rotApply
	for path, pol := range a.stagedRotations {
		if e := a.managers[path]; e != nil {
			toApply = append(toApply, rotApply{m: e.val, pol: pol})
		}
	}
	a.mu.Unlock()
	for _, item := range toApply {
		item.m.setRotation(item.pol)
	}
	activeArgusApp.Store(a)
	return nil
}

func (a *App) Stop() error {
	activeArgusApp.CompareAndSwap(a, nil)
	a.initMaps()
	a.stopOnce.Do(func() {
		_ = a.release()
	})
	return a.destroyErr
}

func (a *App) destroyResources() error {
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
	clear(a.stagedRotations)
	clear(a.policyViews)
	a.policyViewSnap.Store(nil)
	if a.banHub != nil {
		_, closeErr := a.files.Delete(banHubKey{})
		err = errors.Join(err, closeErr)
		a.banHub = nil
	}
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
// Rotation policies sharing a state path are merged deterministically (an
// enabled rotation wins over omitted/disabled rotation; conflicting enabled
// rotations return an error) and staged until App.Start() commits the generation.
func (a *App) AcquireUsageManager(path string, retention time.Duration, rotation rotationPolicy) (*usageManager, error) {
	a.initMaps()
	a.mu.Lock()
	defer a.mu.Unlock()

	if staged, ok := a.stagedRotations[path]; ok {
		merged, err := mergeRotationPolicies(staged, rotation)
		if err != nil {
			return nil, fmt.Errorf("state_path %q: %w", path, err)
		}
		a.stagedRotations[path] = merged
	} else {
		a.stagedRotations[path] = rotation
	}

	e := a.managers[path]
	if e == nil {
		// The constructor never returns an error: newUsageManager falls
		// back to in-memory enforcement if persistence is unavailable.
		raw, loaded, _ := a.files.LoadOrNew(managerPath(path), func() (caddy.Destructor, error) {
			return newUsageManager(path, retention, rotation, a.logger), nil
		})
		e = &refEntry[*usageManager]{val: raw.(*usageManager)}
		a.managers[path] = e
		a.syncGlobalBans(e.val.listBans("", time.Now()))
		if !loaded && rotation.enabled() {
			e.val.setRotation(rotation)
		}
	}
	e.refs++
	m := e.val
	m.mu.Lock()
	m.retention = max(m.retention, retention)
	m.mu.Unlock()
	// Apply merged rotation immediately only on standalone fallback apps that never
	// receive App.Start(); Caddy-managed Apps apply stagedRotations in App.Start().
	if a == fallbackAppInst && a.stagedRotations[path].enabled() {
		m.setRotation(a.stagedRotations[path])
	}
	return m, nil
}

func mergeRotationPolicies(existing, next rotationPolicy) (rotationPolicy, error) {
	if existing == next {
		return existing, nil
	}
	if !existing.enabled() {
		return next, nil
	}
	if !next.enabled() {
		return existing, nil
	}
	return rotationPolicy{}, fmt.Errorf("conflicting rotation policies (%s vs %s)", existing, next)
}

func (a *App) ReleaseUsageManager(path string, m *usageManager) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.managers[path]; e != nil && e.val == m {
		e.refs--
		if e.refs == 0 {
			delete(a.managers, path)
			delete(a.stagedRotations, path)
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
	hub := a.banHub
	if hub == nil {
		return
	}
	hub.mu.Lock()
	hub.bans[strikeKey(rec.Policy, rec.Prefix)] = rec
	hub.rebuildLocked(time.Now())
	hub.mu.Unlock()
}

// RemoveGlobalBan removes a global dynamic ban by policy and prefix, returning
// the logical keys removed from the global hub.
func (a *App) RemoveGlobalBan(policy, prefix string) []string {
	a.initMaps()
	hub := a.banHub
	if hub == nil {
		return nil
	}
	hub.mu.Lock()
	var removed []string
	if policy == "" {
		for k, rec := range hub.bans {
			if rec.Prefix == prefix {
				delete(hub.bans, k)
				removed = append(removed, k)
			}
		}
	} else {
		key := strikeKey(policy, prefix)
		if _, ok := hub.bans[key]; ok {
			delete(hub.bans, key)
			removed = append(removed, key)
		}
	}
	if len(removed) > 0 {
		hub.rebuildLocked(time.Now())
	}
	hub.mu.Unlock()
	return removed
}

// SyncGlobalBans imports any active global-scoped bans from a loaded manager.
func (a *App) SyncGlobalBans(records []banRecord) {
	a.initMaps()
	a.syncGlobalBans(records)
}

func (a *App) syncGlobalBans(records []banRecord) {
	hub := a.banHub
	if hub == nil {
		return
	}
	hub.mu.Lock()
	changed := false
	for _, rec := range records {
		if rec.Scope != banScopeGlobal {
			continue
		}
		hub.bans[strikeKey(rec.Policy, rec.Prefix)] = rec
		changed = true
	}
	if changed {
		hub.rebuildLocked(time.Now())
	}
	hub.mu.Unlock()
}

func (a *App) activeGlobalBansCount(now time.Time) float64 {
	if a == nil || a.banHub == nil {
		return 0
	}
	hub := a.banHub
	hub.mu.Lock()
	defer hub.mu.Unlock()
	var count float64
	for _, rec := range hub.bans {
		if !rec.expiredAt(now) {
			count++
		}
	}
	return count
}

func (h *globalBanHub) rebuildLocked(now time.Time) {
	trie := newDualTrie()
	networks := make(map[netip.Prefix]*banRecord, len(h.bans))
	for k, rec := range h.bans {
		if rec.expiredAt(now) {
			delete(h.bans, k)
			continue
		}
		p, err := parsePrefixEntry(rec.Prefix)
		if err != nil {
			continue
		}
		recCopy := rec
		// Keep the longest-lived policy per prefix. It cannot expire while a
		// sibling is still active; explicit removals always rebuild the trie.
		if prev, ok := networks[p]; !ok || preferBan(recCopy, *prev) {
			networks[p] = &recCopy
		}
	}
	if len(networks) == 0 {
		h.snap.Store(nil)
		return
	}
	for p, rec := range networks {
		trie.Insert(p, rec)
	}
	h.snap.Store(&dynamicBanSnapshot{trie: trie, networks: networks})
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
	if a == nil || a.banHub == nil || !addr.IsValid() {
		return banRecord{}, false
	}
	snap := a.banHub.snap.Load()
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
		if rec := snap.networks[networks[i]]; rec != nil && !rec.expiredAt(now) {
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
	if hub := a.banHub; hub != nil {
		hub.mu.Lock()
		for k, rec := range hub.bans {
			if !rec.expiredAt(now) {
				seen[k] = rec
			}
		}
		hub.mu.Unlock()
	}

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
	_, _, err := a.addManualBanNormalized(rec)
	return err
}

func (a *App) addManualBanNormalized(rec banRecord) (banRecord, bool, error) {
	p, err := parsePrefixEntry(rec.Prefix)
	if err != nil {
		return banRecord{}, false, err
	}
	rec.Prefix = p.String()
	if rec.Policy == "" {
		rec.Policy = defaultPolicyName
	}
	rec.Policy = normalizePolicyName(rec.Policy)
	if rec.Scope == "" {
		rec.Scope = banScopeGlobal
	}
	if rec.Scope != banScopePolicy && rec.Scope != banScopeGlobal {
		return banRecord{}, false, fmt.Errorf("invalid ban scope %q (must be %q or %q)", rec.Scope, banScopePolicy, banScopeGlobal)
	}
	if rec.BannedAt == 0 {
		rec.BannedAt = time.Now().Unix()
	}
	if rec.Reason == "" {
		rec.Reason = "manual_ban"
	}

	a.initMaps()
	managers := a.activeManagers()

	// Validate policy-scoped bans against registered policies & prefix widths when
	// policy views exist, and fail cleanly when no quota manager backs a policy ban.
	if rec.Scope == banScopePolicy {
		if snap := a.policyViewSnap.Load(); snap != nil {
			view := (*snap)[rec.Policy]
			if view == nil {
				return banRecord{}, false, fmt.Errorf("unknown bandwidth_quota policy %q for policy-scoped ban", rec.Policy)
			}
			expectedBits := view.ipv6Prefix
			if p.Addr().Is4() {
				expectedBits = view.ipv4Prefix
			}
			if p.Bits() != expectedBits {
				return banRecord{}, false, fmt.Errorf("policy %q tracks /%d prefixes (got %s)", rec.Policy, expectedBits, rec.Prefix)
			}
			managers = []*usageManager{view.manager}
		} else if len(managers) == 0 {
			return banRecord{}, false, fmt.Errorf("no active bandwidth_quota manager available for policy-scoped ban %q", rec.Policy)
		}
	}

	// Persist to backing usageManagers BEFORE mutating the global ban hub so a
	// database failure never leaves in-memory state ahead of durable storage.
	persistedCount := 0
	for _, m := range managers {
		persisted, err := m.upsertBan(rec)
		if err != nil {
			return banRecord{}, false, fmt.Errorf("persist ban to %q: %w", m.path, err)
		}
		if persisted {
			persistedCount++
		}
	}
	persisted := len(managers) > 0 && persistedCount == len(managers)

	if rec.Scope == banScopeGlobal {
		a.UpsertGlobalBan(rec)
	} else {
		// Reconcile global -> policy transition by clearing any stale global ban.
		a.RemoveGlobalBan(rec.Policy, rec.Prefix)
	}
	return rec, persisted, nil
}

// RegisterPolicyView registers a BandwidthQuota policy so Argus v2 rules can
// evaluate live strike counts and quota utilization ratios for downstream handlers.
// Returns an error if another active handler registered the same policy name with
// incompatible bucketing parameters or backing state.
func (a *App) RegisterPolicyView(view *quotaPolicyView) error {
	if a == nil || view == nil || view.manager == nil {
		return nil
	}
	view.policy = normalizePolicyName(view.policy)
	a.initMaps()
	a.mu.Lock()
	defer a.mu.Unlock()
	if existing := a.policyViews[view.policy]; len(existing) > 0 {
		if err := validateCompatiblePolicyViews(existing[0], view); err != nil {
			return fmt.Errorf("conflicting bandwidth_quota policy %q: %w", view.policy, err)
		}
	}
	a.policyViews[view.policy] = append(a.policyViews[view.policy], view)
	a.publishPolicyViewsLocked()
	return nil
}

func validateCompatiblePolicyViews(a, b *quotaPolicyView) error {
	if a.manager != b.manager {
		return fmt.Errorf("different state_path (%q vs %q)", a.manager.path, b.manager.path)
	}
	if a.ipv4Prefix != b.ipv4Prefix || a.ipv6Prefix != b.ipv6Prefix {
		return fmt.Errorf("different prefix lengths (/%d,/%d vs /%d,/%d)", a.ipv4Prefix, a.ipv6Prefix, b.ipv4Prefix, b.ipv6Prefix)
	}
	if a.strikeWindow != b.strikeWindow {
		return fmt.Errorf("different strike windows (%s vs %s)", a.strikeWindow, b.strikeWindow)
	}
	if len(a.windows) != len(b.windows) {
		return fmt.Errorf("different window counts (%d vs %d)", len(a.windows), len(b.windows))
	}
	for i := range a.windows {
		if a.windows[i].duration != b.windows[i].duration || a.windows[i].limit != b.windows[i].limit {
			return fmt.Errorf("different window #%d (%s/%d vs %s/%d)", i, a.windows[i].duration, a.windows[i].limit, b.windows[i].duration, b.windows[i].limit)
		}
	}
	return nil
}

// UnregisterPolicyView removes a previously registered BandwidthQuota policy view.
func (a *App) UnregisterPolicyView(view *quotaPolicyView) {
	if a == nil || view == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	list := a.policyViews[view.policy]
	for i, existing := range list {
		if existing == view {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(a.policyViews, view.policy)
	} else {
		a.policyViews[view.policy] = list
	}
	a.publishPolicyViewsLocked()
}

func (a *App) publishPolicyViewsLocked() {
	if len(a.policyViews) == 0 {
		a.policyViewSnap.Store(nil)
		return
	}
	snap := make(map[string]*quotaPolicyView, len(a.policyViews))
	for policy, list := range a.policyViews {
		if len(list) > 0 {
			snap[policy] = list[len(list)-1]
		}
	}
	a.policyViewSnap.Store(&snap)
}

// QueryQuotaSignal reads live active strike count and (when needRatios is true)
// rolling-window byte utilization ratios for addr under the named policy.
// Returns Present=false when the policy is unregistered or addr is invalid/whitelisted.
func (a *App) QueryQuotaSignal(policy string, addr netip.Addr, _ time.Time, needRatios bool) quotaSignal {
	if a == nil || !addr.IsValid() {
		return quotaSignal{}
	}
	snap := a.policyViewSnap.Load()
	if snap == nil {
		return quotaSignal{}
	}
	view := (*snap)[normalizePolicyName(policy)]
	if view == nil || view.manager == nil {
		return quotaSignal{}
	}
	addr = addr.Unmap()
	if view.whitelist != nil && view.whitelist.Contains(addr) {
		return quotaSignal{}
	}
	bits := view.ipv6Prefix
	if addr.Is4() {
		bits = view.ipv4Prefix
	}
	prefixKey := netip.PrefixFrom(addr, bits).Masked().String()
	sig := quotaSignal{
		Present: true,
		Strikes: view.manager.activeStrikes(view.policy, prefixKey, view.strikeWindow),
	}
	if needRatios && len(view.windows) > 0 {
		usageKey := policyUsagePrefix(view.policy, prefixKey)
		sig.MaxRatio, sig.WindowRatios = view.manager.usageRatios(usageKey, view.windows)
	}
	return sig
}

// DeleteBan removes a dynamic ban from the shared app table and all registered
// usageManagers (also clearing strikes for that prefix if clearStrikes is true).
// Returns the deduplicated logical ban count removed.
func (a *App) DeleteBan(policy, prefix string, clearStrikes bool) (int, error) {
	removedBans, _, _, err := a.deleteBanDetailed(policy, prefix, clearStrikes)
	return removedBans, err
}

func (a *App) deleteBanDetailed(policy, prefix string, clearStrikes bool) (int, int, bool, error) {
	p, err := parsePrefixEntry(prefix)
	if err != nil {
		return 0, 0, false, err
	}
	canonical := p.String()
	if policy != "" {
		policy = normalizePolicyName(policy)
	}
	a.initMaps()
	managers := a.activeManagers()

	uniqueBans := make(map[string]struct{})
	uniqueStrikes := make(map[string]struct{})
	persistedCount := 0
	for _, m := range managers {
		banKeys, strikeKeys, persisted, err := m.removeBan(policy, canonical, clearStrikes)
		if err != nil {
			return 0, 0, false, fmt.Errorf("delete ban from %q: %w", m.path, err)
		}
		if persisted {
			persistedCount++
		}
		for _, k := range banKeys {
			uniqueBans[k] = struct{}{}
		}
		for _, k := range strikeKeys {
			uniqueStrikes[k] = struct{}{}
		}
	}
	for _, k := range a.RemoveGlobalBan(policy, canonical) {
		uniqueBans[k] = struct{}{}
	}
	persisted := len(managers) > 0 && persistedCount == len(managers)
	return len(uniqueBans), len(uniqueStrikes), persisted, nil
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
	app       *App
	fromCaddy bool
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
	// The admin router is provisioned before HTTP handlers. Mark fromCaddy so
	// handleBans always resolves the committed activeArgusApp rather than a
	// candidate App whose configuration reload might later fail.
	if ctx.Context == nil {
		api.app = fallbackApp()
		return nil
	}
	raw, err := ctx.App("argus")
	if err != nil {
		return err
	}
	api.app = raw.(*App)
	api.fromCaddy = true
	return nil
}

func (api AdminAPI) resolveApp() (*App, error) {
	if api.fromCaddy {
		app := activeArgusApp.Load()
		if app == nil {
			return nil, caddy.APIError{
				HTTPStatus: http.StatusServiceUnavailable,
				Err:        errors.New("no committed argus app is active"),
			}
		}
		return app, nil
	}
	if api.app != nil {
		return api.app, nil
	}
	return fallbackApp(), nil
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
	app, err := api.resolveApp()
	if err != nil {
		return err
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
		normalized, persisted, err := app.addManualBanNormalized(rec)
		if err != nil {
			status := http.StatusBadRequest
			if strings.Contains(err.Error(), "persist ban") {
				status = http.StatusInternalServerError
			}
			return caddy.APIError{HTTPStatus: status, Err: err}
		}
		clientIP := normalized.Prefix
		if p, parseErr := netip.ParsePrefix(normalized.Prefix); parseErr == nil {
			clientIP = p.Addr().String()
		}
		app.logAdminAudit(r, securityEvent{
			Level:     zapcore.WarnLevel,
			Msg:       "manual ban added via Admin API",
			Component: "argus",
			Action:    "ban",
			RuleID:    "admin_ban:" + normalized.Policy,
			Reason:    normalized.Reason,
			ClientIP:  clientIP,
			Status:    http.StatusCreated,
			Extra: append(logBanFields(normalized),
				zap.Bool("persisted", persisted),
				zap.String("source", "admin_api"),
			),
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		return json.NewEncoder(w).Encode(struct {
			banRecord
			Persisted bool `json:"persisted"`
		}{
			banRecord: normalized,
			Persisted: persisted,
		})

	case http.MethodDelete:
		prefix := strings.TrimSpace(r.URL.Query().Get("prefix"))
		if prefix == "" {
			return caddy.APIError{HTTPStatus: http.StatusBadRequest, Err: fmt.Errorf("query parameter 'prefix' is required")}
		}
		policy := strings.TrimSpace(r.URL.Query().Get("policy"))
		clearStrikes := r.URL.Query().Get("clear_strikes") == "true" || r.URL.Query().Get("clear_strikes") == "1"
		removed, clearedStrikes, persisted, err := app.deleteBanDetailed(policy, prefix, clearStrikes)
		if err != nil {
			status := http.StatusBadRequest
			if strings.Contains(err.Error(), "delete ban from") {
				status = http.StatusInternalServerError
			}
			return caddy.APIError{HTTPStatus: status, Err: err}
		}
		canonical := prefix
		clientIP := prefix
		if p, parseErr := parsePrefixEntry(prefix); parseErr == nil {
			canonical = p.String()
			clientIP = p.Addr().String()
		}
		rulePolicy := policy
		if rulePolicy == "" {
			rulePolicy = "*"
		}
		app.logAdminAudit(r, securityEvent{
			Level:     zapcore.InfoLevel,
			Msg:       "ban removed via Admin API",
			Component: "argus",
			Action:    "unban",
			RuleID:    "admin_unban:" + rulePolicy,
			Reason:    "manual_unban",
			ClientIP:  clientIP,
			Status:    http.StatusOK,
			Extra: []zap.Field{
				zap.String("policy", policy),
				zap.String("client_prefix", canonical),
				zap.Int("removed", removed),
				zap.Int("cleared_strikes", clearedStrikes),
				zap.Bool("clear_strikes", clearStrikes),
				zap.Bool("persisted", persisted),
				zap.String("source", "admin_api"),
			},
		})
		w.Header().Set("Content-Type", "application/json")
		return json.NewEncoder(w).Encode(map[string]any{
			"prefix":          canonical,
			"policy":          policy,
			"removed":         removed,
			"cleared_strikes": clearedStrikes,
			"persisted":       persisted,
		})

	default:
		return caddy.APIError{HTTPStatus: http.StatusMethodNotAllowed, Err: fmt.Errorf("method %s not allowed", r.Method)}
	}
}
