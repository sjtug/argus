package argus

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	bolt "go.etcd.io/bbolt"
	"go.uber.org/zap"
)

const (
	defaultPolicyName = "default"
	banScopePolicy    = "policy"
	banScopeGlobal    = "global"
)

var (
	strikesBucketName = []byte("strikes-v1")
	bansBucketName    = []byte("bans-v1")
)

// StrikeBanConfig configures repeat-offender auto-banning when a client prefix
// repeatedly exhausts a bandwidth_quota window.
//
// Example heuristic: if a /32 (or /64) hits a 24h download limit a second time
// (separated by at least Cooldown so retries within the same 24h breach count
// as a single strike), issue a permanent or long-TTL ban.
type StrikeBanConfig struct {
	// Threshold is the number of distinct strikes required to trigger a ban (e.g. 2).
	Threshold int `json:"threshold"`
	// Cooldown is the minimum separation between two distinct strikes for the
	// same prefix (e.g. 24h). Retries during an active breach within Cooldown do
	// not advance the strike counter.
	Cooldown caddy.Duration `json:"cooldown,omitempty"`
	// Window is the rolling horizon over which strikes accumulate before decaying
	// (e.g. 30d). Zero means strikes never decay.
	Window caddy.Duration `json:"window,omitempty"`
	// BanDuration is the ban TTL ("permanent" / "0" for a permanent ban, or a
	// finite duration like "30d" / "90d").
	BanDuration string `json:"ban_duration,omitempty"`
	// Scope controls where the ban applies: "policy" (default, enforced by this
	// bandwidth_quota policy) or "global" (also pushed to the shared Argus App so
	// `argus` rejects the prefix across the entire site).
	Scope string `json:"scope,omitempty"`
	// StatusCode is the HTTP status returned to banned clients (default 403).
	StatusCode int `json:"status_code,omitempty"`
	// MinWindow optionally restricts strikes to breaches of windows whose
	// duration is at least MinWindow (e.g. 24h so a short 5h window burst does
	// not count as a 24h strike).
	MinWindow caddy.Duration `json:"min_window,omitempty"`
}

type strikePolicy struct {
	enabled      bool
	threshold    int
	cooldown     time.Duration
	strikeWindow time.Duration // 0 = never decay
	banDuration  time.Duration // 0 when permanent
	permanent    bool
	scope        string
	statusCode   int
	minWindow    time.Duration
}

func (c *StrikeBanConfig) validate() error {
	if c == nil {
		return nil
	}
	if c.Threshold < 1 {
		return fmt.Errorf("bandwidth_quota strike_ban threshold must be >= 1, got %d", c.Threshold)
	}
	if time.Duration(c.Cooldown) < 0 {
		return fmt.Errorf("bandwidth_quota strike_ban cooldown must not be negative, got %s", time.Duration(c.Cooldown))
	}
	if time.Duration(c.Window) < 0 {
		return fmt.Errorf("bandwidth_quota strike_ban window must not be negative, got %s", time.Duration(c.Window))
	}
	if time.Duration(c.MinWindow) < 0 {
		return fmt.Errorf("bandwidth_quota strike_ban min_window must not be negative, got %s", time.Duration(c.MinWindow))
	}
	if _, _, err := parseBanDuration(c.BanDuration); err != nil {
		return fmt.Errorf("bandwidth_quota strike_ban %w", err)
	}
	scope := c.Scope
	if scope == "" {
		scope = banScopePolicy
	}
	if scope != banScopePolicy && scope != banScopeGlobal {
		return fmt.Errorf("bandwidth_quota strike_ban scope must be %q or %q, got %q", banScopePolicy, banScopeGlobal, c.Scope)
	}
	if c.StatusCode != 0 && (c.StatusCode < 400 || c.StatusCode > 599) {
		return fmt.Errorf("bandwidth_quota strike_ban status_code must be between 400 and 599, got %d", c.StatusCode)
	}
	return nil
}

func (c *StrikeBanConfig) resolve(windows []quotaWindow) (strikePolicy, error) {
	if c == nil {
		return strikePolicy{}, nil
	}
	if err := c.validate(); err != nil {
		return strikePolicy{}, err
	}
	banDur, permanent, err := parseBanDuration(c.BanDuration)
	if err != nil {
		return strikePolicy{}, err
	}
	cooldown := time.Duration(c.Cooldown)
	if cooldown == 0 {
		// Default cooldown to the shortest qualifying window so retries during
		// a single breach window never trigger multiple strikes.
		for _, w := range windows {
			if w.duration < time.Duration(c.MinWindow) {
				continue
			}
			if cooldown == 0 || w.duration < cooldown {
				cooldown = w.duration
			}
		}
		if cooldown == 0 {
			cooldown = 24 * time.Hour
		}
	}
	scope := c.Scope
	if scope == "" {
		scope = banScopePolicy
	}
	statusCode := c.StatusCode
	if statusCode == 0 {
		statusCode = http.StatusForbidden
	}
	return strikePolicy{
		enabled:      true,
		threshold:    c.Threshold,
		cooldown:     cooldown,
		strikeWindow: time.Duration(c.Window),
		banDuration:  banDur,
		permanent:    permanent,
		scope:        scope,
		statusCode:   statusCode,
		minWindow:    time.Duration(c.MinWindow),
	}, nil
}

func (p strikePolicy) matchesViolations(violations []violation) bool {
	if !p.enabled || len(violations) == 0 {
		return false
	}
	if p.minWindow == 0 {
		return true
	}
	for _, v := range violations {
		if v.window.duration >= p.minWindow {
			return true
		}
	}
	return false
}

// parseBanDuration parses "permanent", "0", or a Caddy duration (e.g. "30d", "720h").
// Empty string defaults to permanent.
func parseBanDuration(raw string) (time.Duration, bool, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "permanent" || s == "forever" || s == "0" {
		return 0, true, nil
	}
	d, err := caddy.ParseDuration(s)
	if err != nil {
		return 0, false, fmt.Errorf("invalid ban_duration %q: %w", raw, err)
	}
	if d <= 0 {
		return 0, false, fmt.Errorf("ban_duration must be positive or 'permanent', got %q", raw)
	}
	return d, false, nil
}

func parseStrikeBanCaddyfile(d *caddyfile.Dispenser) (*StrikeBanConfig, error) {
	if d.NextArg() {
		return nil, d.ArgErr()
	}
	cfg := &StrikeBanConfig{}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "threshold":
			v, err := parseIntegerArgument(d)
			if err != nil {
				return nil, err
			}
			cfg.Threshold = v
		case "cooldown":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			dur, err := caddy.ParseDuration(d.Val())
			if err != nil {
				return nil, d.Errf("invalid strike_ban cooldown %q: %v", d.Val(), err)
			}
			cfg.Cooldown = caddy.Duration(dur)
			if d.NextArg() {
				return nil, d.ArgErr()
			}
		case "window":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			raw := strings.ToLower(strings.TrimSpace(d.Val()))
			if raw == "permanent" || raw == "forever" || raw == "0" {
				cfg.Window = 0
			} else {
				dur, err := caddy.ParseDuration(raw)
				if err != nil {
					return nil, d.Errf("invalid strike_ban window %q: %v", d.Val(), err)
				}
				cfg.Window = caddy.Duration(dur)
			}
			if d.NextArg() {
				return nil, d.ArgErr()
			}
		case "ban_duration":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			cfg.BanDuration = d.Val()
			if d.NextArg() {
				return nil, d.ArgErr()
			}
		case "scope":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			cfg.Scope = strings.ToLower(d.Val())
			if d.NextArg() {
				return nil, d.ArgErr()
			}
		case "status_code":
			v, err := parseIntegerArgument(d)
			if err != nil {
				return nil, err
			}
			cfg.StatusCode = v
		case "min_window":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			dur, err := caddy.ParseDuration(d.Val())
			if err != nil {
				return nil, d.Errf("invalid strike_ban min_window %q: %v", d.Val(), err)
			}
			cfg.MinWindow = caddy.Duration(dur)
			if d.NextArg() {
				return nil, d.ArgErr()
			}
		default:
			return nil, d.Errf("unrecognized strike_ban option: %s", d.Val())
		}
	}
	return cfg, nil
}

type strikeRecord struct {
	Strikes []int64 `json:"strikes"`
}

type banRecord struct {
	Prefix    string `json:"prefix"`
	Policy    string `json:"policy"`
	Scope     string `json:"scope"`
	BannedAt  int64  `json:"banned_at"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
	Permanent bool   `json:"permanent"`
	Strikes   int    `json:"strikes"`
	Reason    string `json:"reason"`
	LastUA    string `json:"last_ua,omitempty"`
}

func (b banRecord) expiredAt(now time.Time) bool {
	return !b.Permanent && b.ExpiresAt > 0 && now.Unix() >= b.ExpiresAt
}

type strikeOutcome struct {
	StrikeRecorded bool
	StrikeCount    int
	BannedNow      bool
	Ban            banRecord
}

func normalizePolicyName(policy string) string {
	p := strings.TrimSpace(policy)
	if p == "" {
		return defaultPolicyName
	}
	return p
}

// policyUsagePrefix scopes usage keys per policy while keeping the "default"
// policy 100% wire-compatible with existing production bandwidth-quota.db files.
func policyUsagePrefix(policy, prefix string) string {
	policy = normalizePolicyName(policy)
	if policy == defaultPolicyName {
		return prefix
	}
	return policy + "|" + prefix
}

func strikeKey(policy, prefix string) string {
	return normalizePolicyName(policy) + "\x00" + prefix
}

// loadStrikesAndBansLocked synchronously loads strikes-v1 and bans-v1 during
// open() so active bans take effect immediately on restart, before async
// usage history scanning completes.
func (m *usageManager) loadStrikesAndBansLocked() error {
	if m.db == nil {
		return errNoDatabase
	}
	now := m.now()
	loadedStrikes := make(map[string]strikeRecord)
	loadedBans := make(map[string]banRecord)
	var expiredBanKeys [][]byte

	err := m.db.View(func(tx *bolt.Tx) error {
		if sb := tx.Bucket(strikesBucketName); sb != nil {
			if err := sb.ForEach(func(k, v []byte) error {
				var rec strikeRecord
				if err := json.Unmarshal(v, &rec); err != nil {
					return nil
				}
				if len(rec.Strikes) > 0 {
					loadedStrikes[string(k)] = rec
				}
				return nil
			}); err != nil {
				return err
			}
		}
		if bb := tx.Bucket(bansBucketName); bb != nil {
			if err := bb.ForEach(func(k, v []byte) error {
				var rec banRecord
				if err := json.Unmarshal(v, &rec); err != nil {
					return nil
				}
				if rec.expiredAt(now) {
					expiredBanKeys = append(expiredBanKeys, append([]byte(nil), k...))
					return nil
				}
				loadedBans[string(k)] = rec
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	// open runs before the manager is published or its goroutines start.
	for k, rec := range loadedStrikes {
		if _, exists := m.strikes[k]; !exists {
			m.strikes[k] = rec
		}
	}
	for k, rec := range loadedBans {
		if _, exists := m.bans[k]; !exists {
			m.bans[k] = rec
		}
	}
	m.publishBansLocked()

	if len(expiredBanKeys) > 0 {
		_ = m.db.Update(func(tx *bolt.Tx) error {
			if bb := tx.Bucket(bansBucketName); bb != nil {
				for _, k := range expiredBanKeys {
					_ = bb.Delete(k)
				}
			}
			return nil
		})
	}
	return nil
}

// Writers publish an immutable copy only when the ban table changes. Expired
// entries stop matching immediately and are removed by periodic pruning.
func (m *usageManager) publishBansLocked() {
	if len(m.bans) == 0 {
		m.banSnap.Store(nil)
		return
	}
	snapshot := maps.Clone(m.bans)
	m.banSnap.Store(&snapshot)
}

func (m *usageManager) checkBan(policy, prefix string) (banRecord, bool) {
	snapshot := m.banSnap.Load()
	if snapshot != nil {
		if rec, ok := (*snapshot)[strikeKey(policy, prefix)]; ok && !rec.expiredAt(m.now()) {
			return rec, true
		}
	}
	return banRecord{}, false
}

// activeStrikes returns the number of unexpired strikes recorded for (policy, prefix).
func (m *usageManager) activeStrikes(policy, prefix string, window time.Duration) int {
	policy = normalizePolicyName(policy)
	key := strikeKey(policy, prefix)
	now := m.now()
	m.strikeMu.Lock()
	defer m.strikeMu.Unlock()
	sr, ok := m.strikes[key]
	if !ok || len(sr.Strikes) == 0 {
		return 0
	}
	if window <= 0 {
		return len(sr.Strikes)
	}
	cutoff := now.Add(-window).Unix()
	count := 0
	for i := len(sr.Strikes) - 1; i >= 0; i-- {
		if sr.Strikes[i] < cutoff {
			break
		}
		count++
	}
	return count
}

// recordStrike evaluates a quota breach under strikePolicy. It is idempotent
// inside sp.cooldown so repeated retries during the same 24h breach never
// falsely advance the strike count.
func (m *usageManager) recordStrike(policy, prefix string, sp strikePolicy, ua string) strikeOutcome {
	if !sp.enabled {
		return strikeOutcome{}
	}
	policy = normalizePolicyName(policy)
	key := strikeKey(policy, prefix)
	now := m.now()
	nowUnix := now.Unix()

	m.strikeMu.Lock()
	defer m.strikeMu.Unlock()
	if existing, ok := m.bans[key]; ok && !existing.expiredAt(now) {
		return strikeOutcome{BannedNow: false, Ban: existing}
	}

	sr := m.strikes[key]
	// Prune strikes older than strikeWindow (if bounded).
	if sp.strikeWindow > 0 && len(sr.Strikes) > 0 {
		cutoff := now.Add(-sp.strikeWindow).Unix()
		kept := sr.Strikes
		for len(kept) > 0 && kept[0] < cutoff {
			kept = kept[1:]
		}
		sr.Strikes = kept
	}

	// Enforce cooldown so retries within the same breach window do not double-count.
	if len(sr.Strikes) > 0 {
		last := sr.Strikes[len(sr.Strikes)-1]
		if nowUnix-last < int64(sp.cooldown/time.Second) {
			count := len(sr.Strikes)
			return strikeOutcome{StrikeRecorded: false, StrikeCount: count}
		}
	}

	sr.Strikes = append(sr.Strikes, nowUnix)
	m.strikes[key] = sr
	m.strikeVersion++
	count := len(sr.Strikes)

	outcome := strikeOutcome{
		StrikeRecorded: true,
		StrikeCount:    count,
	}

	var newBan *banRecord
	if count >= sp.threshold {
		ban := banRecord{
			Prefix:    prefix,
			Policy:    policy,
			Scope:     sp.scope,
			BannedAt:  nowUnix,
			Permanent: sp.permanent,
			Strikes:   count,
			Reason:    "quota_repeat_offender",
			LastUA:    truncateUA(ua, 128),
		}
		if !sp.permanent {
			ban.ExpiresAt = now.Add(sp.banDuration).Unix()
		}
		m.bans[key] = ban
		m.publishBansLocked()
		newBan = &ban
		outcome.BannedNow = true
		outcome.Ban = ban
	}

	// Persist immediately so strikes & bans survive abrupt restarts.
	if err := m.persistStrikeAndBan(key, sr, newBan); err != nil && !errors.Is(err, errNoDatabase) {
		m.logPersistenceError(err)
	}
	return outcome
}

// upsertBan records a manual ban in memory and bbolt. When persistence is active
// and the database write fails, the in-memory mutation is rolled back and an error
// is returned so callers never report a failed durable write as success.
func (m *usageManager) upsertBan(rec banRecord) (bool, error) {
	key := strikeKey(rec.Policy, rec.Prefix)
	m.strikeMu.Lock()
	defer m.strikeMu.Unlock()
	prev, hadPrev := m.bans[key]
	m.bans[key] = rec
	if err := m.persistStrikeAndBan(key, strikeRecord{}, &rec); err != nil {
		if errors.Is(err, errNoDatabase) {
			m.strikeVersion++
			m.publishBansLocked()
			return false, nil
		}
		if hadPrev {
			m.bans[key] = prev
		} else {
			delete(m.bans, key)
		}
		m.logPersistenceError(err)
		return false, err
	}
	m.strikeVersion++
	m.publishBansLocked()
	return true, nil
}

// removeBan removes matching ban entries (and optionally strike histories) from
// memory and bbolt, returning the logical ban keys removed, strike keys cleared,
// whether the deletion was durably persisted, and any database error.
func (m *usageManager) removeBan(policy, prefix string, clearStrikes bool) ([]string, []string, bool, error) {
	m.strikeMu.Lock()
	defer m.strikeMu.Unlock()
	prevBans := make(map[string]banRecord)
	prevStrikes := make(map[string]strikeRecord)
	var removedBanKeys []string
	var clearedStrikeKeys []string
	if policy == "" {
		for k, rec := range m.bans {
			if rec.Prefix == prefix {
				prevBans[k] = rec
				removedBanKeys = append(removedBanKeys, k)
			}
		}
		if clearStrikes {
			for k, sr := range m.strikes {
				if strings.HasSuffix(k, "\x00"+prefix) {
					prevStrikes[k] = sr
					clearedStrikeKeys = append(clearedStrikeKeys, k)
				}
			}
		}
	} else {
		key := strikeKey(policy, prefix)
		if rec, ok := m.bans[key]; ok {
			prevBans[key] = rec
			removedBanKeys = append(removedBanKeys, key)
		}
		if clearStrikes {
			if sr, ok := m.strikes[key]; ok {
				prevStrikes[key] = sr
				clearedStrikeKeys = append(clearedStrikeKeys, key)
			}
		}
	}

	if len(removedBanKeys) == 0 && len(clearedStrikeKeys) == 0 && !clearStrikes {
		return nil, nil, m.persistent.Load(), nil
	}

	persisted := true
	err := m.updateDB(func(tx *bolt.Tx) error {
		bb := tx.Bucket(bansBucketName)
		sb := tx.Bucket(strikesBucketName)
		for _, k := range removedBanKeys {
			if bb != nil {
				if err := bb.Delete([]byte(k)); err != nil {
					return err
				}
			}
		}
		if clearStrikes && sb != nil {
			for _, k := range clearedStrikeKeys {
				if err := sb.Delete([]byte(k)); err != nil {
					return err
				}
			}
			if policy != "" {
				if err := sb.Delete([]byte(strikeKey(policy, prefix))); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errNoDatabase) {
			persisted = false
		} else {
			m.logPersistenceError(err)
			return nil, nil, false, err
		}
	}

	for _, k := range removedBanKeys {
		delete(m.bans, k)
	}
	for _, k := range clearedStrikeKeys {
		delete(m.strikes, k)
	}
	if len(removedBanKeys) > 0 || len(clearedStrikeKeys) > 0 {
		m.strikeVersion++
		m.publishBansLocked()
	}
	return removedBanKeys, clearedStrikeKeys, persisted, nil
}

func (m *usageManager) listBans(policy string, now time.Time) []banRecord {
	snapshot := m.banSnap.Load()
	if snapshot == nil {
		return nil
	}
	out := make([]banRecord, 0, len(*snapshot))
	for _, rec := range *snapshot {
		if rec.expiredAt(now) {
			continue
		}
		if policy != "" && rec.Policy != policy {
			continue
		}
		out = append(out, rec)
	}
	return out
}

func (m *usageManager) activeBansCount(policy string) int {
	now := m.now()
	policy = normalizePolicyName(policy)
	snapshot := m.banSnap.Load()
	if snapshot == nil {
		return 0
	}
	n := 0
	for _, rec := range *snapshot {
		if rec.Policy == policy && !rec.expiredAt(now) {
			n++
		}
	}
	return n
}

func (m *usageManager) persistStrikeAndBan(key string, sr strikeRecord, ban *banRecord) error {
	return m.updateDB(func(tx *bolt.Tx) error {
		if len(sr.Strikes) > 0 {
			sb, err := tx.CreateBucketIfNotExists(strikesBucketName)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(sr)
			if err != nil {
				return err
			}
			if err := sb.Put([]byte(key), raw); err != nil {
				return err
			}
		}
		if ban != nil {
			bb, err := tx.CreateBucketIfNotExists(bansBucketName)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(*ban)
			if err != nil {
				return err
			}
			if err := bb.Put([]byte(key), raw); err != nil {
				return err
			}
		}
		return nil
	})
}

func (m *usageManager) deleteBanKey(key string) {
	err := m.updateDB(func(tx *bolt.Tx) error {
		if bb := tx.Bucket(bansBucketName); bb != nil {
			return bb.Delete([]byte(key))
		}
		return nil
	})
	if err != nil && !errors.Is(err, errNoDatabase) {
		m.logPersistenceError(err)
	}
}

func (m *usageManager) pruneExpiredBans(now time.Time) {
	m.strikeMu.Lock()
	defer m.strikeMu.Unlock()
	var expired []string
	for k, rec := range m.bans {
		if rec.expiredAt(now) {
			delete(m.bans, k)
			expired = append(expired, k)
		}
	}
	if len(expired) > 0 {
		m.strikeVersion++
		m.publishBansLocked()
	}
	for _, key := range expired {
		m.deleteBanKey(key)
	}
}

func truncateUA(ua string, max int) string {
	if len(ua) <= max {
		return ua
	}
	return ua[:max]
}

// snapshotStrikesAndBansLocked replaces both tables in a rotation snapshot.
// The caller holds strikeMu, not any usage shard lock.
func (m *usageManager) snapshotStrikesAndBansLocked(db *bolt.DB, now time.Time) error {
	return db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{strikesBucketName, bansBucketName} {
			if tx.Bucket(name) != nil {
				if err := tx.DeleteBucket(name); err != nil {
					return err
				}
			}
		}
		sb, err := tx.CreateBucketIfNotExists(strikesBucketName)
		if err != nil {
			return err
		}
		for k, v := range m.strikes {
			raw, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if err := sb.Put([]byte(k), raw); err != nil {
				return err
			}
		}
		bb, err := tx.CreateBucketIfNotExists(bansBucketName)
		if err != nil {
			return err
		}
		for k, v := range m.bans {
			if v.expiredAt(now) {
				continue
			}
			raw, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if err := bb.Put([]byte(k), raw); err != nil {
				return err
			}
		}
		return nil
	})
}

func parseIntegerArgument(dispenser *caddyfile.Dispenser) (int, error) {
	if !dispenser.NextArg() {
		return 0, dispenser.ArgErr()
	}
	value, err := strconv.Atoi(dispenser.Val())
	if err != nil {
		return 0, dispenser.Errf("invalid integer %q: %v", dispenser.Val(), err)
	}
	if dispenser.NextArg() {
		return 0, dispenser.ArgErr()
	}
	return value, nil
}

func logBanFields(ban banRecord) []zap.Field {
	return []zap.Field{
		zap.String("policy", ban.Policy),
		zap.String("client_prefix", ban.Prefix),
		zap.String("ban_scope", ban.Scope),
		zap.Bool("permanent", ban.Permanent),
		zap.Int64("expires_at", ban.ExpiresAt),
		zap.Int("strike_count", ban.Strikes),
	}
}
