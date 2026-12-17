package argus

import (
	"fmt"
	"hash/maphash"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oschwald/maxminddb-golang"
	"go.uber.org/zap"
)

const (
	mmdbModeMonitor = "monitor"
	mmdbModeEnforce = "enforce"

	// MMDB files up to 64 MiB are loaded into immutable memory via FromBytes so
	// external in-place overwrites or truncations can never SIGBUS or corrupt live
	// lookups. Larger files use mmap and require atomic rename publication.
	mmdbCopyMaxBytes = 64 << 20
)

// MMDBConfig configures a general MaxMind DB (`.mmdb`) lookup stage inside `argus`.
// It works with any MMDB schema (e.g. BanDream `reasons_str`, GeoIP2/GeoLite2
// `country.iso_code` or `autonomous_system_number`, or custom IP reputation DBs).
type MMDBConfig struct {
	// Name identifies this MMDB lookup in logs, metrics, and default Caddy var names.
	Name string `json:"name"`
	// DBPath is the path to the `.mmdb` file (hot-reloaded on change/atomic rename).
	DBPath string `json:"db_path"`
	// DatabaseType optionally enforces Metadata.DatabaseType on load and hot-reload.
	DatabaseType string `json:"database_type,omitempty"`
	// Field is an optional dot-separated path into the MMDB record map
	// (e.g. "reasons_str", "country.iso_code", "autonomous_system_number").
	// When empty, any non-empty MMDB record is treated as a match.
	Field string `json:"field,omitempty"`
	// ExpiryField is an optional dot-separated path to a Unix timestamp (seconds)
	// or RFC3339 string. Missing or <= 0 means permanent; > 0 and <= now treats
	// the record as expired (not present) before match/invert evaluation.
	ExpiryField string `json:"expiry_field,omitempty"`
	// Delimiter optionally splits extracted string values (e.g. ":" for colon-delimited tags).
	Delimiter string `json:"delimiter,omitempty"`
	// Mode is "monitor" (default: shadow-log + set Caddy vars) or "enforce" (block).
	Mode string `json:"mode,omitempty"`
	// MatchPrefixes restricts matches to extracted values having any of these prefixes.
	MatchPrefixes []string `json:"match_prefixes,omitempty"`
	// MatchValues restricts matches to extracted values equal to any of these values.
	MatchValues []string `json:"match_values,omitempty"`
	// IgnorePrefixes excludes extracted values matching any of these prefixes.
	IgnorePrefixes []string `json:"ignore_prefixes,omitempty"`
	// IgnoreValues excludes extracted values equal to any of these values.
	IgnoreValues []string `json:"ignore_values,omitempty"`
	// Invert negates the match result (e.g. allow-list by country/ASN and match everything else).
	Invert bool `json:"invert,omitempty"`
	// VarPrefix sets the prefix for Caddy request variables:
	//   <prefix>_matched (bool), <prefix>_values (string), <prefix>_action (string).
	// Defaults to Name.
	VarPrefix string `json:"var_prefix,omitempty"`
	// StatusCode is the HTTP status returned when enforced (default 403).
	StatusCode int `json:"status_code,omitempty"`
}

func (c *MMDBConfig) normalizeAndValidate() error {
	if c == nil {
		return nil
	}
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		return fmt.Errorf("mmdb name is required")
	}
	c.DBPath = strings.TrimSpace(c.DBPath)
	if c.DBPath == "" {
		return fmt.Errorf("mmdb %q: db_path is required", c.Name)
	}
	if c.Mode == "" {
		c.Mode = mmdbModeMonitor
	}
	c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	switch c.Mode {
	case mmdbModeMonitor, mmdbModeEnforce:
	default:
		return fmt.Errorf("mmdb %q: mode must be %q or %q, got %q", c.Name, mmdbModeMonitor, mmdbModeEnforce, c.Mode)
	}
	if c.StatusCode == 0 {
		c.StatusCode = 403
	}
	if c.StatusCode < 400 || c.StatusCode > 599 {
		return fmt.Errorf("mmdb %q: status_code must be between 400 and 599, got %d", c.Name, c.StatusCode)
	}
	if strings.TrimSpace(c.VarPrefix) == "" {
		c.VarPrefix = c.Name
	}
	return nil
}

// mmdbMatch is the evaluated result of an MMDB lookup for one request.
type mmdbMatch struct {
	Values          []string
	ValuesStr       string
	MetricReason    string
	Matched         bool
	ShouldEnforce   bool
	MalformedExpiry bool
}

// evaluate applies expiry check, field extraction, ignore/match filters,
// inversion, and mode policy to a decoded MMDB record using time.Now().
func (c *MMDBConfig) evaluate(record any) mmdbMatch {
	return c.evaluateAt(record, time.Now())
}

// evaluateAt evaluates record at the supplied timestamp, ignoring expired entries
// when ExpiryField is configured.
func (c *MMDBConfig) evaluateAt(record any, now time.Time) mmdbMatch {
	malformedExpiry := false
	if c.ExpiryField != "" {
		expired, malformed := checkRecordExpiry(record, c.ExpiryField, now)
		malformedExpiry = malformed
		if expired {
			record = nil
		}
	}
	values := extractMMDBValues(record, c.Field, c.Delimiter)
	filtered := make([]string, 0, len(values))
	for _, v := range values {
		if configuredMatch(v, c.IgnoreValues, c.IgnorePrefixes) != "" {
			continue
		}
		filtered = append(filtered, v)
	}

	hasFilter := len(c.MatchValues) > 0 || len(c.MatchPrefixes) > 0
	metricReason := "mmdb_match"
	var matchedVals []string
	if len(filtered) > 0 {
		if !hasFilter {
			matchedVals = filtered
		} else {
			for _, v := range filtered {
				if match := configuredMatch(v, c.MatchValues, c.MatchPrefixes); match != "" {
					if len(matchedVals) == 0 {
						metricReason = match
					}
					matchedVals = append(matchedVals, v)
				}
			}
		}
	}

	rawHit := len(matchedVals) > 0
	if c.Invert {
		if rawHit {
			return mmdbMatch{Matched: false}
		}
		valStr := joinValues(filtered, c.Delimiter)
		if valStr == "" {
			valStr = "not_matched"
		}
		return mmdbMatch{
			Values:          filtered,
			ValuesStr:       valStr,
			MetricReason:    "mmdb_inverted",
			Matched:         true,
			ShouldEnforce:   c.Mode == mmdbModeEnforce,
			MalformedExpiry: malformedExpiry,
		}
	}

	if !rawHit {
		// If the IP had non-ignored values in the DB, expose them in monitor
		// mode only when no explicit match filter narrowed the trigger.
		return mmdbMatch{Matched: false, MalformedExpiry: malformedExpiry}
	}

	return mmdbMatch{
		Values:          matchedVals,
		ValuesStr:       joinValues(matchedVals, c.Delimiter),
		MetricReason:    metricReason,
		Matched:         true,
		ShouldEnforce:   c.Mode == mmdbModeEnforce,
		MalformedExpiry: malformedExpiry,
	}
}

func joinValues(vals []string, delim string) string {
	if delim == "" {
		delim = ","
	}
	return strings.Join(vals, delim)
}

// extractMMDBValues walks an optional dot-separated field path inside a decoded
// MMDB record and returns stringified leaf values. When fieldPath is empty, any
// non-empty record yields ["matched"].
func extractMMDBValues(record any, fieldPath, delimiter string) []string {
	if isEmptyRecord(record) {
		return nil
	}
	if strings.TrimSpace(fieldPath) == "" {
		return []string{"matched"}
	}
	parts := strings.Split(fieldPath, ".")
	var raw []string
	walkField(record, parts, &raw)
	if len(raw) == 0 {
		return nil
	}
	if delimiter == "" {
		return raw
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		for _, tok := range strings.Split(item, delimiter) {
			tok = strings.TrimSpace(tok)
			if tok != "" {
				out = append(out, tok)
			}
		}
	}
	return out
}

func walkField(cur any, path []string, out *[]string) {
	if cur == nil {
		return
	}
	if len(path) == 0 {
		appendScalar(cur, out)
		return
	}
	switch node := cur.(type) {
	case map[string]any:
		next, ok := node[path[0]]
		if !ok {
			return
		}
		walkField(next, path[1:], out)
	case []any:
		for _, elem := range node {
			walkField(elem, path, out)
		}
	}
}

func appendScalar(v any, out *[]string) {
	switch val := v.(type) {
	case string:
		if s := strings.TrimSpace(val); s != "" {
			*out = append(*out, s)
		}
	case []any:
		for _, elem := range val {
			appendScalar(elem, out)
		}
	case bool:
		*out = append(*out, strconv.FormatBool(val))
	case int:
		*out = append(*out, strconv.Itoa(val))
	case int32:
		*out = append(*out, strconv.FormatInt(int64(val), 10))
	case int64:
		*out = append(*out, strconv.FormatInt(val, 10))
	case uint:
		*out = append(*out, strconv.FormatUint(uint64(val), 10))
	case uint16:
		*out = append(*out, strconv.FormatUint(uint64(val), 10))
	case uint32:
		*out = append(*out, strconv.FormatUint(uint64(val), 10))
	case uint64:
		*out = append(*out, strconv.FormatUint(val, 10))
	case float32:
		*out = append(*out, strconv.FormatFloat(float64(val), 'f', -1, 32))
	case float64:
		*out = append(*out, strconv.FormatFloat(val, 'f', -1, 64))
	default:
		if s := strings.TrimSpace(fmt.Sprint(val)); s != "" {
			*out = append(*out, s)
		}
	}
}

func isEmptyRecord(record any) bool {
	if record == nil {
		return true
	}
	switch v := record.(type) {
	case map[string]any:
		return len(v) == 0
	case []any:
		return len(v) == 0
	case string:
		return strings.TrimSpace(v) == ""
	default:
		return false
	}
}

// checkRecordExpiry inspects expiryField in record and returns (expired, malformed).
// Missing or <= 0 values are permanent (false, false). Present values that cannot
// be parsed as Unix seconds or RFC3339 return (false, true) so callers can warn.
func checkRecordExpiry(record any, expiryField string, now time.Time) (bool, bool) {
	if isEmptyRecord(record) || strings.TrimSpace(expiryField) == "" {
		return false, false
	}
	raw, ok := lookupRawField(record, strings.Split(strings.TrimSpace(expiryField), "."))
	if !ok || raw == nil {
		return false, false
	}
	if s, isStr := raw.(string); isStr && strings.TrimSpace(s) == "" {
		return false, false
	}
	expiresAt, ok := parseExpiryTimestamp(raw)
	if !ok {
		return false, true
	}
	if expiresAt <= 0 {
		return false, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	return expiresAt <= now.Unix(), false
}

func lookupRawField(cur any, path []string) (any, bool) {
	if cur == nil {
		return nil, false
	}
	if len(path) == 0 {
		return cur, true
	}
	switch node := cur.(type) {
	case map[string]any:
		next, ok := node[path[0]]
		if !ok {
			return nil, false
		}
		return lookupRawField(next, path[1:])
	default:
		return nil, false
	}
}

func parseExpiryTimestamp(raw any) (int64, bool) {
	switch v := raw.(type) {
	case int:
		return int64(v), true
	case int32:
		return int64(v), true
	case int64:
		return v, true
	case uint:
		return int64(v), true
	case uint16:
		return int64(v), true
	case uint32:
		return int64(v), true
	case uint64:
		if v > uint64(1<<63-1) {
			return 1<<63 - 1, true
		}
		return int64(v), true
	case float32:
		return int64(v), true
	case float64:
		return int64(v), true
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0, false
		}
		if ts, err := strconv.ParseInt(s, 10, 64); err == nil {
			return ts, true
		}
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t.Unix(), true
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t.Unix(), true
		}
		return 0, false
	default:
		return 0, false
	}
}

// Return only a configured string, never a raw database value, for metrics.
func configuredMatch(val string, exact, prefixes []string) string {
	for _, v := range exact {
		if v != "" && val == v {
			return v
		}
	}
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(val, p) {
			return p
		}
	}
	return ""
}

// Keep neighboring read counters on separate cache lines.
type mmdbStripe struct {
	sync.RWMutex
	_ [64]byte
}

// Lookup holds one stripe through decoding. Writers take all stripes in order
// to drain existing readers before detaching the old mmap.
type mmdbReader struct {
	path         string
	expectedType string
	logger       *zap.Logger

	stripes      [32]mmdbStripe
	seed         maphash.Seed
	closed       bool
	names        map[string]int // configured aliases, guarded by App.mu
	reloadErrors atomic.Uint64
	reader       *maxminddb.Reader
	buildEpoch   atomic.Uint64
	nodeCount    atomic.Uint64

	watcher *fileWatcher
}

func newMMDBReader(path, expectedType string, logger *zap.Logger) (*mmdbReader, error) {
	if logger == nil {
		logger = zap.NewNop()
	}
	r := &mmdbReader{
		path:         path,
		expectedType: expectedType,
		seed:         maphash.MakeSeed(),
		names:        make(map[string]int),
		logger:       logger,
	}
	// Watch before initial load so updates racing startup are never missed.
	w, err := newFileWatcher(path, logger, func() {
		if err := r.reload(); err != nil {
			r.reloadErrors.Add(1)
			r.logger.Warn("MMDB hot-reload failed; keeping previous database",
				zap.String("path", r.path),
				zap.Error(err),
			)
		}
	})
	if err != nil {
		logger.Warn("unable to watch MMDB file for hot-reload",
			zap.String("path", path),
			zap.Error(err),
		)
	} else {
		r.watcher = w
	}
	if err := r.reload(); err != nil {
		if r.watcher != nil {
			r.watcher.Close()
		}
		return nil, err
	}
	return r, nil
}

func (r *mmdbReader) lockAll() {
	for i := range r.stripes {
		r.stripes[i].Lock()
	}
}

func (r *mmdbReader) unlockAll() {
	for i := len(r.stripes) - 1; i >= 0; i-- {
		r.stripes[i].Unlock()
	}
}

func (r *mmdbReader) reload() error {
	info, statErr := os.Stat(r.path)
	if statErr != nil {
		return fmt.Errorf("stat MMDB %q: %w", r.path, statErr)
	}
	var (
		next     *maxminddb.Reader
		err      error
		loadMode = "copy"
	)
	if info.Size() <= mmdbCopyMaxBytes {
		data, readErr := os.ReadFile(r.path)
		if readErr != nil {
			return fmt.Errorf("read MMDB %q: %w", r.path, readErr)
		}
		next, err = maxminddb.FromBytes(data)
		if err != nil {
			return fmt.Errorf("parse MMDB %q: %w", r.path, err)
		}
	} else {
		loadMode = "mmap"
		next, err = maxminddb.Open(r.path)
		if err != nil {
			return fmt.Errorf("open MMDB %q: %w", r.path, err)
		}
	}
	meta := next.Metadata
	if r.expectedType != "" && meta.DatabaseType != r.expectedType {
		_ = next.Close()
		return fmt.Errorf("unexpected MMDB database_type %q in %q (expected %q)", meta.DatabaseType, r.path, r.expectedType)
	}

	r.lockAll()
	if r.closed {
		r.unlockAll()
		_ = next.Close()
		return os.ErrClosed
	}
	old := r.reader
	r.reader = next
	r.buildEpoch.Store(uint64(meta.BuildEpoch))
	r.nodeCount.Store(uint64(meta.NodeCount))
	r.unlockAll()
	if old != nil {
		_ = old.Close()
	}
	r.logger.Info("MMDB loaded",
		zap.String("path", r.path),
		zap.String("load_mode", loadMode),
		zap.String("database_type", meta.DatabaseType),
		zap.Uint("nodes", meta.NodeCount),
		zap.Uint("build_epoch", meta.BuildEpoch),
	)
	return nil
}

// Lookup queries addr in the active MMDB and decodes any matching record into a
// generic value (typically map[string]any). Returns (nil, nil) on a miss.
func (r *mmdbReader) Lookup(addr netip.Addr) (any, error) {
	if r == nil {
		return nil, nil
	}
	ip := net.IP(addr.Unmap().AsSlice())
	stripe := &r.stripes[maphash.Bytes(r.seed, ip)%uint64(len(r.stripes))]
	stripe.RLock()
	defer stripe.RUnlock()
	if r.reader == nil {
		return nil, nil
	}
	var record any
	err := r.reader.Lookup(ip, &record)
	if err != nil {
		return nil, err
	}
	return record, nil
}

func (r *mmdbReader) Close() {
	if r == nil {
		return
	}
	if r.watcher != nil {
		r.watcher.Close()
	}
	r.lockAll()
	r.closed = true
	old := r.reader
	r.reader = nil
	r.unlockAll()
	if old != nil {
		_ = old.Close()
	}
}
