package argus

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func init() {
	caddy.RegisterModule(new(Argus))
	httpcaddyfile.RegisterHandlerDirective("argus", parseArgusCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("argus", httpcaddyfile.Before, "redir")
}

// argusRuntime is an immutable provisioned snapshot read lock-free by ServeHTTP
// so concurrent Cleanup() during Caddy reloads never races in-flight requests.
type argusRuntime struct {
	app               *App
	logger            *zap.Logger
	decisions         *decisionLogger
	metrics           argusMetrics
	ipBlacklist       *ipSet
	ipWhitelist       *ipSet
	dnsBlacklist      *dnsSet
	mmdbHandlers      []activeMMDB
	rules             *ruleSet
	enforceGlobalBans bool
	anomalyThreshold  int
	now               func() time.Time
}

// Argus is a lean, request-only Caddy HTTP security middleware. It never buffers
// request bodies and never wraps http.ResponseWriter, preserving Linux
// sendfile(2) on allowed static file downloads.
type Argus struct {
	RuleFiles        []string     `json:"rule_files,omitempty"`
	IPBlacklistFile  string       `json:"ip_blacklist_file,omitempty"`
	IPWhitelistFile  string       `json:"ip_whitelist_file,omitempty"`
	IPWhitelist      []string     `json:"ip_whitelist,omitempty"`
	DNSBlacklistFile string       `json:"dns_blacklist_file,omitempty"`
	MMDBs            []MMDBConfig `json:"mmdbs,omitempty"`

	EnforceRulesForWhitelist bool          `json:"enforce_rules_for_whitelist,omitempty"`
	TrustCaddyClientIP       bool          `json:"trust_caddy_client_ip,omitempty"`
	AnomalyThreshold         int           `json:"anomaly_threshold,omitempty"`
	UseDynamicBans           *bool         `json:"use_dynamic_bans,omitempty"`
	LogPath                  string        `json:"log_path,omitempty"`
	LogSeverity              string        `json:"log_severity,omitempty"`
	LogJSON                  bool          `json:"log_json,omitempty"`
	LogRoll                  LogRollConfig `json:"log_roll,omitempty"`
	RedactSensitiveData      bool          `json:"redact_sensitive_data,omitempty"`

	app               *App
	logger            *zap.Logger
	decisions         *decisionLogger
	metrics           argusMetrics
	ipBlacklist       *ipSet
	ipBlacklistKey    string
	ipWhitelist       *ipSet
	ipWhitelistKey    string
	dnsBlacklist      *dnsSet
	dnsBlacklistKey   string
	mmdbHandlers      []activeMMDB
	rules             *ruleSet
	rulesKey          string
	enforceGlobalBans bool
	now               func() time.Time
	rt                atomic.Pointer[argusRuntime]
}

type activeMMDB struct {
	cfg    MMDBConfig
	reader *mmdbReader
	key    string
}

type accessLogFieldSetter interface {
	Set(zap.Field)
}

var (
	_ accessLogFieldSetter        = (*caddyhttp.ExtraLogFields)(nil)
	_ caddy.Module                = (*Argus)(nil)
	_ caddy.Provisioner           = (*Argus)(nil)
	_ caddy.Validator             = (*Argus)(nil)
	_ caddy.CleanerUpper          = (*Argus)(nil)
	_ caddyfile.Unmarshaler       = (*Argus)(nil)
	_ caddyhttp.MiddlewareHandler = (*Argus)(nil)
)

// CaddyModule returns the Caddy module information.
func (*Argus) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.argus",
		New: func() caddy.Module { return new(Argus) },
	}
}

func parseArgusCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	m := new(Argus)
	if err := m.UnmarshalCaddyfile(h.Dispenser); err != nil {
		return nil, err
	}
	return m, nil
}

// UnmarshalCaddyfile parses an `argus` directive block.
func (m *Argus) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		return d.ArgErr()
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "rule_file":
			if !d.NextArg() {
				return d.ArgErr()
			}
			m.RuleFiles = append(m.RuleFiles, d.Val())
			if d.NextArg() {
				return d.ArgErr()
			}
		case "trust_caddy_client_ip":
			if err := parseBoolFlag(d, &m.TrustCaddyClientIP); err != nil {
				return err
			}
		case "enforce_rules_for_whitelist":
			if err := parseBoolFlag(d, &m.EnforceRulesForWhitelist); err != nil {
				return err
			}
		case "ip_blacklist_file":
			if !d.NextArg() {
				return d.ArgErr()
			}
			m.IPBlacklistFile = d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}
		case "ip_whitelist_file":
			if !d.NextArg() {
				return d.ArgErr()
			}
			m.IPWhitelistFile = d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}
		case "whitelist_ip":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}
			m.IPWhitelist = append(m.IPWhitelist, args...)
		case "dns_blacklist_file":
			if !d.NextArg() {
				return d.ArgErr()
			}
			m.DNSBlacklistFile = d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}
		case "mmdb":
			mc, err := parseMMDBCaddyfile(d)
			if err != nil {
				return err
			}
			m.MMDBs = append(m.MMDBs, mc)
		case "anomaly_threshold":
			v, err := parseIntegerArgument(d)
			if err != nil {
				return err
			}
			m.AnomalyThreshold = v
		case "use_dynamic_bans":
			if !d.NextArg() {
				return d.ArgErr()
			}
			b, err := strconv.ParseBool(d.Val())
			if err != nil {
				return d.Errf("invalid use_dynamic_bans value %q: %v", d.Val(), err)
			}
			m.UseDynamicBans = &b
			if d.NextArg() {
				return d.ArgErr()
			}
		case "log_path":
			if !d.NextArg() {
				return d.ArgErr()
			}
			m.LogPath = d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}
		case "log_severity":
			if !d.NextArg() {
				return d.ArgErr()
			}
			m.LogSeverity = d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}
		case "log_json":
			if err := parseBoolFlag(d, &m.LogJSON); err != nil {
				return err
			}
		case "log_roll":
			lr, err := parseLogRollCaddyfile(d)
			if err != nil {
				return err
			}
			m.LogRoll = lr
		case "redact_sensitive_data":
			if err := parseBoolFlag(d, &m.RedactSensitiveData); err != nil {
				return err
			}
		default:
			return d.Errf("unrecognized argus directive: %s", d.Val())
		}
	}
	return nil
}

// A bare switch enables it; an optional explicit boolean overrides the default.
func parseBoolFlag(d *caddyfile.Dispenser, dest *bool) error {
	name := d.Val()
	if !d.NextArg() {
		*dest = true
		return nil
	}
	v, err := strconv.ParseBool(d.Val())
	if err != nil {
		return d.Errf("invalid %s value %q: %v", name, d.Val(), err)
	}
	if d.NextArg() {
		return d.ArgErr()
	}
	*dest = v
	return nil
}

func parseMMDBCaddyfile(d *caddyfile.Dispenser) (MMDBConfig, error) {
	var mc MMDBConfig
	if !d.NextArg() {
		return mc, d.Err("mmdb requires a name argument (e.g. `mmdb bandream { ... }`)")
	}
	mc.Name = d.Val()
	if d.NextArg() {
		mc.DBPath = d.Val()
		if d.NextArg() {
			return mc, d.ArgErr()
		}
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "db_path":
			if !d.NextArg() {
				return mc, d.ArgErr()
			}
			mc.DBPath = d.Val()
			if d.NextArg() {
				return mc, d.ArgErr()
			}
		case "database_type":
			if !d.NextArg() {
				return mc, d.ArgErr()
			}
			mc.DatabaseType = d.Val()
			if d.NextArg() {
				return mc, d.ArgErr()
			}
		case "field":
			if !d.NextArg() {
				return mc, d.ArgErr()
			}
			mc.Field = d.Val()
			if d.NextArg() {
				return mc, d.ArgErr()
			}
		case "expiry_field":
			if !d.NextArg() {
				return mc, d.ArgErr()
			}
			mc.ExpiryField = d.Val()
			if d.NextArg() {
				return mc, d.ArgErr()
			}
		case "delimiter":
			if !d.NextArg() {
				return mc, d.ArgErr()
			}
			mc.Delimiter = d.Val()
			if d.NextArg() {
				return mc, d.ArgErr()
			}
		case "mode":
			if !d.NextArg() {
				return mc, d.ArgErr()
			}
			mc.Mode = strings.ToLower(d.Val())
			if d.NextArg() {
				return mc, d.ArgErr()
			}
		case "match_prefix":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return mc, d.ArgErr()
			}
			mc.MatchPrefixes = append(mc.MatchPrefixes, args...)
		case "match_value":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return mc, d.ArgErr()
			}
			mc.MatchValues = append(mc.MatchValues, args...)
		case "ignore_prefix":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return mc, d.ArgErr()
			}
			mc.IgnorePrefixes = append(mc.IgnorePrefixes, args...)
		case "ignore_value":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return mc, d.ArgErr()
			}
			mc.IgnoreValues = append(mc.IgnoreValues, args...)
		case "invert":
			if err := parseBoolFlag(d, &mc.Invert); err != nil {
				return mc, err
			}
		case "var_prefix":
			if !d.NextArg() {
				return mc, d.ArgErr()
			}
			mc.VarPrefix = d.Val()
			if d.NextArg() {
				return mc, d.ArgErr()
			}
		case "status_code":
			v, err := parseIntegerArgument(d)
			if err != nil {
				return mc, err
			}
			mc.StatusCode = v
		default:
			return mc, d.Errf("unrecognized mmdb option: %s", d.Val())
		}
	}
	return mc, nil
}

func parseLogRollCaddyfile(d *caddyfile.Dispenser) (LogRollConfig, error) {
	var lr LogRollConfig
	if d.NextArg() {
		if strings.EqualFold(d.Val(), "disabled") {
			lr.Disabled = true
			if d.NextArg() {
				return lr, d.ArgErr()
			}
			return lr, nil
		}
		return lr, d.Errf("unexpected log_roll argument %q (expected 'disabled' or block)", d.Val())
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "size_mb":
			v, err := parseIntegerArgument(d)
			if err != nil {
				return lr, err
			}
			lr.SizeMB = v
		case "keep":
			v, err := parseIntegerArgument(d)
			if err != nil {
				return lr, err
			}
			lr.Keep = v
		case "keep_days":
			v, err := parseIntegerArgument(d)
			if err != nil {
				return lr, err
			}
			lr.KeepDays = v
		case "compression":
			if !d.NextArg() {
				return lr, d.ArgErr()
			}
			switch strings.ToLower(d.Val()) {
			case "none", "gzip", "zstd":
				lr.Compress = strings.ToLower(d.Val())
			default:
				return lr, d.Errf("unsupported log_roll compression %q", d.Val())
			}
			if d.NextArg() {
				return lr, d.ArgErr()
			}
		default:
			return lr, d.Errf("unrecognized log_roll option: %s", d.Val())
		}
	}
	return lr, nil
}

// Validate checks Argus configuration syntax and invariants.
func (m *Argus) Validate() error {
	if m.AnomalyThreshold < 0 {
		return fmt.Errorf("argus anomaly_threshold must not be negative, got %d", m.AnomalyThreshold)
	}
	if m.LogRoll.SizeMB < 0 || m.LogRoll.Keep < 0 || m.LogRoll.KeepDays < 0 {
		return errors.New("argus log_roll size_mb, keep, and keep_days must not be negative")
	}
	seenMMDB := make(map[string]struct{}, len(m.MMDBs))
	for i := range m.MMDBs {
		if err := m.MMDBs[i].normalizeAndValidate(); err != nil {
			return err
		}
		if _, dup := seenMMDB[m.MMDBs[i].Name]; dup {
			return fmt.Errorf("duplicate mmdb name %q", m.MMDBs[i].Name)
		}
		seenMMDB[m.MMDBs[i].Name] = struct{}{}
	}
	return nil
}

// Provision initializes hot-reloadable lists, rules, MMDB readers, metrics,
// and decision-only event logging.
func (m *Argus) Provision(ctx caddy.Context) error {
	m.logger = ctx.Logger(m)
	if m.now == nil {
		m.now = time.Now
	}
	if err := m.Validate(); err != nil {
		return err
	}
	// Leave AnomalyThreshold == 0 unset so rule-file defaults.anomaly_threshold
	// can take effect before falling back to defaultAnomalyThreshold (10).
	m.enforceGlobalBans = m.UseDynamicBans == nil || *m.UseDynamicBans
	m.app = acquireApp(ctx)

	dl, err := m.app.newDecisionLogger(m.LogPath, m.LogSeverity, m.LogRoll, m.RedactSensitiveData, m.logger)
	if err != nil {
		return err
	}
	m.decisions = dl

	reg := ctx.GetMetricsRegistry()
	if _, err := registerAppMetrics(reg, m.app); err != nil {
		_ = m.Cleanup()
		return err
	}
	metrics, err := registerArgusMetrics(reg)
	if err != nil {
		_ = m.Cleanup()
		return err
	}
	m.metrics = metrics

	if m.IPWhitelistFile != "" || len(m.IPWhitelist) > 0 {
		set, key, err := m.app.AcquireIPSet("ip_whitelist", m.IPWhitelistFile, m.IPWhitelist, true)
		if err != nil {
			_ = m.Cleanup()
			return err
		}
		m.ipWhitelist = set
		m.ipWhitelistKey = key
	}

	if m.IPBlacklistFile != "" {
		set, key, err := m.app.AcquireIPSet("ip_blacklist", m.IPBlacklistFile, nil, false)
		if err != nil {
			_ = m.Cleanup()
			return err
		}
		m.ipBlacklist = set
		m.ipBlacklistKey = key
	}

	if m.DNSBlacklistFile != "" {
		ds, key, err := m.app.AcquireDNSSet(m.DNSBlacklistFile)
		if err != nil {
			_ = m.Cleanup()
			return err
		}
		m.dnsBlacklist = ds
		m.dnsBlacklistKey = key
	}

	for _, mc := range m.MMDBs {
		reader, key, err := m.app.acquireMMDB(mc.DBPath, mc.DatabaseType, mc.Name)
		if err != nil {
			_ = m.Cleanup()
			return err
		}
		m.mmdbHandlers = append(m.mmdbHandlers, activeMMDB{
			cfg:    mc,
			reader: reader,
			key:    key,
		})
	}

	if len(m.RuleFiles) > 0 {
		rs, key, err := m.app.AcquireRuleSet(m.RuleFiles)
		if err != nil {
			_ = m.Cleanup()
			return err
		}
		m.rules = rs
		m.rulesKey = key
	}

	m.rt.Store(&argusRuntime{
		app:               m.app,
		logger:            m.logger,
		decisions:         m.decisions,
		metrics:           m.metrics,
		ipBlacklist:       m.ipBlacklist,
		ipWhitelist:       m.ipWhitelist,
		dnsBlacklist:      m.dnsBlacklist,
		mmdbHandlers:      append([]activeMMDB(nil), m.mmdbHandlers...),
		rules:             m.rules,
		enforceGlobalBans: m.enforceGlobalBans,
		anomalyThreshold:  m.AnomalyThreshold,
		now:               m.now,
	})

	m.logger.Info("Argus handler provisioned",
		zap.Int("rules", m.rules.Count()),
		zap.Int64("ip_blacklist_entries", m.ipBlacklist.Count()),
		zap.Int64("ip_whitelist_entries", m.ipWhitelist.Count()),
		zap.Int64("dns_blacklist_entries", m.dnsBlacklist.Count()),
		zap.Int("mmdbs", len(m.mmdbHandlers)),
		zap.Bool("dynamic_bans_enabled", m.enforceGlobalBans),
	)
	return nil
}

// Cleanup releases shared list/MMDB references, watchers, and the decision log file.
func (m *Argus) Cleanup() error {
	var firstErr error
	if m.rules != nil {
		m.app.ReleaseRuleSet(m.rulesKey)
		m.rulesKey = ""
		m.rules = nil
	}
	if m.app != nil {
		if m.ipBlacklist != nil {
			m.app.ReleaseIPSet(m.ipBlacklistKey, m.ipBlacklist)
			m.ipBlacklist = nil
			m.ipBlacklistKey = ""
		}
		if m.ipWhitelist != nil {
			m.app.ReleaseIPSet(m.ipWhitelistKey, m.ipWhitelist)
			m.ipWhitelist = nil
			m.ipWhitelistKey = ""
		}
		if m.dnsBlacklist != nil {
			m.app.ReleaseDNSSet(m.dnsBlacklistKey)
			m.dnsBlacklist = nil
			m.dnsBlacklistKey = ""
		}
		for _, entry := range m.mmdbHandlers {
			m.app.releaseMMDB(entry.key, entry.cfg.Name)
		}
		m.mmdbHandlers = nil
	}
	if m.decisions != nil {
		if err := m.decisions.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		m.decisions = nil
	}
	return firstErr
}

func (m *Argus) runtime() *argusRuntime {
	if rt := m.rt.Load(); rt != nil {
		return rt
	}
	logger := m.logger
	if logger == nil {
		logger = zap.NewNop()
	}
	nowFn := m.now
	if nowFn == nil {
		nowFn = time.Now
	}
	rt := &argusRuntime{
		app:               m.app,
		logger:            logger,
		decisions:         m.decisions,
		metrics:           m.metrics,
		ipBlacklist:       m.ipBlacklist,
		ipWhitelist:       m.ipWhitelist,
		dnsBlacklist:      m.dnsBlacklist,
		mmdbHandlers:      append([]activeMMDB(nil), m.mmdbHandlers...),
		rules:             m.rules,
		enforceGlobalBans: m.enforceGlobalBans,
		anomalyThreshold:  m.AnomalyThreshold,
		now:               nowFn,
	}
	if m.rt.CompareAndSwap(nil, rt) {
		return rt
	}
	return m.rt.Load()
}

// ServeHTTP inspects request metadata only and passes the original
// http.ResponseWriter untouched to `next` when allowed (preserving sendfile).
func (m *Argus) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	rt := m.runtime()
	if rt == nil {
		return next.ServeHTTP(w, r)
	}
	if rt.app != nil {
		if !rt.app.retain() {
			return next.ServeHTTP(w, r)
		}
		defer func() { _ = rt.app.release() }()
	}

	addr, addrErr := clientAddress(r, m.TrustCaddyClientIP)
	clientIP := ""
	if addrErr == nil {
		clientIP = addr.String()
	}

	whitelisted := addrErr == nil && rt.ipWhitelist.Contains(addr)
	if whitelisted {
		// Record membership even when a subsequent rule denies the request.
		if fields, ok := r.Context().Value(caddyhttp.ExtraLogFieldsCtxKey).(accessLogFieldSetter); ok {
			fields.Set(zap.Bool("whitelisted", true))
		}
		if !m.EnforceRulesForWhitelist {
			return next.ServeHTTP(w, r)
		}
	}

	now := rt.now()
	var mmdbResults map[string]mmdbMatch

	if !whitelisted && addrErr == nil {
		// 1. Static IP/CIDR blacklist.
		if rt.ipBlacklist.Contains(addr) {
			return rt.reject(w, r, http.StatusForbidden, "Forbidden\n", securityEvent{
				Level:     zapcore.WarnLevel,
				Msg:       "request blocked by IP blacklist",
				Component: "argus",
				Action:    "block",
				RuleID:    "ip_blacklist",
				Reason:    "ip_blacklist",
				ClientIP:  clientIP,
				Status:    http.StatusForbidden,
			})
		}

		// 2. Shared dynamic global strike bans (issued by bandwidth_quota or Admin API).
		if rt.enforceGlobalBans && rt.app != nil {
			if ban, ok := rt.app.CheckGlobalBan(addr, now); ok {
				return rt.reject(w, r, http.StatusForbidden, "Forbidden\n", securityEvent{
					Level:        zapcore.WarnLevel,
					Msg:          "request blocked by dynamic repeat-offender ban",
					Component:    "argus",
					Action:       "block",
					RuleID:       "quota_global_ban:" + ban.Policy,
					Reason:       ban.Reason,
					MetricReason: "quota_global_ban",
					ClientIP:     clientIP,
					Status:       http.StatusForbidden,
					Extra: []zap.Field{
						zap.String("policy", ban.Policy),
						zap.String("client_prefix", ban.Prefix),
						zap.Bool("permanent", ban.Permanent),
						zap.Int64("expires_at", ban.ExpiresAt),
					},
				})
			}
		}

		// 3. General MMDB lookups (monitor or enforce).
		for _, entry := range rt.mmdbHandlers {
			rec, err := entry.reader.Lookup(addr)
			if err != nil {
				rt.logger.Warn("MMDB lookup error",
					zap.String("mmdb", entry.cfg.Name),
					zap.String("client_ip", clientIP),
					zap.Error(err),
				)
				continue
			}
			eval := entry.cfg.evaluateAt(rec, now)
			if eval.MalformedExpiry {
				rt.logger.Warn("MMDB entry has malformed expiry_field; treating as permanent",
					zap.String("mmdb", entry.cfg.Name),
					zap.String("expiry_field", entry.cfg.ExpiryField),
					zap.String("client_ip", clientIP),
				)
			}
			if !eval.Matched {
				continue
			}
			if mmdbResults == nil {
				mmdbResults = make(map[string]mmdbMatch, len(rt.mmdbHandlers))
			}
			mmdbResults[entry.cfg.Name] = eval
			varPrefix := entry.cfg.VarPrefix
			caddyhttp.SetVar(r.Context(), varPrefix+"_matched", true)
			caddyhttp.SetVar(r.Context(), varPrefix+"_values", eval.ValuesStr)
			comp := "mmdb:" + entry.cfg.Name
			ruleID := "mmdb:" + entry.cfg.Name
			if eval.ShouldEnforce {
				caddyhttp.SetVar(r.Context(), varPrefix+"_action", "block")
				return rt.reject(w, r, entry.cfg.StatusCode, "Forbidden\n", securityEvent{
					Level:        zapcore.WarnLevel,
					Msg:          "request blocked by MMDB lookup",
					Component:    comp,
					Action:       "block",
					RuleID:       ruleID,
					Reason:       eval.ValuesStr,
					MetricReason: eval.MetricReason,
					ClientIP:     clientIP,
					Status:       entry.cfg.StatusCode,
					Extra: []zap.Field{
						zap.String("mmdb_name", entry.cfg.Name),
						zap.Strings("mmdb_values", eval.Values),
					},
				})
			}
			caddyhttp.SetVar(r.Context(), varPrefix+"_action", "monitor")
			rt.metrics.inc(comp, "monitor", eval.MetricReason)
			rt.decisions.Log(r, securityEvent{
				Level:     zapcore.InfoLevel,
				Msg:       "MMDB match (monitor mode)",
				Component: comp,
				Action:    "monitor",
				RuleID:    ruleID,
				Reason:    eval.ValuesStr,
				ClientIP:  clientIP,
				Status:    0,
				Extra: []zap.Field{
					zap.String("mmdb_name", entry.cfg.Name),
					zap.Strings("mmdb_values", eval.Values),
				},
			})
		}

		// 4. DNS / Host header blacklist.
		if rt.dnsBlacklist.Contains(r.Host) {
			return rt.reject(w, r, http.StatusForbidden, "Forbidden\n", securityEvent{
				Level:     zapcore.WarnLevel,
				Msg:       "request blocked by DNS blacklist",
				Component: "argus",
				Action:    "block",
				RuleID:    "dns_blacklist",
				Reason:    "dns_blacklist",
				ClientIP:  clientIP,
				Status:    http.StatusForbidden,
			})
		}
	}

	// 5. Request-metadata and cross-signal rule evaluation.
	if rt.rules != nil {
		evalCtx := &ruleEvalContext{
			req:         r,
			addr:        addr,
			hasAddr:     addrErr == nil,
			now:         now,
			mmdbResults: mmdbResults,
			app:         rt.app,
		}
		eval := rt.rules.EvaluateContext(evalCtx, rt.anomalyThreshold)
		// Publish after evaluation so metadata cannot change later predicates.
		for key, values := range eval.Extra {
			caddyhttp.SetVar(r.Context(), "argus_extra."+key, values)
		}
		for _, mon := range eval.Monitored {
			reason := "rule_monitor"
			switch mon.mode {
			case ruleActionSetVar:
				reason = "rule_set_var"
			case ruleActionAllow:
				reason = "rule_allow"
			case ruleModeScore:
				reason = "rule_score"
			}
			rt.metrics.inc("argus", "monitor", reason)
			rt.decisions.Log(r, securityEvent{
				Level:     zapcore.InfoLevel,
				Msg:       "request matched Argus rule (monitor mode)",
				Component: "argus",
				Action:    "monitor",
				RuleID:    mon.raw.ID,
				RuleExtra: mon.extra,
				Reason:    reason,
				ClientIP:  clientIP,
				Score:     mon.raw.Score,
			})
		}
		if eval.Blocked && eval.MatchedRule != nil {
			return rt.reject(w, r, eval.StatusCode, "Forbidden\n", securityEvent{
				Level:        zapcore.WarnLevel,
				Msg:          "request blocked by Argus rule",
				Component:    "argus",
				Action:       "block",
				RuleID:       eval.MatchedRule.raw.ID,
				RuleExtra:    eval.MatchedRule.extra,
				Reason:       "rule_match",
				MetricReason: "rule_match",
				ClientIP:     clientIP,
				Status:       eval.StatusCode,
				Score:        eval.TotalScore,
			})
		}
	}

	// Pass original ResponseWriter directly so file_server preserves sendfile(2).
	return next.ServeHTTP(w, r)
}

func (rt *argusRuntime) reject(w http.ResponseWriter, r *http.Request, status int, body string, ev securityEvent) error {
	reason := ev.MetricReason
	if reason == "" {
		reason = ev.Reason
	}
	rt.metrics.inc(ev.Component, ev.Action, reason)
	rt.decisions.Log(r, ev)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
	return nil
}
