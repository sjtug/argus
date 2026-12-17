// BandwidthQuota implements persistent rolling download-byte quotas with
// optional strike-based repeat-offender auto-banning for Caddy.
package argus

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/dustin/go-humanize"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const accountingChunkSize = 1 << 20

func init() {
	caddy.RegisterModule(new(BandwidthQuota))
	httpcaddyfile.RegisterHandlerDirective("bandwidth_quota", parseBandwidthQuotaCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("bandwidth_quota", httpcaddyfile.Before, "encode")
}

// BandwidthQuotaWindow configures one rolling downloaded-byte quota.
type BandwidthQuotaWindow struct {
	Duration caddy.Duration `json:"duration"`
	Bytes    uint64         `json:"bytes"`
}

// BandwidthQuotaRotation configures periodic rewriting of the state database.
type BandwidthQuotaRotation struct {
	Strategy    string         `json:"strategy"`
	Interval    caddy.Duration `json:"interval,omitempty"`
	Directory   string         `json:"directory,omitempty"`
	Keep        int            `json:"keep,omitempty"`
	Compression string         `json:"compression,omitempty"`
}

// quotaRuntime is an immutable provisioned snapshot read lock-free by ServeHTTP
// so concurrent Cleanup() during Caddy reloads never races in-flight downloads.
type quotaRuntime struct {
	app          *App
	policyName   string
	manager      *usageManager
	windows      []quotaWindow
	strikePolicy strikePolicy
	whitelist    *ipSet
	logger       *zap.Logger
	decisions    *decisionLogger
	metrics      quotaMetrics
	ipv4Prefix   int
	ipv6Prefix   int

	logMu         sync.Mutex
	lastBlockLogs map[string]time.Time
}

// BandwidthQuota enforces rolling downloaded-byte quotas for repository requests
// and optionally auto-bans repeat offenders via StrikeBan.
type BandwidthQuota struct {
	Policy              string                  `json:"policy,omitempty"`
	StatePath           string                  `json:"state_path"`
	TrustCaddyClientIP  bool                    `json:"trust_caddy_client_ip,omitempty"`
	WhitelistFile       string                  `json:"whitelist_file,omitempty"`
	IPv4Prefix          int                     `json:"ipv4_prefix"`
	IPv6Prefix          int                     `json:"ipv6_prefix"`
	Windows             []BandwidthQuotaWindow  `json:"windows"`
	Rotation            *BandwidthQuotaRotation `json:"rotation,omitempty"`
	StrikeBan           *StrikeBanConfig        `json:"strike_ban,omitempty"`
	LogPath             string                  `json:"log_path,omitempty"`
	LogSeverity         string                  `json:"log_severity,omitempty"`
	LogRoll             LogRollConfig           `json:"log_roll,omitempty"`
	RedactSensitiveData bool                    `json:"redact_sensitive_data,omitempty"`

	app          *App
	policyName   string
	manager      *usageManager
	policyView   *quotaPolicyView
	windows      []quotaWindow
	strikePolicy strikePolicy
	whitelist    *ipSet
	whitelistKey string
	logger       *zap.Logger
	decisions    *decisionLogger
	metrics      quotaMetrics
	registryPath string
	rt           atomic.Pointer[quotaRuntime]
}

var (
	_ caddy.Module                = (*BandwidthQuota)(nil)
	_ caddy.Provisioner           = (*BandwidthQuota)(nil)
	_ caddy.Validator             = (*BandwidthQuota)(nil)
	_ caddy.CleanerUpper          = (*BandwidthQuota)(nil)
	_ caddyfile.Unmarshaler       = (*BandwidthQuota)(nil)
	_ caddyhttp.MiddlewareHandler = (*BandwidthQuota)(nil)
)

// CaddyModule returns the Caddy module information.
func (*BandwidthQuota) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.bandwidth_quota",
		New: func() caddy.Module { return new(BandwidthQuota) },
	}
}

func parseBandwidthQuotaCaddyfile(helper httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	handler := new(BandwidthQuota)
	if err := handler.UnmarshalCaddyfile(helper.Dispenser); err != nil {
		return nil, err
	}
	return handler, nil
}

// UnmarshalCaddyfile parses a bandwidth_quota block.
func (h *BandwidthQuota) UnmarshalCaddyfile(dispenser *caddyfile.Dispenser) error {
	dispenser.Next()
	if dispenser.NextArg() {
		return dispenser.ArgErr()
	}
	for nesting := dispenser.Nesting(); dispenser.NextBlock(nesting); {
		switch dispenser.Val() {
		case "policy":
			if !dispenser.NextArg() {
				return dispenser.ArgErr()
			}
			h.Policy = dispenser.Val()
			if dispenser.NextArg() {
				return dispenser.ArgErr()
			}
		case "state_path":
			if !dispenser.NextArg() {
				return dispenser.ArgErr()
			}
			h.StatePath = dispenser.Val()
			if dispenser.NextArg() {
				return dispenser.ArgErr()
			}
		case "whitelist_file":
			if !dispenser.NextArg() {
				return dispenser.ArgErr()
			}
			h.WhitelistFile = dispenser.Val()
			if dispenser.NextArg() {
				return dispenser.ArgErr()
			}
		case "ipv4_prefix":
			value, err := parseIntegerArgument(dispenser)
			if err != nil {
				return err
			}
			h.IPv4Prefix = value
		case "ipv6_prefix":
			value, err := parseIntegerArgument(dispenser)
			if err != nil {
				return err
			}
			h.IPv6Prefix = value
		case "window":
			arguments := dispenser.RemainingArgs()
			if len(arguments) != 2 {
				return dispenser.Err("window requires a duration and byte limit")
			}
			duration, err := caddy.ParseDuration(arguments[0])
			if err != nil {
				return dispenser.Errf("invalid window duration %q: %v", arguments[0], err)
			}
			bytes, err := humanize.ParseBytes(arguments[1])
			if err != nil {
				return dispenser.Errf("invalid window byte limit %q: %v", arguments[1], err)
			}
			h.Windows = append(h.Windows, BandwidthQuotaWindow{Duration: caddy.Duration(duration), Bytes: bytes})
		case "rotation":
			if h.Rotation != nil {
				return dispenser.Err("rotation may only be specified once")
			}
			rotation, err := parseRotationCaddyfile(dispenser)
			if err != nil {
				return err
			}
			h.Rotation = rotation
		case "strike_ban":
			if h.StrikeBan != nil {
				return dispenser.Err("strike_ban may only be specified once")
			}
			sb, err := parseStrikeBanCaddyfile(dispenser)
			if err != nil {
				return err
			}
			h.StrikeBan = sb
		case "log_path":
			if !dispenser.NextArg() {
				return dispenser.ArgErr()
			}
			h.LogPath = dispenser.Val()
			if dispenser.NextArg() {
				return dispenser.ArgErr()
			}
		case "log_severity":
			if !dispenser.NextArg() {
				return dispenser.ArgErr()
			}
			h.LogSeverity = dispenser.Val()
			if dispenser.NextArg() {
				return dispenser.ArgErr()
			}
		case "log_roll":
			lr, err := parseLogRollCaddyfile(dispenser)
			if err != nil {
				return err
			}
			h.LogRoll = lr
		case "redact_sensitive_data":
			if err := parseBoolFlag(dispenser, &h.RedactSensitiveData); err != nil {
				return err
			}
		case "trust_caddy_client_ip":
			if err := parseBoolFlag(dispenser, &h.TrustCaddyClientIP); err != nil {
				return err
			}
		default:
			return dispenser.Errf("unrecognized bandwidth_quota option: %s", dispenser.Val())
		}
	}
	return nil
}

func parseRotationCaddyfile(dispenser *caddyfile.Dispenser) (*BandwidthQuotaRotation, error) {
	if !dispenser.NextArg() {
		return nil, dispenser.Err("rotation requires a strategy: backup or delete")
	}
	rotation := &BandwidthQuotaRotation{Strategy: dispenser.Val()}
	if dispenser.NextArg() {
		return nil, dispenser.ArgErr()
	}
	for nesting := dispenser.Nesting(); dispenser.NextBlock(nesting); {
		switch dispenser.Val() {
		case "interval":
			if !dispenser.NextArg() {
				return nil, dispenser.ArgErr()
			}
			interval, err := caddy.ParseDuration(dispenser.Val())
			if err != nil {
				return nil, dispenser.Errf("invalid rotation interval %q: %v", dispenser.Val(), err)
			}
			rotation.Interval = caddy.Duration(interval)
			if dispenser.NextArg() {
				return nil, dispenser.ArgErr()
			}
		case "directory":
			if !dispenser.NextArg() {
				return nil, dispenser.ArgErr()
			}
			rotation.Directory = dispenser.Val()
			if dispenser.NextArg() {
				return nil, dispenser.ArgErr()
			}
		case "keep":
			value, err := parseIntegerArgument(dispenser)
			if err != nil {
				return nil, err
			}
			rotation.Keep = value
		case "compression":
			if !dispenser.NextArg() {
				return nil, dispenser.ArgErr()
			}
			rotation.Compression = dispenser.Val()
			if dispenser.NextArg() {
				return nil, dispenser.ArgErr()
			}
		default:
			return nil, dispenser.Errf("unrecognized rotation option: %s", dispenser.Val())
		}
	}
	return rotation, nil
}

// Validate validates quota configuration without opening persistent state.
func (h *BandwidthQuota) Validate() error {
	if strings.ContainsAny(h.Policy, "|\x00") {
		return fmt.Errorf("bandwidth_quota policy %q contains forbidden separator", h.Policy)
	}
	if h.StatePath == "" {
		return errors.New("bandwidth_quota state_path is required")
	}
	if h.IPv4Prefix < 0 || h.IPv4Prefix > 32 {
		return fmt.Errorf("bandwidth_quota ipv4_prefix must be between 0 and 32, got %d", h.IPv4Prefix)
	}
	if h.IPv6Prefix < 0 || h.IPv6Prefix > 128 {
		return fmt.Errorf("bandwidth_quota ipv6_prefix must be between 0 and 128, got %d", h.IPv6Prefix)
	}
	if len(h.Windows) == 0 {
		return errors.New("bandwidth_quota requires at least one window")
	}
	seenDurations := make(map[time.Duration]struct{}, len(h.Windows))
	for _, window := range h.Windows {
		duration := time.Duration(window.Duration)
		if duration <= 0 || duration%time.Second != 0 {
			return fmt.Errorf("bandwidth_quota window duration must be a positive whole number of seconds, got %s", duration)
		}
		if duration > minimumRetention {
			return fmt.Errorf("bandwidth_quota window duration must not exceed %s, got %s", minimumRetention, duration)
		}
		if window.Bytes == 0 {
			return errors.New("bandwidth_quota window byte limit must be positive")
		}
		if _, duplicate := seenDurations[duration]; duplicate {
			return fmt.Errorf("bandwidth_quota window duration %s is duplicated", duration)
		}
		seenDurations[duration] = struct{}{}
	}
	if err := h.Rotation.validate(); err != nil {
		return err
	}
	return h.StrikeBan.validate()
}

func (r *BandwidthQuotaRotation) validate() error {
	if r == nil {
		return nil
	}
	strategy := rotationStrategy(r.Strategy)
	if strategy != rotationBackup && strategy != rotationDelete {
		return fmt.Errorf("bandwidth_quota rotation strategy must be %q or %q, got %q", rotationBackup, rotationDelete, r.Strategy)
	}
	interval := time.Duration(r.Interval)
	if interval < 0 || (interval > 0 && interval < minimumRotationInterval) {
		return fmt.Errorf("bandwidth_quota rotation interval must be at least %s, got %s", minimumRotationInterval, interval)
	}
	if r.Keep < 0 {
		return fmt.Errorf("bandwidth_quota rotation keep must not be negative, got %d", r.Keep)
	}
	if r.Compression != "" {
		if _, err := parseCompression(r.Compression); err != nil {
			return fmt.Errorf("bandwidth_quota rotation %w", err)
		}
	}
	if strategy == rotationDelete && (r.Directory != "" || r.Keep != 0 || r.Compression != "") {
		return errors.New("bandwidth_quota rotation directory, keep, and compression only apply to the backup strategy")
	}
	return nil
}

// policy resolves defaults and relative paths into an effective rotationPolicy.
func (r *BandwidthQuotaRotation) policy(statePath string) (rotationPolicy, error) {
	if r == nil {
		return rotationPolicy{}, nil
	}
	policy := rotationPolicy{
		strategy: rotationStrategy(r.Strategy),
		interval: time.Duration(r.Interval),
	}
	if policy.interval == 0 {
		policy.interval = defaultRotationInterval
	}
	if policy.strategy != rotationBackup {
		return policy, nil
	}
	policy.keep = r.Keep
	if policy.keep == 0 {
		policy.keep = defaultBackupKeep
	}
	compression := r.Compression
	if compression == "" {
		compression = compressionZstd
	}
	spec, err := parseCompression(compression)
	if err != nil {
		return rotationPolicy{}, fmt.Errorf("resolve bandwidth quota compression: %w", err)
	}
	policy.compression = spec
	directory := r.Directory
	if directory == "" {
		directory = statePath + ".backups"
	}
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return rotationPolicy{}, fmt.Errorf("resolve bandwidth quota backup directory: %w", err)
	}
	policy.directory = absolute
	return policy, nil
}

// Provision loads hot-reloadable exemptions and acquires the shared usage manager.
func (h *BandwidthQuota) Provision(context caddy.Context) error {
	h.logger = context.Logger(h)
	if err := h.Validate(); err != nil {
		return err
	}
	h.policyName = normalizePolicyName(h.Policy)
	statePath, err := filepath.Abs(h.StatePath)
	if err != nil {
		return fmt.Errorf("resolve bandwidth quota state path: %w", err)
	}
	h.registryPath = statePath
	h.app = acquireApp(context)

	dl, err := h.app.newDecisionLogger(h.LogPath, h.LogSeverity, h.LogRoll, h.RedactSensitiveData, h.logger)
	if err != nil {
		return err
	}
	h.decisions = dl

	if h.WhitelistFile != "" {
		set, key, err := h.app.AcquireIPSet("bandwidth_quota_whitelist", h.WhitelistFile, nil, true)
		if err != nil {
			_ = h.Cleanup()
			return err
		}
		h.whitelist = set
		h.whitelistKey = key
	}

	h.windows = make([]quotaWindow, 0, len(h.Windows))
	retention := time.Duration(0)
	for _, configured := range h.Windows {
		duration := time.Duration(configured.Duration)
		if duration > retention {
			retention = duration
		}
		h.windows = append(h.windows, quotaWindow{
			duration: duration,
			limit:    configured.Bytes,
			label:    duration.String(),
		})
	}
	sp, err := h.StrikeBan.resolve(h.windows)
	if err != nil {
		_ = h.Cleanup()
		return err
	}
	h.strikePolicy = sp

	rotation, err := h.Rotation.policy(statePath)
	if err != nil {
		_ = h.Cleanup()
		return err
	}
	h.manager, err = h.app.AcquireUsageManager(statePath, retention, rotation)
	if err != nil {
		_ = h.Cleanup()
		return err
	}
	h.policyView = &quotaPolicyView{
		policy:       h.policyName,
		ipv4Prefix:   h.IPv4Prefix,
		ipv6Prefix:   h.IPv6Prefix,
		windows:      append([]quotaWindow(nil), h.windows...),
		strikeWindow: h.strikePolicy.strikeWindow,
		whitelist:    h.whitelist,
		manager:      h.manager,
	}
	if err := h.app.RegisterPolicyView(h.policyView); err != nil {
		h.policyView = nil
		_ = h.Cleanup()
		return err
	}
	h.metrics, err = registerMetrics(context.GetMetricsRegistry(), h.app, statePath, h.policyName)
	if err != nil {
		_ = h.Cleanup()
		return err
	}
	h.rt.Store(&quotaRuntime{
		app:           h.app,
		policyName:    h.policyName,
		manager:       h.manager,
		windows:       append([]quotaWindow(nil), h.windows...),
		strikePolicy:  h.strikePolicy,
		whitelist:     h.whitelist,
		logger:        h.logger,
		decisions:     h.decisions,
		metrics:       h.metrics,
		ipv4Prefix:    h.IPv4Prefix,
		ipv6Prefix:    h.IPv6Prefix,
		lastBlockLogs: make(map[string]time.Time),
	})
	h.logger.Info(
		"bandwidth quota enabled",
		zap.String("policy", h.policyName),
		zap.String("state_path", statePath),
		zap.Bool("persistent", h.manager.persistent.Load()),
		zap.Bool("history_loaded", h.manager.loaded.Load()),
		zap.Stringer("rotation", rotation),
		zap.Int("ipv4_prefix", h.IPv4Prefix),
		zap.Int("ipv6_prefix", h.IPv6Prefix),
		zap.Int("windows", len(h.windows)),
		zap.Int64("whitelist_entries", h.whitelist.Count()),
		zap.Bool("strike_ban_enabled", h.strikePolicy.enabled),
	)
	return nil
}

// Cleanup releases the shared usage manager, whitelist watcher, and logger.
func (h *BandwidthQuota) Cleanup() error {
	var firstErr error
	if h.policyView != nil && h.app != nil {
		h.app.UnregisterPolicyView(h.policyView)
		h.policyView = nil
	}
	if h.manager != nil && h.app != nil {
		h.app.ReleaseUsageManager(h.registryPath, h.manager)
		h.manager = nil
	}
	if h.app != nil && h.whitelist != nil {
		h.app.ReleaseIPSet(h.whitelistKey, h.whitelist)
		h.whitelist = nil
		h.whitelistKey = ""
	}
	if h.decisions != nil {
		if err := h.decisions.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		h.decisions = nil
	}
	return firstErr
}

func (h *BandwidthQuota) runtime() *quotaRuntime {
	if rt := h.rt.Load(); rt != nil {
		return rt
	}
	if h.manager == nil {
		return nil
	}
	logger := h.logger
	if logger == nil {
		logger = zap.NewNop()
	}
	rt := &quotaRuntime{
		app:           h.app,
		policyName:    normalizePolicyName(h.policyName),
		manager:       h.manager,
		windows:       append([]quotaWindow(nil), h.windows...),
		strikePolicy:  h.strikePolicy,
		whitelist:     h.whitelist,
		logger:        logger,
		decisions:     h.decisions,
		metrics:       h.metrics,
		ipv4Prefix:    h.IPv4Prefix,
		ipv6Prefix:    h.IPv6Prefix,
		lastBlockLogs: make(map[string]time.Time),
	}
	if h.rt.CompareAndSwap(nil, rt) {
		return rt
	}
	return h.rt.Load()
}

// ServeHTTP enforces active bans and rolling quotas before forwarding and
// accounts successful response bytes as they stream.
func (h *BandwidthQuota) ServeHTTP(writer http.ResponseWriter, request *http.Request, next caddyhttp.Handler) error {
	rt := h.runtime()
	if request.Method != http.MethodGet || rt == nil || rt.manager == nil {
		return next.ServeHTTP(writer, request)
	}
	if rt.app != nil {
		if !rt.app.retain() {
			return next.ServeHTTP(writer, request)
		}
		defer func() { _ = rt.app.release() }()
	}
	manager := rt.manager
	address, err := clientAddress(request, h.TrustCaddyClientIP)
	if err != nil {
		rt.logger.Warn("bandwidth quota skipped request with invalid remote address", zap.String("remote_addr", request.RemoteAddr), zap.Error(err))
		return next.ServeHTTP(writer, request)
	}
	if rt.whitelist.Contains(address) {
		return next.ServeHTTP(writer, request)
	}

	prefix := rt.clientPrefix(address)
	prefixKey := prefix.String()
	usageKey := policyUsagePrefix(rt.policyName, prefixKey)
	clientIP := address.String()

	// 1. Enforce any active policy ban immediately (including across restarts).
	if ban, banned := manager.checkBan(rt.policyName, prefixKey); banned {
		status := rt.strikePolicy.statusCode
		if status == 0 {
			status = http.StatusForbidden
		}
		writer.Header().Set("Cache-Control", "private, no-store")
		writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
		writer.WriteHeader(status)
		_, _ = io.WriteString(writer, "access banned due to repeated download quota violations\n")
		rt.metrics.blocked.Inc()
		if rt.metrics.policyBlocked != nil {
			rt.metrics.policyBlocked.WithLabelValues(rt.policyName, "strike_ban").Inc()
		}
		rt.logBanBlock(request, clientIP, ban, status)
		return nil
	}

	// 2. Enforce rolling download-byte windows and evaluate strike-ladder bans.
	violations := manager.check(usageKey, rt.windows)
	if len(violations) > 0 {
		if rt.strikePolicy.matchesViolations(violations) {
			outcome := manager.recordStrike(rt.policyName, prefixKey, rt.strikePolicy, request.UserAgent())
			if outcome.StrikeRecorded {
				if rt.metrics.strikes != nil {
					rt.metrics.strikes.WithLabelValues(rt.policyName).Inc()
				}
				rt.decisions.Log(request, securityEvent{
					Level:     zapcore.WarnLevel,
					Msg:       "bandwidth quota strike recorded",
					Component: "bandwidth_quota",
					Action:    "strike",
					RuleID:    "quota_strike:" + rt.policyName,
					Reason:    "quota_strike",
					ClientIP:  clientIP,
					Status:    http.StatusTooManyRequests,
					Extra: []zap.Field{
						zap.String("policy", rt.policyName),
						zap.String("client_prefix", prefixKey),
						zap.Int("strike_count", outcome.StrikeCount),
						zap.Int("strike_threshold", rt.strikePolicy.threshold),
					},
				})
			}
			if outcome.BannedNow {
				if rt.metrics.bans != nil {
					rt.metrics.bans.WithLabelValues(rt.policyName, outcome.Ban.Scope).Inc()
				}
				if outcome.Ban.Scope == banScopeGlobal && rt.app != nil {
					rt.app.UpsertGlobalBan(outcome.Ban)
				}
				rt.decisions.Log(request, securityEvent{
					Level:     zapcore.WarnLevel,
					Msg:       "client prefix banned due to repeated bandwidth quota violations",
					Component: "bandwidth_quota",
					Action:    "ban",
					RuleID:    "quota_ban:" + rt.policyName,
					Reason:    outcome.Ban.Reason,
					ClientIP:  clientIP,
					Status:    rt.strikePolicy.statusCode,
					Extra:     logBanFields(outcome.Ban),
				})
				writer.Header().Set("Cache-Control", "private, no-store")
				writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
				writer.WriteHeader(rt.strikePolicy.statusCode)
				_, _ = io.WriteString(writer, "access banned due to repeated download quota violations\n")
				rt.metrics.blocked.Inc()
				if rt.metrics.policyBlocked != nil {
					rt.metrics.policyBlocked.WithLabelValues(rt.policyName, "strike_ban").Inc()
				}
				return nil
			}
		}

		retry := longestRetry(violations)
		writer.Header().Set("Cache-Control", "private, no-store")
		writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
		writer.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second), 10))
		writer.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(writer, "download quota exceeded; retry later\n")
		rt.metrics.blocked.Inc()
		if rt.metrics.policyBlocked != nil {
			rt.metrics.policyBlocked.WithLabelValues(rt.policyName, "quota_exceeded").Inc()
		}
		rt.logBlock(request, clientIP, prefixKey, violations, retry)
		return nil
	}

	accounting := &accountingResponseWriter{
		ResponseWriterWrapper: &caddyhttp.ResponseWriterWrapper{ResponseWriter: writer},
		record: func(bytes uint64) {
			manager.record(usageKey, bytes)
			rt.metrics.countedBytes.Add(float64(bytes))
			if rt.metrics.policyCountedBytes != nil {
				rt.metrics.policyCountedBytes.WithLabelValues(rt.policyName).Add(float64(bytes))
			}
		},
	}
	err = next.ServeHTTP(accounting, request)
	accounting.flushAccount()
	return err
}

func (h *BandwidthQuota) clientPrefix(address netip.Addr) netip.Prefix {
	address = address.Unmap()
	bits := h.IPv6Prefix
	if address.Is4() {
		bits = h.IPv4Prefix
	}
	return netip.PrefixFrom(address, bits).Masked()
}

func (rt *quotaRuntime) clientPrefix(address netip.Addr) netip.Prefix {
	address = address.Unmap()
	bits := rt.ipv6Prefix
	if address.Is4() {
		bits = rt.ipv4Prefix
	}
	return netip.PrefixFrom(address, bits).Masked()
}

const maxLastBlockLogs = 4096

func (rt *quotaRuntime) shouldLog(key string) bool {
	now := time.Now()
	rt.logMu.Lock()
	defer rt.logMu.Unlock()
	if now.Sub(rt.lastBlockLogs[key]) < time.Minute {
		return false
	}
	if len(rt.lastBlockLogs) >= maxLastBlockLogs {
		for k, ts := range rt.lastBlockLogs {
			if now.Sub(ts) >= time.Minute {
				delete(rt.lastBlockLogs, k)
			}
		}
		if len(rt.lastBlockLogs) >= maxLastBlockLogs {
			clear(rt.lastBlockLogs)
		}
	}
	rt.lastBlockLogs[key] = now
	return true
}

func (rt *quotaRuntime) logBlock(r *http.Request, clientIP, prefix string, violations []violation, retry time.Duration) {
	if !rt.shouldLog("quota:" + prefix) {
		return
	}
	extra := []zap.Field{
		zap.String("policy", rt.policyName),
		zap.String("client_prefix", prefix),
		zap.Duration("retry_after", retry),
	}
	for _, item := range violations {
		field := strings.ReplaceAll(item.window.label, ".", "_")
		extra = append(
			extra,
			zap.Uint64("used_bytes_"+field, item.used),
			zap.Uint64("limit_bytes_"+field, item.window.limit),
		)
	}
	rt.decisions.Log(r, securityEvent{
		Level:     zapcore.WarnLevel,
		Msg:       "repository download quota exceeded",
		Component: "bandwidth_quota",
		Action:    "throttle",
		RuleID:    "quota:" + rt.policyName,
		Reason:    "quota_exceeded",
		ClientIP:  clientIP,
		Status:    http.StatusTooManyRequests,
		Extra:     extra,
	})
}

func (rt *quotaRuntime) logBanBlock(r *http.Request, clientIP string, ban banRecord, status int) {
	if !rt.shouldLog("ban:" + ban.Prefix) {
		return
	}
	rt.decisions.Log(r, securityEvent{
		Level:     zapcore.WarnLevel,
		Msg:       "request blocked by active bandwidth quota ban",
		Component: "bandwidth_quota",
		Action:    "block",
		RuleID:    "quota_ban:" + ban.Policy,
		Reason:    "quota_ban",
		ClientIP:  clientIP,
		Status:    status,
		Extra:     logBanFields(ban),
	})
}

func longestRetry(violations []violation) time.Duration {
	longest := time.Second
	for _, item := range violations {
		if item.retry > longest {
			longest = item.retry
		}
	}
	return longest
}

type accountingResponseWriter struct {
	*caddyhttp.ResponseWriterWrapper
	status      int
	wroteHeader bool
	record      func(uint64)
	pending     uint64
}

func (writer *accountingResponseWriter) WriteHeader(status int) {
	if status >= 100 && status <= 199 && status != http.StatusSwitchingProtocols {
		writer.ResponseWriterWrapper.WriteHeader(status)
		return
	}
	if writer.wroteHeader {
		return
	}
	writer.status = status
	writer.wroteHeader = true
	writer.ResponseWriterWrapper.WriteHeader(status)
}

func (writer *accountingResponseWriter) Write(contents []byte) (int, error) {
	if !writer.wroteHeader {
		writer.WriteHeader(http.StatusOK)
	}
	written, err := writer.ResponseWriterWrapper.Write(contents)
	writer.account(written)
	return written, err
}

func (writer *accountingResponseWriter) ReadFrom(source io.Reader) (int64, error) {
	if !writer.wroteHeader {
		writer.WriteHeader(http.StatusOK)
	}
	// Unwrap an incoming *io.LimitedReader (e.g. from http.ServeContent -> io.CopyN)
	// so net/sendfile.go sees at most ONE LimitedReader around *os.File and preserves
	// kernel sendfile(2) zero-copy while we still account in bounded chunks.
	var outerLimit *io.LimitedReader
	underlying := source
	if lr, ok := source.(*io.LimitedReader); ok {
		outerLimit = lr
		underlying = lr.R
	}

	var total int64
	for {
		chunk := int64(accountingChunkSize)
		if outerLimit != nil {
			if outerLimit.N <= 0 {
				return total, nil
			}
			if outerLimit.N < chunk {
				chunk = outerLimit.N
			}
		}
		limited := &io.LimitedReader{R: underlying, N: chunk}
		written, err := writer.ResponseWriterWrapper.ReadFrom(limited)
		total += written
		if outerLimit != nil {
			outerLimit.N -= written
		}
		writer.account(int(written))
		if err != nil {
			return total, err
		}
		if limited.N > 0 {
			return total, nil
		}
		if written == 0 {
			return total, io.ErrNoProgress
		}
	}
}

func (writer *accountingResponseWriter) Flush() {
	_ = writer.FlushError()
}

func (writer *accountingResponseWriter) FlushError() error {
	if !writer.wroteHeader {
		writer.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(writer.ResponseWriterWrapper).Flush()
}

func (writer *accountingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(writer.ResponseWriterWrapper).Hijack()
}

func (writer *accountingResponseWriter) Unwrap() http.ResponseWriter {
	return writer.ResponseWriterWrapper.ResponseWriter
}

func (writer *accountingResponseWriter) account(written int) {
	if written <= 0 || writer.status < 200 || writer.status >= 300 {
		return
	}
	writer.pending = saturatingAdd(writer.pending, uint64(written))
	if writer.pending >= accountingChunkSize {
		writer.record(writer.pending)
		writer.pending = 0
	}
}

func (writer *accountingResponseWriter) flushAccount() {
	if writer.pending > 0 {
		writer.record(writer.pending)
		writer.pending = 0
	}
}
