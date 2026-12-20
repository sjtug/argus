package argus

import (
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/logging"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// LogRollConfig mirrors Caddy's file-writer rotation settings.
type LogRollConfig struct {
	Disabled bool   `json:"disabled,omitempty"`
	SizeMB   int    `json:"size_mb,omitempty"`
	Keep     int    `json:"keep,omitempty"`
	KeepDays int    `json:"keep_days,omitempty"`
	Compress string `json:"compression,omitempty"`
}

var defaultSensitiveQueryKeys = []string{
	"password",
	"token",
	"apikey",
	"api_key",
	"authorization",
	"secret",
	"accesskey",
	"privatekey",
	"credentials",
	"pwd",
	"pin",
	"otp",
}

// decisionLogger emits structured JSON security decisions (block, monitor,
// throttle, strike, ban) compatible with Vector/ClickHouse `caddy_security_events`.
// Allowed requests never emit log lines.
type decisionLogger struct {
	logger *zap.Logger
	app    *App
	sink   *logWriter
	redact bool
}

// logWriter serializes writes with final close. In particular, a late write
// must not cause a rolling writer to reopen its file after App.Stop.
type logWriter struct {
	mu   sync.Mutex
	path string
	out  io.WriteCloser
}

func (s *logWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.out == nil {
		return 0, io.ErrClosedPipe
	}
	return s.out.Write(p)
}

func (s *logWriter) Destruct() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = zapcore.AddSync(s.out).Sync()
	err := s.out.Close()
	s.out = nil
	return err
}

// AcquireLogWriter shares one file and roller for a canonical path. Rotation
// settings are those of the first opener; filters and encoders are per route.
func (a *App) AcquireLogWriter(path string, roll LogRollConfig) (*logWriter, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	a.initMaps()
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.logWriters[path]; e != nil {
		e.refs++
		return e.val, nil
	}
	raw, _, err := a.files.LoadOrNew(logPath(path), func() (caddy.Destructor, error) {
		rollEnabled := !roll.Disabled
		fw := logging.FileWriter{
			Filename:        path,
			Roll:            &rollEnabled,
			RollSizeMB:      roll.SizeMB,
			RollKeep:        roll.Keep,
			RollKeepDays:    roll.KeepDays,
			RollCompression: roll.Compress,
		}
		w, err := fw.OpenWriter()
		if err != nil {
			return nil, fmt.Errorf("open Argus log file %q: %w", path, err)
		}

		return &logWriter{path: path, out: w}, nil
	})
	if err != nil {
		return nil, err
	}
	sink := raw.(*logWriter)
	a.logWriters[path] = &refEntry[*logWriter]{val: sink, refs: 1}
	return sink, nil
}

func (a *App) ReleaseLogWriter(sink *logWriter) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.logWriters[sink.path]; e != nil && e.val == sink {
		e.refs--
		if e.refs == 0 {
			delete(a.logWriters, sink.path)
			_, err := a.files.Delete(logPath(sink.path))
			return err
		}
	}
	return nil
}

func newDecisionJSONLogger(sink io.Writer, level zapcore.Level) *zap.Logger {
	encCfg := zap.NewProductionEncoderConfig()
	encCfg.TimeKey = "ts"
	encCfg.EncodeTime = zapcore.EpochTimeEncoder
	encCfg.LevelKey = "level"
	encCfg.EncodeLevel = zapcore.LowercaseLevelEncoder
	encCfg.MessageKey = "msg"
	return zap.New(zapcore.NewCore(
		zapcore.NewJSONEncoder(encCfg),
		zapcore.AddSync(sink),
		level,
	))
}

func (a *App) newDecisionLogger(path, severity string, roll LogRollConfig, redact bool, fallback *zap.Logger) (*decisionLogger, error) {
	if fallback == nil {
		fallback = zap.NewNop()
	}
	if path == "" {
		return &decisionLogger{logger: fallback, redact: redact}, nil
	}
	sink, err := a.AcquireLogWriter(path, roll)
	if err != nil {
		return nil, err
	}
	return &decisionLogger{
		logger: newDecisionJSONLogger(sink, parseZapLevel(severity)),
		app:    a,
		sink:   sink,
		redact: redact,
	}, nil
}

func (dl *decisionLogger) Close() error {
	if dl == nil || dl.sink == nil {
		return nil
	}
	err := dl.app.ReleaseLogWriter(dl.sink)
	dl.sink = nil
	return err
}

// logAdminAudit emits Admin API ban/unban lifecycle events to the first active
// decision log writer owned by App (or App.logger as fallback) so downstream
// log collectors (e.g. Vector -> ClickHouse) observe manual bans and revocations.
func (a *App) logAdminAudit(r *http.Request, ev securityEvent) {
	if a == nil {
		return
	}
	var sink *logWriter
	a.mu.Lock()
	if len(a.logWriters) > 0 {
		paths := make([]string, 0, len(a.logWriters))
		for p := range a.logWriters {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		sink = a.logWriters[paths[0]].val
	}
	fallback := a.logger
	a.mu.Unlock()

	if sink != nil {
		dl := &decisionLogger{
			logger: newDecisionJSONLogger(sink, zapcore.InfoLevel),
			redact: true,
		}
		dl.Log(r, ev)
		return
	}
	if fallback != nil {
		dl := &decisionLogger{logger: fallback, redact: true}
		dl.Log(r, ev)
	}
}

// securityEvent holds canonical fields aligned with mirror_logs.caddy_security_events.
type securityEvent struct {
	Level        zapcore.Level
	Msg          string
	Component    string // "argus", "mmdb:<name>", "bandwidth_quota"
	Action       string // "block", "monitor", "throttle", "strike", "ban"
	RuleID       string
	RuleExtra    RuleExtra
	Reason       string
	MetricReason string // optional bounded label; never emitted to the decision log
	ClientIP     string
	Status       int
	Score        int
	Extra        []zap.Field
}

func (dl *decisionLogger) Log(r *http.Request, ev securityEvent) {
	if dl == nil || dl.logger == nil {
		return
	}
	fields := make([]zap.Field, 0, 12+len(ev.Extra))
	fields = append(fields,
		zap.String("component", ev.Component),
		zap.String("action", ev.Action),
		zap.String("rule_id", ev.RuleID),
		zap.String("reason", ev.Reason),
		zap.String("client_ip", ev.ClientIP),
		zap.Int("status", ev.Status),
	)
	if len(ev.RuleExtra) != 0 {
		fields = append(fields, zap.Reflect("extra", ev.RuleExtra))
	}
	if ev.Score != 0 {
		fields = append(fields, zap.Int("score", ev.Score))
	}
	if r != nil {
		uri := r.URL.RequestURI()
		if dl.redact && r.URL.RawQuery != "" {
			uri = r.URL.Path + "?" + redactQuery(r.URL.RawQuery)
		}
		fields = append(fields,
			zap.String("http_host", r.Host),
			zap.String("method", r.Method),
			zap.String("uri", uri),
			zap.String("user_agent", r.UserAgent()),
		)
		if rid := requestIDFromContext(r); rid != "" {
			fields = append(fields, zap.String("request_id", rid))
		}
	}
	fields = append(fields, ev.Extra...)
	dl.logger.Log(ev.Level, ev.Msg, fields...)
}

func requestIDFromContext(r *http.Request) string {
	if r == nil {
		return ""
	}
	if repl, ok := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer); ok && repl != nil {
		if s, ok := repl.GetString("http.request.uuid"); ok && s != "" {
			return s
		}
	}
	if v := caddyhttp.GetVar(r.Context(), "http.request.uuid"); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func redactQuery(rawQuery string) string {
	parts := strings.Split(rawQuery, "&")
	for i, part := range parts {
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(part[:eq])
		for _, sensitive := range defaultSensitiveQueryKeys {
			if strings.Contains(key, sensitive) {
				parts[i] = part[:eq] + "=REDACTED"
				break
			}
		}
	}
	return strings.Join(parts, "&")
}

func parseZapLevel(raw string) zapcore.Level {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return zapcore.DebugLevel
	case "warn", "warning":
		return zapcore.WarnLevel
	case "error", "err":
		return zapcore.ErrorLevel
	default:
		return zapcore.InfoLevel
	}
}
