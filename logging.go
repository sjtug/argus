package argus

import (
	"fmt"
	"io"
	"net/http"
	"strings"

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
	closer io.Closer
	redact bool
}

func newDecisionLogger(path, severity string, roll LogRollConfig, redact bool, fallback *zap.Logger) (*decisionLogger, error) {
	if fallback == nil {
		fallback = zap.NewNop()
	}
	level := parseZapLevel(severity)
	if path == "" {
		return &decisionLogger{logger: fallback, redact: redact}, nil
	}

	rollEnabled := !roll.Disabled
	fw := logging.FileWriter{
		Filename:        path,
		Mode:            0o644,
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

	encCfg := zap.NewProductionEncoderConfig()
	encCfg.TimeKey = "ts"
	encCfg.EncodeTime = zapcore.EpochTimeEncoder
	encCfg.LevelKey = "level"
	encCfg.EncodeLevel = zapcore.LowercaseLevelEncoder
	encCfg.MessageKey = "msg"

	core := zapcore.NewCore(
		zapcore.NewJSONEncoder(encCfg),
		zapcore.AddSync(w),
		level,
	)
	return &decisionLogger{
		logger: zap.New(core),
		closer: w,
		redact: redact,
	}, nil
}

func (dl *decisionLogger) Close() error {
	if dl == nil || dl.closer == nil {
		return nil
	}
	_ = dl.logger.Sync()
	err := dl.closer.Close()
	dl.closer = nil
	return err
}

// securityEvent holds canonical fields aligned with mirror_logs.caddy_security_events.
type securityEvent struct {
	Level     zapcore.Level
	Msg       string
	Component string // "argus", "mmdb:<name>", "bandwidth_quota"
	Action    string // "block", "monitor", "throttle", "strike", "ban"
	RuleID    string
	Reason    string
	ClientIP  string
	Status    int
	Score     int
	Extra     []zap.Field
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
