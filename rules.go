package argus

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"go.uber.org/zap"
	"gopkg.in/yaml.v3"
)

const (
	ruleModeBlock   = "block"
	ruleModeMonitor = "monitor"
	ruleModeScore   = "score"
)

// Rule defines one request-metadata Argus rule. It supports both legacy
// JSON rule arrays and structured JSON/YAML request-rule files.
type Rule struct {
	ID          string   `json:"id" yaml:"id"`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
	Enabled     *bool    `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Mode        string   `json:"mode,omitempty" yaml:"mode,omitempty"` // "block" (default), "monitor", or "score"
	Severity    string   `json:"severity,omitempty" yaml:"severity,omitempty"`
	Score       int      `json:"score,omitempty" yaml:"score,omitempty"`
	Priority    int      `json:"priority,omitempty" yaml:"priority,omitempty"`
	StatusCode  int      `json:"status_code,omitempty" yaml:"status_code,omitempty"`
	Targets     []string `json:"targets,omitempty" yaml:"targets,omitempty"`
	Pattern     string   `json:"pattern,omitempty" yaml:"pattern,omitempty"`
	Contains    string   `json:"contains,omitempty" yaml:"contains,omitempty"`
	PathPrefix  string   `json:"path_prefix,omitempty" yaml:"path_prefix,omitempty"`
	PathRegex   string   `json:"path_regex,omitempty" yaml:"path_regex,omitempty"`
	Methods     []string `json:"methods,omitempty" yaml:"methods,omitempty"`
	// Phase is accepted for legacy crawler-policy.json compatibility; only
	// request evaluation exists in v2.
	Phase int `json:"phase,omitempty" yaml:"phase,omitempty"`
}

type ruleFileWrapper struct {
	Rules []Rule `json:"rules" yaml:"rules"`
}

type compiledRule struct {
	raw        Rule
	mode       string
	statusCode int
	re         *regexp.Regexp
	pathRe     *regexp.Regexp
	methods    map[string]struct{}
	targets    []compiledTarget
}

type targetKind int

const (
	targetUserAgent targetKind = iota
	targetURI
	targetPath
	targetQuery
	targetHost
	targetMethod
	targetReferer
	targetHeaders
	targetHeaderSingle
)

type compiledTarget struct {
	kind       targetKind
	headerName string
}

func compileRule(r Rule) (*compiledRule, error) {
	if r.Enabled != nil && !*r.Enabled {
		return nil, nil
	}
	if strings.TrimSpace(r.ID) == "" {
		return nil, fmt.Errorf("rule is missing id")
	}
	mode := strings.ToLower(strings.TrimSpace(r.Mode))
	if mode == "" {
		if r.Score > 0 {
			mode = ruleModeScore
		} else {
			mode = ruleModeBlock
		}
	}
	switch mode {
	case ruleModeBlock, ruleModeMonitor, ruleModeScore:
	default:
		return nil, fmt.Errorf("rule %q: unsupported mode %q", r.ID, r.Mode)
	}

	statusCode := r.StatusCode
	if statusCode == 0 {
		statusCode = http.StatusForbidden
	}
	if statusCode < 400 || statusCode > 599 {
		return nil, fmt.Errorf("rule %q: invalid status_code %d", r.ID, statusCode)
	}

	if r.Pattern == "" && r.Contains == "" && r.PathPrefix == "" && r.PathRegex == "" {
		return nil, fmt.Errorf("rule %q: must specify pattern, contains, path_prefix, or path_regex", r.ID)
	}

	cr := &compiledRule{
		raw:        r,
		mode:       mode,
		statusCode: statusCode,
	}
	if r.Pattern != "" {
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("rule %q: compile pattern %q: %w", r.ID, r.Pattern, err)
		}
		cr.re = re
	}
	if r.PathRegex != "" {
		re, err := regexp.Compile(r.PathRegex)
		if err != nil {
			return nil, fmt.Errorf("rule %q: compile path_regex %q: %w", r.ID, r.PathRegex, err)
		}
		cr.pathRe = re
	}
	if len(r.Methods) > 0 {
		cr.methods = make(map[string]struct{}, len(r.Methods))
		for _, m := range r.Methods {
			cr.methods[strings.ToUpper(strings.TrimSpace(m))] = struct{}{}
		}
	}
	if cr.re != nil || r.Contains != "" {
		targets := r.Targets
		if len(targets) == 0 {
			targets = []string{"URI"}
		}
		for _, rawTarget := range targets {
			ct, err := parseTarget(rawTarget)
			if err != nil {
				return nil, fmt.Errorf("rule %q: %w", r.ID, err)
			}
			cr.targets = append(cr.targets, ct)
		}
	}
	return cr, nil
}

func parseTarget(raw string) (compiledTarget, error) {
	trimmed := strings.TrimSpace(raw)
	upper := strings.ToUpper(trimmed)
	switch upper {
	case "USER_AGENT", "UA":
		return compiledTarget{kind: targetUserAgent}, nil
	case "URI", "REQUEST_URI":
		return compiledTarget{kind: targetURI}, nil
	case "PATH", "REQUEST_PATH":
		return compiledTarget{kind: targetPath}, nil
	case "QUERY", "QUERY_STRING":
		return compiledTarget{kind: targetQuery}, nil
	case "HOST":
		return compiledTarget{kind: targetHost}, nil
	case "METHOD":
		return compiledTarget{kind: targetMethod}, nil
	case "REFERER":
		return compiledTarget{kind: targetReferer}, nil
	case "HEADERS":
		return compiledTarget{kind: targetHeaders}, nil
	default:
		if strings.HasPrefix(upper, "HEADER:") {
			name := strings.TrimSpace(trimmed[len("HEADER:"):])
			if name == "" {
				return compiledTarget{}, fmt.Errorf("empty header target %q", raw)
			}
			return compiledTarget{kind: targetHeaderSingle, headerName: http.CanonicalHeaderKey(name)}, nil
		}
		return compiledTarget{}, fmt.Errorf("unsupported request target %q", raw)
	}
}

func (cr *compiledRule) matches(r *http.Request) bool {
	if len(cr.methods) > 0 {
		if _, ok := cr.methods[r.Method]; !ok {
			return false
		}
	}
	if cr.raw.PathPrefix != "" && !strings.HasPrefix(r.URL.Path, cr.raw.PathPrefix) {
		return false
	}
	if cr.pathRe != nil && !cr.pathRe.MatchString(r.URL.Path) {
		return false
	}
	if cr.re == nil && cr.raw.Contains == "" {
		return true
	}
	for _, t := range cr.targets {
		if cr.matchTarget(r, t) {
			return true
		}
	}
	return false
}

func (cr *compiledRule) matchString(val string) bool {
	if cr.raw.Contains != "" && !strings.Contains(val, cr.raw.Contains) {
		return false
	}
	if cr.re != nil && !cr.re.MatchString(val) {
		return false
	}
	return true
}

func (cr *compiledRule) matchTarget(r *http.Request, t compiledTarget) bool {
	switch t.kind {
	case targetUserAgent:
		return cr.matchString(r.UserAgent())
	case targetURI:
		return cr.matchString(r.URL.RequestURI())
	case targetPath:
		return cr.matchString(r.URL.Path)
	case targetQuery:
		return cr.matchString(r.URL.RawQuery)
	case targetHost:
		return cr.matchString(r.Host)
	case targetMethod:
		return cr.matchString(r.Method)
	case targetReferer:
		return cr.matchString(r.Referer())
	case targetHeaderSingle:
		for _, v := range r.Header[t.headerName] {
			if cr.matchString(v) {
				return true
			}
		}
		return false
	case targetHeaders:
		for _, vals := range r.Header {
			for _, v := range vals {
				if cr.matchString(v) {
					return true
				}
			}
		}
		return false
	default:
		return false
	}
}

// loadRuleFile parses either a JSON array (`[...]`), a JSON object (`{"rules":[...]}`),
// or a YAML sequence/mapping (`rules: [...]`).
func loadRuleFile(path string) ([]Rule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rule file %q: %w", path, err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}

	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".yaml" || ext == ".yml" {
		var wrapper ruleFileWrapper
		if err := yaml.Unmarshal(trimmed, &wrapper); err == nil && wrapper.Rules != nil {
			return wrapper.Rules, nil
		}
		var list []Rule
		if err := yaml.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("parse YAML rule file %q: %w", path, err)
		}
		return list, nil
	}

	if trimmed[0] == '[' {
		var list []Rule
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("parse JSON rule list %q: %w", path, err)
		}
		return list, nil
	}
	var wrapper ruleFileWrapper
	if err := json.Unmarshal(trimmed, &wrapper); err != nil {
		return nil, fmt.Errorf("parse JSON rule file %q: %w", path, err)
	}
	return wrapper.Rules, nil
}

// ruleSet manages hot-reloaded compiled rules across one or more rule files.
type ruleSet struct {
	paths        []string
	logger       *zap.Logger
	reloadMu     sync.Mutex // any one of the file watchers may trigger a full rebuild
	reloadErrors atomic.Uint64
	rules        atomic.Pointer[[]*compiledRule]
	watchers     []*fileWatcher
}

func newRuleSet(paths []string, logger *zap.Logger) (*ruleSet, error) {
	if logger == nil {
		logger = zap.NewNop()
	}
	rs := &ruleSet{
		paths:  append([]string(nil), paths...),
		logger: logger,
	}
	if err := rs.reload(); err != nil {
		return nil, err
	}
	for _, p := range rs.paths {
		path := p
		w, err := newFileWatcher(path, logger, func() {
			if err := rs.reload(); err != nil {
				rs.reloadErrors.Add(1)
				rs.logger.Warn("rule file hot-reload failed; keeping previous rules",
					zap.String("path", path),
					zap.Error(err),
				)
			}
		})
		if err != nil {
			logger.Warn("unable to watch rule file for hot-reload", zap.String("path", path), zap.Error(err))
			continue
		}
		rs.watchers = append(rs.watchers, w)
	}
	return rs, nil
}

func (rs *ruleSet) reload() error {
	rs.reloadMu.Lock()
	defer rs.reloadMu.Unlock()
	var compiled []*compiledRule
	for _, p := range rs.paths {
		rawRules, err := loadRuleFile(p)
		if err != nil {
			return err
		}
		for _, r := range rawRules {
			cr, err := compileRule(r)
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			if cr != nil {
				compiled = append(compiled, cr)
			}
		}
	}
	// Highest priority first; preserve file order on ties.
	sort.SliceStable(compiled, func(i, j int) bool {
		return compiled[i].raw.Priority > compiled[j].raw.Priority
	})
	rs.rules.Store(&compiled)
	rs.logger.Info("Argus rules loaded",
		zap.Int("files", len(rs.paths)),
		zap.Int("rules", len(compiled)),
	)
	return nil
}

type ruleEvalResult struct {
	Blocked     bool
	Monitored   []*compiledRule
	MatchedRule *compiledRule
	TotalScore  int
	StatusCode  int
}

func (rs *ruleSet) Evaluate(r *http.Request, anomalyThreshold int) ruleEvalResult {
	if rs == nil {
		return ruleEvalResult{}
	}
	ptr := rs.rules.Load()
	if ptr == nil || len(*ptr) == 0 {
		return ruleEvalResult{}
	}
	var res ruleEvalResult
	for _, cr := range *ptr {
		if !cr.matches(r) {
			continue
		}
		switch cr.mode {
		case ruleModeBlock:
			res.Blocked = true
			res.MatchedRule = cr
			res.TotalScore += cr.raw.Score
			res.StatusCode = cr.statusCode
			return res
		case ruleModeMonitor:
			res.Monitored = append(res.Monitored, cr)
		case ruleModeScore:
			res.TotalScore += cr.raw.Score
			if res.MatchedRule == nil {
				res.MatchedRule = cr
			}
			if anomalyThreshold > 0 && res.TotalScore >= anomalyThreshold {
				res.Blocked = true
				res.MatchedRule = cr
				res.StatusCode = cr.statusCode
				return res
			}
		}
	}
	return res
}

func (rs *ruleSet) Count() int {
	if rs == nil {
		return 0
	}
	ptr := rs.rules.Load()
	if ptr == nil {
		return 0
	}
	return len(*ptr)
}

func (rs *ruleSet) Close() {
	if rs == nil {
		return
	}
	for _, w := range rs.watchers {
		w.Close()
	}
}
