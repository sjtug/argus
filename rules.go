package argus

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

const (
	ruleModeBlock   = "block"
	ruleModeMonitor = "monitor"
	ruleModeScore   = "score"

	defaultAnomalyThreshold = 10
)

// Rule defines one legacy v1 request-metadata Argus rule in JSON format.
type Rule struct {
	ID          string   `json:"id"`
	Description string   `json:"description,omitempty"`
	Enabled     *bool    `json:"enabled,omitempty"`
	Mode        string   `json:"mode,omitempty"` // "block" (default), "monitor", or "score"
	Severity    string   `json:"severity,omitempty"`
	Score       int      `json:"score,omitempty"`
	Priority    int      `json:"priority,omitempty"`
	StatusCode  int      `json:"status_code,omitempty"`
	Targets     []string `json:"targets,omitempty"`
	Pattern     string   `json:"pattern,omitempty"`
	Contains    string   `json:"contains,omitempty"`
	PathPrefix  string   `json:"path_prefix,omitempty"`
	PathRegex   string   `json:"path_regex,omitempty"`
	Methods     []string `json:"methods,omitempty"`
	// Phase is accepted for legacy crawler-policy.json compatibility; only
	// request evaluation exists in Argus.
	Phase int `json:"phase,omitempty"`
}

type ruleFileWrapper struct {
	Version  int            `json:"version,omitempty"`
	Defaults RuleV2Defaults `json:"defaults,omitempty"`
	Rules    []Rule         `json:"rules"`
}

type compiledRule struct {
	raw        Rule
	mode       string
	statusCode int

	// v1 fields
	re      *regexp.Regexp
	pathRe  *regexp.Regexp
	methods map[string]struct{}
	targets []compiledTarget

	// v2 fields
	cond       *compiledCondition
	setVars    map[string]string
	maxVars    map[string]int
	logMonitor bool
	extra      RuleExtra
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

func (cr *compiledRule) matches(ctx *ruleEvalContext) bool {
	if cr.cond != nil {
		return cr.cond.eval(ctx)
	}
	r := ctx.req
	if r == nil {
		return false
	}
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

type loadedRuleFile struct {
	compiled         []*compiledRule
	defaultThreshold int
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	// Reject any trailing non-whitespace JSON token.
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("unexpected trailing JSON token")
		}
		return fmt.Errorf("trailing JSON garbage: %w", err)
	}
	return nil
}

// loadRuleFile parses JSON rule files: either legacy v1 arrays (`[...]`),
// legacy v1 wrappers (`{"rules":[...]}`), or strict structured v2 files
// (`{"version":2,"rules":[...]}`). Empty/whitespace-only files return an error
// so truncated files during hot-reload retain the previous snapshot; use an
// explicit empty array (`[]` or `{"version":2,"rules":[]}`) to clear rules.
func loadRuleFile(path string) (loadedRuleFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return loadedRuleFile{}, fmt.Errorf("read rule file %q: %w", path, err)
	}
	return parseRuleFileBytes(path, raw)
}

func parseRuleFileBytes(source string, raw []byte) (loadedRuleFile, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return loadedRuleFile{}, fmt.Errorf("rule file %q is empty (use [] or {\"version\":2,\"rules\":[]} to clear rules)", source)
	}

	if trimmed[0] == '[' {
		var list []Rule
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		if err := dec.Decode(&list); err != nil {
			return loadedRuleFile{}, fmt.Errorf("parse JSON rule list %q: %w", source, err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return loadedRuleFile{}, fmt.Errorf("parse JSON rule list %q: unexpected trailing data", source)
		}
		compiled, err := compileV1Rules(source, list)
		if err != nil {
			return loadedRuleFile{}, err
		}
		return loadedRuleFile{compiled: compiled}, nil
	}

	if trimmed[0] != '{' {
		return loadedRuleFile{}, fmt.Errorf("parse JSON rule file %q: expected JSON array or object", source)
	}

	var probe struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return loadedRuleFile{}, fmt.Errorf("parse JSON rule file %q: %w", source, err)
	}

	switch probe.Version {
	case 0, 1:
		var wrapper ruleFileWrapper
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		if err := dec.Decode(&wrapper); err != nil {
			return loadedRuleFile{}, fmt.Errorf("parse JSON rule file %q: %w", source, err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return loadedRuleFile{}, fmt.Errorf("parse JSON rule file %q: unexpected trailing data", source)
		}
		if wrapper.Rules == nil {
			return loadedRuleFile{}, fmt.Errorf("parse JSON rule file %q: missing required 'rules' array", source)
		}
		if wrapper.Defaults.AnomalyThreshold < 0 {
			return loadedRuleFile{}, fmt.Errorf("parse JSON rule file %q: defaults.anomaly_threshold must be non-negative", source)
		}
		compiled, err := compileV1Rules(source, wrapper.Rules)
		if err != nil {
			return loadedRuleFile{}, err
		}
		return loadedRuleFile{
			compiled:         compiled,
			defaultThreshold: wrapper.Defaults.AnomalyThreshold,
		}, nil
	case 2:
		var v2 RuleFileV2
		if err := decodeStrictJSON(trimmed, &v2); err != nil {
			return loadedRuleFile{}, fmt.Errorf("parse JSON v2 rule file %q: %w", source, err)
		}
		if v2.Rules == nil {
			return loadedRuleFile{}, fmt.Errorf("parse JSON v2 rule file %q: missing required 'rules' array", source)
		}
		if v2.Defaults.AnomalyThreshold < 0 {
			return loadedRuleFile{}, fmt.Errorf("parse JSON v2 rule file %q: defaults.anomaly_threshold must be non-negative", source)
		}
		var compiled []*compiledRule
		for _, r := range v2.Rules {
			cr, err := compileRuleV2(r)
			if err != nil {
				return loadedRuleFile{}, fmt.Errorf("%s: %w", source, err)
			}
			if cr != nil {
				compiled = append(compiled, cr)
			}
		}
		return loadedRuleFile{
			compiled:         compiled,
			defaultThreshold: v2.Defaults.AnomalyThreshold,
		}, nil
	default:
		return loadedRuleFile{}, fmt.Errorf("%s: unsupported rule file version %d", source, probe.Version)
	}
}

func compileV1Rules(path string, rawRules []Rule) ([]*compiledRule, error) {
	var compiled []*compiledRule
	for _, r := range rawRules {
		cr, err := compileRule(r)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if cr != nil {
			compiled = append(compiled, cr)
		}
	}
	return compiled, nil
}

type ruleSnapshot struct {
	rules            []*compiledRule
	defaultThreshold int
}

// ruleSet manages hot-reloaded compiled rules across one or more JSON rule files.
type ruleSet struct {
	paths        []string
	logger       *zap.Logger
	reloadMu     sync.Mutex // any one of the file watchers may trigger a full rebuild
	reloadErrors atomic.Uint64
	snap         atomic.Pointer[ruleSnapshot]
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
	// Watch before initial load so updates racing startup are never missed.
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
	if err := rs.reload(); err != nil {
		rs.Close()
		return nil, err
	}
	return rs, nil
}

func (rs *ruleSet) reload() error {
	rs.reloadMu.Lock()
	defer rs.reloadMu.Unlock()
	var compiled []*compiledRule
	defaultThreshold := 0
	for _, p := range rs.paths {
		loaded, err := loadRuleFile(p)
		if err != nil {
			return err
		}
		if loaded.defaultThreshold > 0 {
			if defaultThreshold > 0 && defaultThreshold != loaded.defaultThreshold {
				return fmt.Errorf("%s: conflicting defaults.anomaly_threshold (%d vs %d)", p, loaded.defaultThreshold, defaultThreshold)
			}
			defaultThreshold = loaded.defaultThreshold
		}
		compiled = append(compiled, loaded.compiled...)
	}
	// Highest priority first; preserve file order on ties.
	sort.SliceStable(compiled, func(i, j int) bool {
		return compiled[i].raw.Priority > compiled[j].raw.Priority
	})
	rs.snap.Store(&ruleSnapshot{
		rules:            compiled,
		defaultThreshold: defaultThreshold,
	})
	rs.logger.Info("Argus rules loaded",
		zap.Int("files", len(rs.paths)),
		zap.Int("rules", len(compiled)),
	)
	return nil
}

type ruleEvalResult struct {
	Blocked     bool
	Allowed     bool
	Monitored   []*compiledRule
	Extra       map[string][]string
	MatchedRule *compiledRule
	TotalScore  int
	StatusCode  int
}

func (rs *ruleSet) Evaluate(r *http.Request, anomalyThreshold int) ruleEvalResult {
	return rs.EvaluateContext(&ruleEvalContext{req: r}, anomalyThreshold)
}

func (rs *ruleSet) EvaluateContext(ctx *ruleEvalContext, anomalyThreshold int) ruleEvalResult {
	if rs == nil || ctx == nil {
		return ruleEvalResult{}
	}
	snap := rs.snap.Load()
	if snap == nil || len(snap.rules) == 0 {
		return ruleEvalResult{}
	}
	// Threshold precedence: explicit handler threshold > rule-file default > built-in 10.
	if anomalyThreshold <= 0 {
		anomalyThreshold = snap.defaultThreshold
	}
	if anomalyThreshold <= 0 {
		anomalyThreshold = defaultAnomalyThreshold
	}
	var res ruleEvalResult
	for _, cr := range snap.rules {
		if !cr.matches(ctx) {
			continue
		}
		// Record matches before any action can short-circuit. Only allocate
		// for rules with metadata; never share mutable values across requests.
		for key, value := range cr.extra {
			if res.Extra == nil {
				res.Extra = make(map[string][]string, len(cr.extra))
			}
			if !slices.Contains(res.Extra[key], value) {
				res.Extra[key] = append(res.Extra[key], value)
			}
		}
		switch cr.mode {
		case ruleModeBlock:
			res.Blocked = true
			res.MatchedRule = cr
			res.TotalScore += cr.raw.Score
			res.StatusCode = cr.statusCode
			return res
		case ruleActionAllow:
			if cr.logMonitor {
				res.Monitored = append(res.Monitored, cr)
			}
			res.Allowed = true
			res.MatchedRule = cr
			return res
		case ruleModeMonitor:
			res.Monitored = append(res.Monitored, cr)
		case ruleActionSetVar:
			if ctx.req != nil {
				for k, v := range cr.setVars {
					caddyhttp.SetVar(ctx.req.Context(), k, v)
				}
				for k, v := range cr.maxVars {
					applyMaxVar(ctx.req, k, v)
				}
			}
			if cr.logMonitor {
				res.Monitored = append(res.Monitored, cr)
			}
		case ruleModeScore:
			res.TotalScore += cr.raw.Score
			if cr.logMonitor {
				res.Monitored = append(res.Monitored, cr)
			}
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
	snap := rs.snap.Load()
	if snap == nil {
		return 0
	}
	return len(snap.rules)
}

func (rs *ruleSet) Close() {
	if rs == nil {
		return
	}
	for _, w := range rs.watchers {
		w.Close()
	}
}
