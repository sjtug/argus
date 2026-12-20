package argus

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

const (
	ruleActionBlock   = "block"
	ruleActionAllow   = "allow"
	ruleActionMonitor = "monitor"
	ruleActionScore   = "score"
	ruleActionSetVar  = "set_var"

	maxConditionDepth = 16
)

// RuleFileV2 defines the structured JSON v2 rule format (`"version": 2`).
type RuleFileV2 struct {
	Version  int            `json:"version"`
	Defaults RuleV2Defaults `json:"defaults,omitempty"`
	Rules    []RuleV2       `json:"rules"`
}

// RuleV2Defaults carries optional file-level defaults for v2 rule files.
type RuleV2Defaults struct {
	AnomalyThreshold int `json:"anomaly_threshold,omitempty"`
}

// RuleV2 defines one compound request/signal rule in JSON v2 format.
type RuleV2 struct {
	ID          string            `json:"id"`
	Description string            `json:"description,omitempty"`
	Enabled     *bool             `json:"enabled,omitempty"`
	Priority    int               `json:"priority,omitempty"`
	When        *Condition        `json:"when"`
	Action      string            `json:"action"`
	Status      int               `json:"status,omitempty"`
	Score       int               `json:"score,omitempty"`
	SetVars     map[string]string `json:"set_vars,omitempty"`
	MaxVars     map[string]int    `json:"max_vars,omitempty"`
	Log         string            `json:"log,omitempty"`
	Extra       RuleExtra         `json:"extra,omitempty"`
}

// RuleExtra is literal metadata attached to a matching v2 rule, not an action.
type RuleExtra map[string]string

var extraKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// UnmarshalJSON rejects explicit nulls rather than letting encoding/json
// silently turn them into a nil map or empty strings.
func (e *RuleExtra) UnmarshalJSON(data []byte) error {
	var fields map[string]string
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("rule extra: %w", err)
	}
	if fields == nil {
		return fmt.Errorf("rule extra must be an object")
	}
	for key, value := range fields {
		if !extraKey.MatchString(key) {
			return fmt.Errorf("invalid rule extra key %q", key)
		}
		if value == "" {
			return fmt.Errorf("rule extra %q must be a non-empty string", key)
		}
	}
	*e = fields
	return nil
}

// StringList unmarshals either a single JSON string or a non-empty array of JSON
// strings. JSON `null` and empty arrays are explicitly rejected.
type StringList []string

func (s *StringList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("expected string or non-empty array of strings, got null")
	}
	if trimmed[0] == '"' {
		var single string
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return fmt.Errorf("expected string: %w", err)
		}
		*s = StringList{single}
		return nil
	}
	if trimmed[0] == '[' {
		var rawElems []json.RawMessage
		if err := json.Unmarshal(trimmed, &rawElems); err != nil {
			return fmt.Errorf("expected array of strings: %w", err)
		}
		if len(rawElems) == 0 {
			return fmt.Errorf("string list array must not be empty")
		}
		list := make([]string, len(rawElems))
		for i, elem := range rawElems {
			et := bytes.TrimSpace(elem)
			if len(et) == 0 || et[0] != '"' {
				return fmt.Errorf("string list element %d must be a string", i)
			}
			if err := json.Unmarshal(et, &list[i]); err != nil {
				return fmt.Errorf("string list element %d: %w", i, err)
			}
		}
		*s = StringList(list)
		return nil
	}
	return fmt.Errorf("expected string or non-empty array of strings")
}

// Condition represents either a boolean combinator (`all`, `any`, `not`) or a
// single field predicate in a v2 rule.
type Condition struct {
	All []*Condition `json:"all,omitempty"`
	Any []*Condition `json:"any,omitempty"`
	Not *Condition   `json:"not,omitempty"`

	Field      string     `json:"field,omitempty"`
	IgnoreCase bool       `json:"ignore_case,omitempty"`
	Equals     StringList `json:"equals,omitempty"`
	Contains   StringList `json:"contains,omitempty"`
	Prefix     StringList `json:"prefix,omitempty"`
	Suffix     StringList `json:"suffix,omitempty"`
	Regex      StringList `json:"regex,omitempty"`
	CIDR       StringList `json:"cidr,omitempty"`
	Exists     *bool      `json:"exists,omitempty"`
	GT         *float64   `json:"gt,omitempty"`
	GTE        *float64   `json:"gte,omitempty"`
	LT         *float64   `json:"lt,omitempty"`
	LTE        *float64   `json:"lte,omitempty"`
	EQ         *float64   `json:"eq,omitempty"`
}

type condKind int

const (
	condAll condKind = iota
	condAny
	condNot
	condLeaf
)

type fieldKind int

const (
	fieldPath fieldKind = iota
	fieldURI
	fieldQuery
	fieldMethod
	fieldHost
	fieldUserAgent
	fieldReferer
	fieldHeaders
	fieldHeaderSingle
	fieldVar
	fieldClientIP
	fieldMMDBValues
	fieldMMDBMatched
	fieldQuotaStrikes
	fieldQuotaRatio
	fieldQuotaWindowRatio
)

type fieldSelector struct {
	kind          fieldKind
	name          string        // header canonical name, var name, MMDB name, or normalized quota policy
	window        time.Duration // for fieldQuotaWindowRatio
	isNumeric     bool
	isBool        bool
	isIP          bool
	needsQuotaRat bool
}

type compiledCondition struct {
	kind     condKind
	children []*compiledCondition
	child    *compiledCondition

	sel        fieldSelector
	ignoreCase bool
	equals     []string
	contains   []string
	prefix     []string
	suffix     []string
	regexes    []*regexp.Regexp
	cidrTrie   *dualTrie
	exists     *bool
	gt         *float64
	gte        *float64
	lt         *float64
	lte        *float64
	eq         *float64
}

// quotaSignal holds live repeat-offender strike and rolling-window usage ratios
// exposed from a BandwidthQuota policy to Argus rules. Present distinguishes a
// measured zero on an active non-exempt policy from an absent/exempt signal.
type quotaSignal struct {
	Present      bool
	Strikes      int
	MaxRatio     float64
	WindowRatios map[time.Duration]float64
}

// ruleEvalContext carries request metadata, MMDB match outputs, and lazy
// per-request quota signal lookups into rule evaluation.
type ruleEvalContext struct {
	req         *http.Request
	addr        netip.Addr
	hasAddr     bool
	now         time.Time
	mmdbResults map[string]mmdbMatch
	app         *App

	quotaCache      map[string]quotaSignal
	quotaRatioCache map[string]bool
}

func (ctx *ruleEvalContext) quotaSignalFor(policy string, needRatios bool) quotaSignal {
	if ctx == nil || ctx.app == nil || !ctx.hasAddr {
		return quotaSignal{}
	}
	if ctx.quotaCache != nil {
		if sig, ok := ctx.quotaCache[policy]; ok {
			if !needRatios || ctx.quotaRatioCache[policy] {
				return sig
			}
		}
	}
	now := ctx.now
	if now.IsZero() {
		now = time.Now()
	}
	sig := ctx.app.QueryQuotaSignal(policy, ctx.addr, now, needRatios)
	if ctx.quotaCache == nil {
		ctx.quotaCache = make(map[string]quotaSignal, 2)
		ctx.quotaRatioCache = make(map[string]bool, 2)
	}
	ctx.quotaCache[policy] = sig
	if needRatios {
		ctx.quotaRatioCache[policy] = true
	}
	return sig
}

func parseFieldSelector(raw string) (fieldSelector, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fieldSelector{}, fmt.Errorf("empty field selector")
	}
	lower := strings.ToLower(trimmed)
	switch lower {
	case "path":
		return fieldSelector{kind: fieldPath}, nil
	case "uri":
		return fieldSelector{kind: fieldURI}, nil
	case "query":
		return fieldSelector{kind: fieldQuery}, nil
	case "method":
		return fieldSelector{kind: fieldMethod}, nil
	case "host":
		return fieldSelector{kind: fieldHost}, nil
	case "user_agent", "ua":
		return fieldSelector{kind: fieldUserAgent}, nil
	case "referer":
		return fieldSelector{kind: fieldReferer}, nil
	case "headers":
		return fieldSelector{kind: fieldHeaders}, nil
	case "client_ip":
		return fieldSelector{kind: fieldClientIP, isIP: true}, nil
	}

	if strings.HasPrefix(lower, "header.") {
		name := strings.TrimSpace(trimmed[len("header."):])
		if name == "" {
			return fieldSelector{}, fmt.Errorf("empty header name in field %q", raw)
		}
		return fieldSelector{kind: fieldHeaderSingle, name: http.CanonicalHeaderKey(name)}, nil
	}
	if strings.HasPrefix(lower, "var.") {
		name := strings.TrimSpace(trimmed[len("var."):])
		if name == "" {
			return fieldSelector{}, fmt.Errorf("empty variable name in field %q", raw)
		}
		return fieldSelector{kind: fieldVar, name: name}, nil
	}
	if strings.HasPrefix(lower, "mmdb.") {
		rest := strings.TrimSpace(trimmed[len("mmdb."):])
		if rest == "" {
			return fieldSelector{}, fmt.Errorf("empty mmdb name in field %q", raw)
		}
		if strings.HasSuffix(strings.ToLower(rest), ".matched") {
			name := strings.TrimSpace(rest[:len(rest)-len(".matched")])
			if name == "" {
				return fieldSelector{}, fmt.Errorf("empty mmdb name in field %q", raw)
			}
			return fieldSelector{kind: fieldMMDBMatched, name: name, isBool: true}, nil
		}
		return fieldSelector{kind: fieldMMDBValues, name: rest}, nil
	}
	if strings.HasPrefix(lower, "quota.strikes.") {
		policy := strings.TrimSpace(trimmed[len("quota.strikes."):])
		if policy == "" {
			return fieldSelector{}, fmt.Errorf("empty policy in field %q", raw)
		}
		return fieldSelector{
			kind:      fieldQuotaStrikes,
			name:      normalizePolicyName(policy),
			isNumeric: true,
		}, nil
	}
	if strings.HasPrefix(lower, "quota.ratio.") {
		rest := strings.TrimSpace(trimmed[len("quota.ratio."):])
		if rest == "" {
			return fieldSelector{}, fmt.Errorf("empty policy in field %q", raw)
		}
		if dot := strings.IndexByte(rest, '.'); dot >= 0 {
			policy := strings.TrimSpace(rest[:dot])
			winStr := strings.TrimSpace(rest[dot+1:])
			if policy == "" || winStr == "" {
				return fieldSelector{}, fmt.Errorf("invalid quota ratio field %q", raw)
			}
			dur, err := caddy.ParseDuration(winStr)
			if err != nil || dur <= 0 {
				return fieldSelector{}, fmt.Errorf("invalid window duration %q in field %q", winStr, raw)
			}
			return fieldSelector{
				kind:          fieldQuotaWindowRatio,
				name:          normalizePolicyName(policy),
				window:        dur,
				isNumeric:     true,
				needsQuotaRat: true,
			}, nil
		}
		return fieldSelector{
			kind:          fieldQuotaRatio,
			name:          normalizePolicyName(rest),
			isNumeric:     true,
			needsQuotaRat: true,
		}, nil
	}
	return fieldSelector{}, fmt.Errorf("unsupported v2 field %q", raw)
}

func compileRuleV2(r RuleV2) (*compiledRule, error) {
	if r.Enabled != nil && !*r.Enabled {
		return nil, nil
	}
	if strings.TrimSpace(r.ID) == "" {
		return nil, fmt.Errorf("rule is missing id")
	}
	if r.When == nil {
		return nil, fmt.Errorf("rule %q: missing 'when' condition", r.ID)
	}
	action := strings.ToLower(strings.TrimSpace(r.Action))
	if action == "" {
		return nil, fmt.Errorf("rule %q: missing 'action'", r.ID)
	}
	switch action {
	case ruleActionBlock, ruleActionAllow, ruleActionMonitor, ruleActionScore, ruleActionSetVar:
	default:
		return nil, fmt.Errorf("rule %q: unsupported action %q", r.ID, r.Action)
	}

	statusCode := r.Status
	if statusCode == 0 {
		statusCode = http.StatusForbidden
	}
	if action == ruleActionBlock || action == ruleActionScore {
		if statusCode < 400 || statusCode > 599 {
			return nil, fmt.Errorf("rule %q: invalid status %d", r.ID, statusCode)
		}
	}
	if action == ruleActionScore && r.Score <= 0 {
		return nil, fmt.Errorf("rule %q: score action requires score > 0", r.ID)
	}
	if action == ruleActionSetVar && len(r.SetVars) == 0 && len(r.MaxVars) == 0 {
		return nil, fmt.Errorf("rule %q: set_var action requires set_vars or max_vars", r.ID)
	}
	logMode := strings.ToLower(strings.TrimSpace(r.Log))
	switch logMode {
	case "", "none", "monitor":
	default:
		return nil, fmt.Errorf("rule %q: unsupported log mode %q (expected empty, none, or monitor)", r.ID, r.Log)
	}

	cond, err := compileCondition(r.When, 0)
	if err != nil {
		return nil, fmt.Errorf("rule %q: %w", r.ID, err)
	}

	var setVars map[string]string
	if len(r.SetVars) > 0 {
		setVars = make(map[string]string, len(r.SetVars))
		for k, v := range r.SetVars {
			k = strings.TrimSpace(k)
			if k == "" {
				return nil, fmt.Errorf("rule %q: set_vars key must not be empty", r.ID)
			}
			setVars[k] = v
		}
	}
	var maxVars map[string]int
	if len(r.MaxVars) > 0 {
		maxVars = make(map[string]int, len(r.MaxVars))
		for k, v := range r.MaxVars {
			k = strings.TrimSpace(k)
			if k == "" {
				return nil, fmt.Errorf("rule %q: max_vars key must not be empty", r.ID)
			}
			if _, conflict := setVars[k]; conflict {
				return nil, fmt.Errorf("rule %q: variable %q cannot appear in both set_vars and max_vars", r.ID, k)
			}
			maxVars[k] = v
		}
	}

	return &compiledRule{
		raw: Rule{
			ID:          r.ID,
			Description: r.Description,
			Priority:    r.Priority,
			Score:       r.Score,
			StatusCode:  statusCode,
		},
		mode:       action,
		statusCode: statusCode,
		cond:       cond,
		setVars:    setVars,
		maxVars:    maxVars,
		logMonitor: logMode == "monitor",
		extra:      r.Extra,
	}, nil
}

func compileCondition(c *Condition, depth int) (*compiledCondition, error) {
	if c == nil {
		return nil, fmt.Errorf("nil condition")
	}
	if depth > maxConditionDepth {
		return nil, fmt.Errorf("condition nesting exceeds max depth %d", maxConditionDepth)
	}

	hasAll := len(c.All) > 0
	hasAny := len(c.Any) > 0
	hasNot := c.Not != nil
	hasField := strings.TrimSpace(c.Field) != ""
	hasLeafOp := c.IgnoreCase ||
		len(c.Equals) > 0 || len(c.Contains) > 0 || len(c.Prefix) > 0 ||
		len(c.Suffix) > 0 || len(c.Regex) > 0 || len(c.CIDR) > 0 ||
		c.Exists != nil || c.GT != nil || c.GTE != nil || c.LT != nil || c.LTE != nil || c.EQ != nil

	kinds := 0
	if hasAll {
		kinds++
	}
	if hasAny {
		kinds++
	}
	if hasNot {
		kinds++
	}
	if hasField {
		kinds++
	}
	if kinds != 1 {
		return nil, fmt.Errorf("condition must specify exactly one of all, any, not, or field")
	}
	if !hasField && hasLeafOp {
		return nil, fmt.Errorf("boolean combinator (all/any/not) must not carry leaf operators")
	}

	if hasAll {
		children := make([]*compiledCondition, 0, len(c.All))
		for _, sub := range c.All {
			cc, err := compileCondition(sub, depth+1)
			if err != nil {
				return nil, err
			}
			children = append(children, cc)
		}
		return &compiledCondition{kind: condAll, children: children}, nil
	}
	if hasAny {
		children := make([]*compiledCondition, 0, len(c.Any))
		for _, sub := range c.Any {
			cc, err := compileCondition(sub, depth+1)
			if err != nil {
				return nil, err
			}
			children = append(children, cc)
		}
		return &compiledCondition{kind: condAny, children: children}, nil
	}
	if hasNot {
		child, err := compileCondition(c.Not, depth+1)
		if err != nil {
			return nil, err
		}
		return &compiledCondition{kind: condNot, child: child}, nil
	}

	sel, err := parseFieldSelector(c.Field)
	if err != nil {
		return nil, err
	}

	hasStringOp := len(c.Equals) > 0 || len(c.Contains) > 0 || len(c.Prefix) > 0 || len(c.Suffix) > 0 || len(c.Regex) > 0
	hasCIDROp := len(c.CIDR) > 0
	hasNumOp := c.GT != nil || c.GTE != nil || c.LT != nil || c.LTE != nil || c.EQ != nil
	hasExistsOp := c.Exists != nil

	if !hasStringOp && !hasCIDROp && !hasNumOp && !hasExistsOp {
		return nil, fmt.Errorf("condition on field %q must specify at least one operator", c.Field)
	}
	if sel.isNumeric && (hasStringOp || hasCIDROp) {
		return nil, fmt.Errorf("numeric field %q only supports numeric operators (gt, gte, lt, lte, eq, exists)", c.Field)
	}
	if !sel.isNumeric && hasNumOp {
		return nil, fmt.Errorf("non-numeric field %q does not support numeric operators", c.Field)
	}
	if hasCIDROp && !sel.isIP {
		return nil, fmt.Errorf("cidr operator is only valid on field client_ip (got %q)", c.Field)
	}

	cc := &compiledCondition{
		kind:       condLeaf,
		sel:        sel,
		ignoreCase: c.IgnoreCase,
		exists:     c.Exists,
		gt:         c.GT,
		gte:        c.GTE,
		lt:         c.LT,
		lte:        c.LTE,
		eq:         c.EQ,
	}

	norm := func(vals []string) []string {
		if len(vals) == 0 {
			return nil
		}
		out := make([]string, len(vals))
		for i, v := range vals {
			if c.IgnoreCase {
				out[i] = strings.ToLower(v)
			} else {
				out[i] = v
			}
		}
		return out
	}
	cc.equals = norm(c.Equals)
	cc.contains = norm(c.Contains)
	cc.prefix = norm(c.Prefix)
	cc.suffix = norm(c.Suffix)

	for _, pat := range c.Regex {
		expr := pat
		if c.IgnoreCase && !strings.HasPrefix(expr, "(?i)") {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("field %q: compile regex %q: %w", c.Field, pat, err)
		}
		cc.regexes = append(cc.regexes, re)
	}

	if hasCIDROp {
		trie, _, err := buildIPTrie(c.CIDR, true, nil)
		if err != nil {
			return nil, fmt.Errorf("field %q: compile cidr: %w", c.Field, err)
		}
		cc.cidrTrie = trie
	}
	return cc, nil
}

func (cc *compiledCondition) eval(ctx *ruleEvalContext) bool {
	switch cc.kind {
	case condAll:
		for _, ch := range cc.children {
			if !ch.eval(ctx) {
				return false
			}
		}
		return true
	case condAny:
		for _, ch := range cc.children {
			if ch.eval(ctx) {
				return true
			}
		}
		return false
	case condNot:
		return !cc.child.eval(ctx)
	case condLeaf:
		return cc.evalLeaf(ctx)
	default:
		return false
	}
}

func (cc *compiledCondition) evalLeaf(ctx *ruleEvalContext) bool {
	if cc.sel.isNumeric {
		val, present := cc.extractNumber(ctx)
		if cc.exists != nil && present != *cc.exists {
			return false
		}
		hasNumCmp := cc.gt != nil || cc.gte != nil || cc.lt != nil || cc.lte != nil || cc.eq != nil
		if hasNumCmp && !present {
			// 3-valued Option semantics: numeric comparisons on an Absent signal
			// (unregistered policy, missing window, or whitelisted client) never match.
			return false
		}
		if cc.gt != nil && !(val > *cc.gt) {
			return false
		}
		if cc.gte != nil && !(val >= *cc.gte) {
			return false
		}
		if cc.lt != nil && !(val < *cc.lt) {
			return false
		}
		if cc.lte != nil && !(val <= *cc.lte) {
			return false
		}
		if cc.eq != nil && !(val == *cc.eq) {
			return false
		}
		return true
	}

	if cc.cidrTrie != nil {
		if !ctx.hasAddr || !cc.cidrTrie.Contains(ctx.addr) {
			return false
		}
	}

	vals, present := cc.extractStrings(ctx)
	if cc.exists != nil && present != *cc.exists {
		return false
	}
	if len(cc.equals) == 0 && len(cc.contains) == 0 && len(cc.prefix) == 0 && len(cc.suffix) == 0 && len(cc.regexes) == 0 {
		return true
	}
	if len(vals) == 0 {
		return false
	}

	// Each specified operator must match at least one extracted value.
	if len(cc.equals) > 0 && !anyStringMatches(vals, cc.ignoreCase, func(s string) bool {
		for _, target := range cc.equals {
			if s == target {
				return true
			}
		}
		return false
	}) {
		return false
	}
	if len(cc.contains) > 0 && !anyStringMatches(vals, cc.ignoreCase, func(s string) bool {
		for _, target := range cc.contains {
			if strings.Contains(s, target) {
				return true
			}
		}
		return false
	}) {
		return false
	}
	if len(cc.prefix) > 0 && !anyStringMatches(vals, cc.ignoreCase, func(s string) bool {
		for _, target := range cc.prefix {
			if strings.HasPrefix(s, target) {
				return true
			}
		}
		return false
	}) {
		return false
	}
	if len(cc.suffix) > 0 && !anyStringMatches(vals, cc.ignoreCase, func(s string) bool {
		for _, target := range cc.suffix {
			if strings.HasSuffix(s, target) {
				return true
			}
		}
		return false
	}) {
		return false
	}
	if len(cc.regexes) > 0 {
		matched := false
		for _, v := range vals {
			for _, re := range cc.regexes {
				if re.MatchString(v) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func anyStringMatches(vals []string, ignoreCase bool, fn func(string) bool) bool {
	for _, v := range vals {
		if ignoreCase {
			v = strings.ToLower(v)
		}
		if fn(v) {
			return true
		}
	}
	return false
}

func (cc *compiledCondition) extractNumber(ctx *ruleEvalContext) (float64, bool) {
	sig := ctx.quotaSignalFor(cc.sel.name, cc.sel.needsQuotaRat)
	if !sig.Present {
		return 0, false
	}
	switch cc.sel.kind {
	case fieldQuotaStrikes:
		return float64(sig.Strikes), true
	case fieldQuotaRatio:
		return sig.MaxRatio, len(sig.WindowRatios) > 0
	case fieldQuotaWindowRatio:
		if sig.WindowRatios == nil {
			return 0, false
		}
		v, ok := sig.WindowRatios[cc.sel.window]
		return v, ok
	default:
		return 0, false
	}
}

func (cc *compiledCondition) extractStrings(ctx *ruleEvalContext) ([]string, bool) {
	r := ctx.req
	switch cc.sel.kind {
	case fieldPath:
		if r == nil || r.URL == nil {
			return nil, false
		}
		return []string{r.URL.Path}, r.URL.Path != ""
	case fieldURI:
		if r == nil || r.URL == nil {
			return nil, false
		}
		u := r.URL.RequestURI()
		return []string{u}, u != ""
	case fieldQuery:
		if r == nil || r.URL == nil {
			return nil, false
		}
		return []string{r.URL.RawQuery}, r.URL.RawQuery != ""
	case fieldMethod:
		if r == nil {
			return nil, false
		}
		return []string{r.Method}, r.Method != ""
	case fieldHost:
		if r == nil {
			return nil, false
		}
		return []string{r.Host}, r.Host != ""
	case fieldUserAgent:
		if r == nil {
			return nil, false
		}
		ua := r.UserAgent()
		return []string{ua}, ua != ""
	case fieldReferer:
		if r == nil {
			return nil, false
		}
		ref := r.Referer()
		return []string{ref}, ref != ""
	case fieldHeaderSingle:
		if r == nil {
			return nil, false
		}
		vals := r.Header[cc.sel.name]
		return vals, len(vals) > 0
	case fieldHeaders:
		if r == nil || len(r.Header) == 0 {
			return nil, false
		}
		var out []string
		for _, vals := range r.Header {
			out = append(out, vals...)
		}
		return out, len(out) > 0
	case fieldVar:
		if r == nil {
			return nil, false
		}
		v := caddyhttp.GetVar(r.Context(), cc.sel.name)
		if v == nil {
			return nil, false
		}
		s := fmt.Sprint(v)
		return []string{s}, s != ""
	case fieldClientIP:
		if !ctx.hasAddr {
			return nil, false
		}
		return []string{ctx.addr.String()}, true
	case fieldMMDBValues:
		if ctx.mmdbResults == nil {
			return nil, false
		}
		res, ok := ctx.mmdbResults[cc.sel.name]
		if !ok || !res.Matched {
			return nil, false
		}
		return res.Values, len(res.Values) > 0
	case fieldMMDBMatched:
		matched := false
		if ctx.mmdbResults != nil {
			if res, ok := ctx.mmdbResults[cc.sel.name]; ok {
				matched = res.Matched
			}
		}
		return []string{strconv.FormatBool(matched)}, matched
	default:
		return nil, false
	}
}

// applyMaxVar sets key to max(existing, val) as a decimal string in Caddy vars,
// so multiple escalating rules compose monotonically (e.g. challenge difficulty or risk tier).
func applyMaxVar(r *http.Request, key string, val int) int64 {
	best := int64(val)
	if existing := caddyhttp.GetVar(r.Context(), key); existing != nil {
		if prev, ok := parseVarInt(existing); ok && prev > best {
			best = prev
		}
	}
	caddyhttp.SetVar(r.Context(), key, strconv.FormatInt(best, 10))
	return best
}

// parseVarInt parses an exact int64 value across supported Go/JSON types,
// rejecting NaN, Inf, fractional floats, and out-of-int64 overflows uniformly.
func parseVarInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int8:
		return int64(x), true
	case int16:
		return int64(x), true
	case int32:
		return int64(x), true
	case int64:
		return x, true
	case uint:
		if uint64(x) > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case uint8:
		return int64(x), true
	case uint16:
		return int64(x), true
	case uint32:
		return int64(x), true
	case uint64:
		if x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case float32:
		f := float64(x)
		if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f || f < -9007199254740992 || f > 9007199254740992 {
			return 0, false
		}
		return int64(f), true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x || x < -9007199254740992 || x > 9007199254740992 {
			return 0, false
		}
		return int64(x), true
	case json.Number:
		n, err := strconv.ParseInt(strings.TrimSpace(x.String()), 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}
