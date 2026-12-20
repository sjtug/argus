package argus

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

func TestRuleExtraValidation(t *testing.T) {
	const file = `{"version":2,"rules":[{"id":"r","when":{"field":"path","equals":"/"},"action":"block","extra":%s}]}`
	for _, raw := range []string{
		`null`, `[]`, `"label"`, `{"key":null}`, `{"key":false}`, `{"key":1}`,
		`{"key":[]}`, `{"key":{}}`, `{"key":""}`, `{"":"value"}`, `{"two words":"v"}`, `{"a}":"v"}`,
	} {
		if _, err := parseRuleFileBytes("test", fmt.Appendf(nil, file, raw)); err == nil {
			t.Errorf("accepted invalid extra: %s", raw)
		}
	}
	for _, raw := range []string{`{}`, `{"ban_reason":"site.example","category.v2-id":"a:b"}`} {
		if _, err := parseRuleFileBytes("test", fmt.Appendf(nil, file, raw)); err != nil {
			t.Errorf("rejected valid extra %s: %v", raw, err)
		}
	}
}

func TestRuleExtraMatchesAndDecisions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json")
	const rules = `{"version":2,"rules":[
		{"id":"tag","action":"set_var","set_vars":{"stage":"ready"},"when":{"field":"path","prefix":"/test"},"extra":{"ban_reason":"site.first","category":"test"}},
		{"id":"watch","priority":1,"action":"monitor","when":{"field":"path","prefix":"/test"},"extra":{"ban_reason":"site.first","status":"literal:marker"}},
		{"id":"must-not-see-extra","action":"block","status":451,"when":{"field":"var.argus_extra.ban_reason","exists":true}},
		{"id":"pass","action":"allow","when":{"field":"path","equals":"/test/pass"},"extra":{"ban_reason":"site.pass"}},
		{"id":"points","action":"score","score":10,"when":{"field":"path","equals":"/test/score"},"extra":{"ban_reason":"site.score"}},
		{"id":"stop","action":"block","when":{"field":"var.stage","equals":"ready"},"extra":{"ban_reason":"site.stop"}},
		{"id":"last","action":"monitor","when":{"field":"path","prefix":"/test"},"extra":{"ban_reason":"unreachable"}},
		{"id":"plain","action":"block","when":{"field":"path","equals":"/plain"}}
	]}`
	if err := os.WriteFile(path, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Argus{
		RuleFiles:   []string{path},
		LogPath:     filepath.Join(dir, "decisions.json"),
		LogSeverity: "info",
		LogRoll:     LogRollConfig{Disabled: true},
	}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer m.Cleanup()
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})
	for _, tc := range []struct {
		path string
		code int
		want []string
	}{
		{"/test/pass", 200, []string{"site.first", "site.pass"}},
		{"/test/deny", 403, []string{"site.first", "site.stop"}},
		{"/test/score", 403, []string{"site.first", "site.score"}},
		{"/plain", 403, nil},
		{"/other", 200, nil},
	} {
		r := reqWithCaddyVars(http.MethodGet, "https://mirror.test"+tc.path, "192.0.2.1:1234")
		w := httptest.NewRecorder()
		if err := m.ServeHTTP(w, r, next); err != nil || w.Code != tc.code {
			t.Fatalf("%s: status %d, error %v", tc.path, w.Code, err)
		}
		got, ok := caddyhttp.GetVar(r.Context(), "argus_extra.ban_reason").([]string)
		if ok != (tc.want != nil) || !slices.Equal(got, tc.want) {
			t.Fatalf("%s: reasons %v, want %v", tc.path, got, tc.want)
		}
		if ok {
			category, _ := caddyhttp.GetVar(r.Context(), "argus_extra.category").([]string)
			if !slices.Equal(category, []string{"test"}) {
				t.Fatalf("missing metadata from set_var rule: %v", category)
			}
			got[0] = "changed in this request only"
		}
	}

	f, err := os.Open(m.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	watch := map[string]string{"ban_reason": "site.first", "status": "literal:marker"}
	for _, want := range []struct {
		id     string
		status int
		extra  map[string]string
	}{
		{"watch", 0, watch}, // allow does not force a new log entry
		{"watch", 0, watch},
		{"stop", 403, map[string]string{"ban_reason": "site.stop"}},
		{"watch", 0, watch},
		{"points", 403, map[string]string{"ban_reason": "site.score"}},
		{"plain", 403, nil},
	} {
		var row struct {
			RuleID string `json:"rule_id"`
			Status int
			Extra  map[string]string
		}
		if err := dec.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if row.RuleID != want.id || row.Status != want.status || !reflect.DeepEqual(row.Extra, want.extra) {
			t.Fatalf("decision %+v, want %+v", row, want)
		}
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		t.Fatalf("expected end of decision log, got %v", err)
	}
}

func TestRuleExtraReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	rs := &ruleSet{paths: []string{path}, logger: zap.NewNop()}
	for _, tc := range []struct {
		value string
		valid bool
		want  string
	}{{`"initial"`, true, "initial"}, {`null`, false, "initial"}, {`"updated"`, true, "updated"}} {
		data := fmt.Appendf(nil, `{"version":2,"rules":[{"id":"test","action":"monitor","when":{"field":"path","equals":"/"},"extra":{"label":%s}}]}`, tc.value)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := rs.reload(); (err == nil) != tc.valid {
			t.Fatalf("reload %s: %v", tc.value, err)
		}
		res := rs.Evaluate(httptest.NewRequest(http.MethodGet, "/", nil), 10)
		if !slices.Equal(res.Extra["label"], []string{tc.want}) {
			t.Fatalf("after %s: got %v, want %s", tc.value, res.Extra, tc.want)
		}
	}
}
