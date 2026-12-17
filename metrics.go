package argus

import (
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type argusMetrics struct {
	decisions *prometheus.CounterVec
}

func registerArgusMetrics(registry *prometheus.Registry) (argusMetrics, error) {
	if registry == nil {
		return argusMetrics{}, nil
	}
	decisions, err := registerCounterVec(registry, prometheus.CounterOpts{
		Namespace: "caddy",
		Subsystem: "argus",
		Name:      "decisions_total",
		Help:      "Security decisions made by Argus rules, IP/DNS lists, MMDB lookups, and dynamic strike bans.",
	}, []string{"component", "action", "reason"})
	if err != nil {
		return argusMetrics{}, err
	}
	return argusMetrics{decisions: decisions}, nil
}

func (m argusMetrics) inc(component, action, reason string) {
	if m.decisions != nil {
		m.decisions.WithLabelValues(component, action, reason).Inc()
	}
}

// A registry owns a single collector. Resolve the current App on every scrape
// so neither quota gauge callbacks nor health gauges pin retired handlers.
type appMetrics struct {
	app atomic.Pointer[App]
}

var (
	buildEpochDesc = prometheus.NewDesc("caddy_argus_mmdb_build_epoch", "Build time of the active MMDB in Unix seconds.", []string{"name"}, nil)
	nodesDesc      = prometheus.NewDesc("caddy_argus_mmdb_nodes", "Number of search tree nodes in the active MMDB.", []string{"name"}, nil)
	entriesDesc    = prometheus.NewDesc("caddy_argus_list_entries", "Number of entries in the active Argus list.", []string{"kind", "name"}, nil)
	errorsDesc     = prometheus.NewDesc("caddy_argus_reload_errors_total", "Failed hot reloads of an Argus resource.", []string{"kind", "name"}, nil)
)

func registerAppMetrics(reg *prometheus.Registry, a *App) (*appMetrics, error) {
	if reg == nil {
		return nil, nil
	}
	m := new(appMetrics)
	m.app.Store(a)
	if err := reg.Register(m); err != nil {
		var dup prometheus.AlreadyRegisteredError
		if !errors.As(err, &dup) {
			return nil, fmt.Errorf("register Argus health metrics: %w", err)
		}
		existing, ok := dup.ExistingCollector.(*appMetrics)
		if !ok {
			return nil, fmt.Errorf("incompatible Argus health collector: %w", err)
		}
		existing.app.Store(a)
		m = existing
	}
	return m, nil
}

func (*appMetrics) Describe(ch chan<- *prometheus.Desc) {
	ch <- buildEpochDesc
	ch <- nodesDesc
	ch <- entriesDesc
	ch <- errorsDesc
}

func (m *appMetrics) Collect(ch chan<- prometheus.Metric) {
	a := m.app.Load()
	// Copy values, not handles. Never hold an App lock while sending on ch.
	type label struct{ kind, name string }
	type sample struct{ entries, epoch, failures uint64 }
	samples := make(map[label]sample)
	a.mu.Lock()
	for _, e := range a.ipSets {
		s := e.val
		kind := "ip_blacklist"
		if s.strict {
			kind = "ip_whitelist"
		}
		samples[label{kind, s.metricName}] = sample{entries: uint64(s.Count()), failures: s.reloadErrors.Load()}
	}
	for name, e := range a.dnsSets {
		samples[label{"dns_blacklist", name}] = sample{entries: uint64(e.val.Count()), failures: e.val.reloadErrors.Load()}
	}
	for _, e := range a.ruleSets {
		name := e.val.paths[0]
		if len(e.val.paths) > 1 {
			name = fmt.Sprintf("%q", e.val.paths)
		}
		samples[label{"rules", name}] = sample{entries: uint64(e.val.Count()), failures: e.val.reloadErrors.Load()}
	}
	for _, e := range a.mmdbs {
		db := e.val
		for name := range db.names {
			if name == "" {
				name = db.path
			}
			key := label{"mmdb", name}
			// If distinct databases reuse a name, expose the oldest build and
			// its node count, and count failures from all contributing readers.
			v, seen := samples[key]
			epoch, nodes := db.buildEpoch.Load(), db.nodeCount.Load()
			if !seen || epoch < v.epoch || (epoch == v.epoch && nodes < v.entries) {
				v.epoch = epoch
				v.entries = nodes
			}
			v.failures += db.reloadErrors.Load()
			samples[key] = v
		}
	}
	a.mu.Unlock()
	now := time.Now()
	var bans float64
	a.banMu.Lock()
	for _, rec := range a.globalBans {
		if !rec.expiredAt(now) {
			bans++
		}
	}
	a.banMu.Unlock()
	ch <- prometheus.MustNewConstMetric(entriesDesc, prometheus.GaugeValue, bans, "global_bans", "global")
	for l, v := range samples {
		if l.kind == "mmdb" {
			ch <- prometheus.MustNewConstMetric(buildEpochDesc, prometheus.GaugeValue, float64(v.epoch), l.name)
			ch <- prometheus.MustNewConstMetric(nodesDesc, prometheus.GaugeValue, float64(v.entries), l.name)
		} else {
			ch <- prometheus.MustNewConstMetric(entriesDesc, prometheus.GaugeValue, float64(v.entries), l.kind, l.name)
		}
		ch <- prometheus.MustNewConstMetric(errorsDesc, prometheus.CounterValue, float64(v.failures), l.kind, l.name)
	}
}

type quotaMetrics struct {
	countedBytes       prometheus.Counter
	blocked            prometheus.Counter
	policyCountedBytes *prometheus.CounterVec
	policyBlocked      *prometheus.CounterVec
	strikes            *prometheus.CounterVec
	bans               *prometheus.CounterVec
}

func registerMetrics(registry *prometheus.Registry, app *App, statePath, policy string) (quotaMetrics, error) {
	if registry == nil {
		// Standalone contexts have no Caddy registry. Keep counter calls usable.
		registry = prometheus.NewRegistry()
	}
	source, err := registerAppMetrics(registry, app)
	if err != nil {
		return quotaMetrics{}, err
	}
	if err := registerStateGauges(registry, source, statePath); err != nil {
		return quotaMetrics{}, err
	}
	if err := registerBanGauge(registry, source, statePath, policy); err != nil {
		return quotaMetrics{}, err
	}
	countedBytes, err := registerCounter(registry, prometheus.CounterOpts{
		Namespace: "caddy",
		Subsystem: "bandwidth_quota",
		Name:      "counted_bytes_total",
		Help:      "Successful repository GET response bytes counted toward bandwidth quotas.",
	})
	if err != nil {
		return quotaMetrics{}, err
	}
	blocked, err := registerCounter(registry, prometheus.CounterOpts{
		Namespace: "caddy",
		Subsystem: "bandwidth_quota",
		Name:      "blocked_requests_total",
		Help:      "Repository GET requests rejected because a bandwidth quota or strike ban was active.",
	})
	if err != nil {
		return quotaMetrics{}, err
	}
	policyCountedBytes, err := registerCounterVec(registry, prometheus.CounterOpts{
		Namespace: "caddy",
		Subsystem: "bandwidth_quota",
		Name:      "policy_counted_bytes_total",
		Help:      "Successful GET response bytes counted toward a bandwidth quota policy.",
	}, []string{"policy"})
	if err != nil {
		return quotaMetrics{}, err
	}
	policyBlocked, err := registerCounterVec(registry, prometheus.CounterOpts{
		Namespace: "caddy",
		Subsystem: "bandwidth_quota",
		Name:      "policy_blocked_requests_total",
		Help:      "GET requests rejected by a bandwidth quota policy, labeled by reason (quota_exceeded or strike_ban).",
	}, []string{"policy", "reason"})
	if err != nil {
		return quotaMetrics{}, err
	}
	strikes, err := registerCounterVec(registry, prometheus.CounterOpts{
		Namespace: "caddy",
		Subsystem: "bandwidth_quota",
		Name:      "strikes_total",
		Help:      "Distinct bandwidth quota breach strikes recorded per policy.",
	}, []string{"policy"})
	if err != nil {
		return quotaMetrics{}, err
	}
	bans, err := registerCounterVec(registry, prometheus.CounterOpts{
		Namespace: "caddy",
		Subsystem: "bandwidth_quota",
		Name:      "bans_total",
		Help:      "Automatic repeat-offender bans issued per policy and scope.",
	}, []string{"policy", "scope"})
	if err != nil {
		return quotaMetrics{}, err
	}
	return quotaMetrics{
		countedBytes:       countedBytes,
		blocked:            blocked,
		policyCountedBytes: policyCountedBytes,
		policyBlocked:      policyBlocked,
		strikes:            strikes,
		bans:               bans,
	}, nil
}

func registerCounter(registry *prometheus.Registry, options prometheus.CounterOpts) (prometheus.Counter, error) {
	counter := prometheus.NewCounter(options)
	if err := registry.Register(counter); err != nil {
		var alreadyRegistered prometheus.AlreadyRegisteredError
		if errors.As(err, &alreadyRegistered) {
			existing, ok := alreadyRegistered.ExistingCollector.(prometheus.Counter)
			if !ok {
				return nil, fmt.Errorf("metric %s already registered with incompatible type", options.Name)
			}
			return existing, nil
		}
		return nil, fmt.Errorf("register metric %s: %w", options.Name, err)
	}
	return counter, nil
}

func registerCounterVec(registry *prometheus.Registry, options prometheus.CounterOpts, labels []string) (*prometheus.CounterVec, error) {
	vec := prometheus.NewCounterVec(options, labels)
	if err := registry.Register(vec); err != nil {
		var alreadyRegistered prometheus.AlreadyRegisteredError
		if errors.As(err, &alreadyRegistered) {
			existing, ok := alreadyRegistered.ExistingCollector.(*prometheus.CounterVec)
			if !ok {
				return nil, fmt.Errorf("metric %s already registered with incompatible type", options.Name)
			}
			return existing, nil
		}
		return nil, fmt.Errorf("register metric %s: %w", options.Name, err)
	}
	return vec, nil
}

// registerStateGauges exposes persistence health per state path.
func registerStateGauges(registry *prometheus.Registry, source *appMetrics, statePath string) error {
	labels := prometheus.Labels{"state_path": statePath}
	gauges := []struct {
		name  string
		help  string
		value func(usageStatus) float64
	}{
		{"state_persistent", "Whether the bandwidth quota state database is open (1) or enforcement is in-memory only (0).", func(s usageStatus) float64 { return boolGauge(s.persistent) }},
		{"state_loaded", "Whether persisted bandwidth quota history has been merged into memory (1) or is still loading (0).", func(s usageStatus) float64 { return boolGauge(s.loaded) }},
		{"state_file_bytes", "Size of the bandwidth quota state database file in bytes.", func(s usageStatus) float64 { return float64(s.fileBytes) }},
		{"state_last_rotation_timestamp_seconds", "Unix time of the last bandwidth quota state rotation, or 0 if never rotated.", func(s usageStatus) float64 {
			if s.lastRotation.IsZero() {
				return 0
			}
			return float64(s.lastRotation.Unix())
		}},
	}
	for _, gauge := range gauges {
		value := gauge.value
		collector := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Namespace:   "caddy",
			Subsystem:   "bandwidth_quota",
			Name:        gauge.name,
			Help:        gauge.help,
			ConstLabels: labels,
		}, func() float64 {
			manager := source.app.Load().usageManager(statePath)
			if manager == nil {
				return 0
			}
			return value(manager.status())
		})
		if err := registry.Register(collector); err != nil {
			var alreadyRegistered prometheus.AlreadyRegisteredError
			if errors.As(err, &alreadyRegistered) {
				continue
			}
			return fmt.Errorf("register bandwidth quota metric %s: %w", gauge.name, err)
		}
	}
	return nil
}

func registerBanGauge(registry *prometheus.Registry, source *appMetrics, statePath, policy string) error {
	collector := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace:   "caddy",
		Subsystem:   "bandwidth_quota",
		Name:        "active_bans",
		Help:        "Number of currently active repeat-offender bans for a state_path and policy.",
		ConstLabels: prometheus.Labels{"state_path": statePath, "policy": policy},
	}, func() float64 {
		if m := source.app.Load().usageManager(statePath); m != nil {
			return float64(m.activeBansCount(policy))
		}
		return 0
	})
	if err := registry.Register(collector); err != nil {
		var alreadyRegistered prometheus.AlreadyRegisteredError
		if errors.As(err, &alreadyRegistered) {
			return nil
		}
		return fmt.Errorf("register bandwidth quota metric active_bans: %w", err)
	}
	return nil
}

func boolGauge(value bool) float64 {
	if value {
		return 1
	}
	return 0
}
