package argus

import (
	"errors"
	"fmt"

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

type quotaMetrics struct {
	countedBytes       prometheus.Counter
	blocked            prometheus.Counter
	policyCountedBytes *prometheus.CounterVec
	policyBlocked      *prometheus.CounterVec
	strikes            *prometheus.CounterVec
	bans               *prometheus.CounterVec
}

func registerMetrics(registry *prometheus.Registry, statePath, policy string) (quotaMetrics, error) {
	if registry == nil {
		return quotaMetrics{}, errors.New("bandwidth quota metrics registry is unavailable")
	}
	if err := registerStateGauges(registry, statePath); err != nil {
		return quotaMetrics{}, err
	}
	if err := registerBanGauge(registry, statePath, policy); err != nil {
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
func registerStateGauges(registry *prometheus.Registry, statePath string) error {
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
			status, ok := lookupManagerStatus(statePath)
			if !ok {
				return 0
			}
			return value(status)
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

func registerBanGauge(registry *prometheus.Registry, statePath, policy string) error {
	collector := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace:   "caddy",
		Subsystem:   "bandwidth_quota",
		Name:        "active_bans",
		Help:        "Number of currently active repeat-offender bans for a state_path and policy.",
		ConstLabels: prometheus.Labels{"state_path": statePath, "policy": policy},
	}, func() float64 {
		return float64(lookupActiveBansCount(statePath, policy))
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
