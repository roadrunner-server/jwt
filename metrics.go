package jwt

import "github.com/prometheus/client_golang/prometheus"

const (
	statusValid     = "valid"
	statusSkipped   = "skipped"
	statusAnonymous = "anonymous"
	statusRejected  = "rejected"
)

type metrics struct {
	requests *prometheus.CounterVec
}

func newMetrics() *metrics {
	return &metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "rr_http",
			Name:      "jwt_requests_total",
			Help:      "Total number of HTTP requests processed by the JWT middleware.",
		}, []string{"status"}),
	}
}

func (m *metrics) inc(status string) {
	m.requests.WithLabelValues(status).Inc()
}

// MetricsCollector returns Prometheus collectors exported to the RoadRunner metrics plugin.
func (p *Plugin) MetricsCollector() []prometheus.Collector {
	return []prometheus.Collector{p.metrics.requests}
}
