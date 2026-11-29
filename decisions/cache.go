package decisions

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	csbouncer "github.com/crowdsecurity/go-cs-bouncer"
	"github.com/gaissmai/bart"
	"github.com/kdwils/envoy-proxy-bouncer/config"
	"github.com/kdwils/envoy-proxy-bouncer/ip"
	"github.com/kdwils/envoy-proxy-bouncer/logger"
	"github.com/kdwils/envoy-proxy-bouncer/pkg/cache"
	"github.com/kdwils/envoy-proxy-bouncer/pkg/crowdsec"
	"github.com/kdwils/envoy-proxy-bouncer/recorder"
	"github.com/kdwils/envoy-proxy-bouncer/version"
)

// OriginRemediationIPType is the aggregate key for active_decisions metrics.
type OriginRemediationIPType struct {
	Origin      string
	Remediation string
	IPType      string
}

// originIPType is the aggregate key for active_decisions metrics without remediation.
type originIPType struct {
	Origin string
	IPType string
}

const (
	remediationBan       = "ban"
	remediationCaptcha   = "captcha"
	remediationChallenge = "challenge"

	severityDeny    = 3
	severityUnknown = 2
	severityProve   = 1
)

type Cache struct {
	stream         *csbouncer.StreamBouncer
	decisions      *cache.Cache[string, map[string]models.Decision]
	MetricsService *crowdsec.MetricsService
	prom           *recorder.Recorder
	knownOrigins   *cache.Cache[string, struct{}]
	syncComplete   atomic.Bool
	cidrs          atomic.Pointer[bart.Table[models.Decision]]
}

func NewCache(cfg config.Bouncer, metricsService *crowdsec.MetricsService, prom *recorder.Recorder) (*Cache, error) {
	if err := cfg.ValidateAuth(); err != nil {
		return nil, err
	}

	stream, err := newStreamBouncer(cfg)
	if err != nil {
		return nil, err
	}
	dc := &Cache{
		stream:         stream,
		decisions:      cache.New[string, map[string]models.Decision](),
		MetricsService: metricsService,
		prom:           prom,
		knownOrigins:   cache.New[string, struct{}](),
	}

	return dc, nil
}

func newStreamBouncer(cfg config.Bouncer) (*csbouncer.StreamBouncer, error) {
	b := &csbouncer.StreamBouncer{
		APIKey:         cfg.ApiKey,
		APIUrl:         cfg.LAPIURL,
		UserAgent:      "envoy-proxy-bouncer/" + version.Version,
		TickerInterval: cfg.TickerInterval,
	}
	if cfg.TLS.Enabled {
		b.CertPath = cfg.TLS.CertPath
		b.KeyPath = cfg.TLS.KeyPath
		b.CAPath = cfg.TLS.CAPath
	}
	if cfg.TLS.Enabled && cfg.TLS.InsecureSkipVerify {
		v := cfg.TLS.InsecureSkipVerify
		b.InsecureSkipVerify = &v
	}
	b.RetryInitialConnect = true

	err := b.Init()
	return b, err
}

func NewLiveBouncer(cfg config.Bouncer) (*csbouncer.LiveBouncer, error) {
	if err := cfg.ValidateAuth(); err != nil {
		return nil, err
	}

	b := &csbouncer.LiveBouncer{
		APIKey:    cfg.ApiKey,
		APIUrl:    cfg.LAPIURL,
		UserAgent: "envoy-proxy-bouncer/" + version.Version,
	}

	if cfg.TLS.Enabled {
		b.CertPath = cfg.TLS.CertPath
		b.KeyPath = cfg.TLS.KeyPath
		b.CAPath = cfg.TLS.CAPath
	}

	if cfg.TLS.InsecureSkipVerify {
		v := cfg.TLS.InsecureSkipVerify
		b.InsecureSkipVerify = &v
	}

	err := b.Init()
	return b, err
}

func (dc *Cache) GetDecision(ctx context.Context, ip string) (*models.Decision, error) {
	if !dc.syncComplete.Load() {
		return nil, errors.New("initial decision sync has not completed")
	}

	log := logger.FromContext(ctx)
	if ip == "" {
		log.Debug("no ip provided")
		return nil, errors.New("no ip found")
	}

	if slots, ok := dc.decisions.Get(ip); ok {
		decision, found := selectDecision(slots)
		if found {
			return &decision, nil
		}
	}

	if cidrs := dc.cidrs.Load(); cidrs != nil {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			log.Debug("invalid ip format", slog.String("ip", ip))
			return nil, nil
		}
		addr = addr.Unmap()

		if decision, ok := cidrs.Lookup(addr); ok {
			return &decision, nil
		}
	}

	return nil, nil
}

func (dc *Cache) Size() int {
	if dc.decisions == nil {
		return 0
	}
	return dc.decisions.Size()
}

func (dc *Cache) IsReady() bool {
	return dc.syncComplete.Load()
}

func (dc *Cache) GetOriginCounts() map[string]int {
	originCounts := make(map[string]int)
	for _, origin := range dc.knownOrigins.Keys() {
		originCounts[origin] = 0
	}

	for _, decision := range dc.allDecisions() {
		if decision.Origin != nil {
			originCounts[*decision.Origin]++
		}
	}

	return originCounts
}

func (dc *Cache) GetOriginRemediationIPTypeCounts() map[OriginRemediationIPType]int64 {
	counts := make(map[OriginRemediationIPType]int64)
	for _, decision := range dc.allDecisions() {
		ipType := decisionIPType(decision)
		if ipType == "" {
			continue
		}
		aggregate := OriginRemediationIPType{
			Origin:      crowdsec.DecisionOrigin(&decision),
			Remediation: decisionRemediation(decision),
			IPType:      ipType,
		}
		counts[aggregate]++
	}
	return counts
}

func (dc *Cache) getOriginIPTypeCounts() map[originIPType]int64 {
	counts := make(map[originIPType]int64)
	for _, decision := range dc.allDecisions() {
		ipType := decisionIPType(decision)
		if ipType == "" {
			continue
		}
		counts[originIPType{Origin: crowdsec.DecisionOrigin(&decision), IPType: ipType}]++
	}
	return counts
}

func (dc *Cache) allDecisions() []models.Decision {
	if dc.decisions == nil {
		return nil
	}

	decisions := make([]models.Decision, 0, dc.decisions.Size())
	for _, key := range dc.decisions.Keys() {
		slots, ok := dc.decisions.Get(key)
		if !ok {
			continue
		}
		for _, decision := range slots {
			decisions = append(decisions, decision)
		}
	}

	return decisions
}

func (dc *Cache) setDecision(value string, decision models.Decision) {
	slots, ok := dc.decisions.Get(value)
	merged := make(map[string]models.Decision, len(slots)+1)
	if ok {
		for remediation, existing := range slots {
			merged[remediation] = existing
		}
	}

	merged[decisionRemediation(decision)] = decision
	dc.decisions.Set(value, merged)
}

func (dc *Cache) deleteDecision(value string, decision models.Decision) {
	slots, ok := dc.decisions.Get(value)
	if !ok {
		return
	}

	remediation := decisionRemediation(decision)
	if remediation == "" {
		dc.decisions.Delete(value)
		return
	}

	if _, present := slots[remediation]; !present {
		return
	}

	remaining := make(map[string]models.Decision, len(slots)-1)
	for key, existing := range slots {
		if key == remediation {
			continue
		}
		remaining[key] = existing
	}

	if len(remaining) == 0 {
		dc.decisions.Delete(value)
		return
	}

	dc.decisions.Set(value, remaining)
}

func remediationSeverity(remediation string) int {
	switch remediation {
	case remediationBan:
		return severityDeny
	case remediationCaptcha, remediationChallenge:
		return severityProve
	}

	return severityUnknown
}

func selectDecision(slots map[string]models.Decision) (models.Decision, bool) {
	var selected models.Decision
	found := false

	for _, remediation := range sortedRemediations(slots) {
		if !found || remediationSeverity(remediation) > remediationSeverity(decisionRemediation(selected)) {
			selected = slots[remediation]
			found = true
		}
	}

	return selected, found
}

func sortedRemediations(slots map[string]models.Decision) []string {
	remediations := make([]string, 0, len(slots))
	for remediation := range slots {
		remediations = append(remediations, remediation)
	}
	sort.Strings(remediations)

	return remediations
}

func displaces(existing models.Decision, candidate models.Decision) bool {
	existingSeverity := remediationSeverity(decisionRemediation(existing))
	candidateSeverity := remediationSeverity(decisionRemediation(candidate))
	if candidateSeverity != existingSeverity {
		return candidateSeverity > existingSeverity
	}

	return decisionRemediation(candidate) < decisionRemediation(existing)
}

func decisionIPType(decision models.Decision) string {
	if decision.Value == nil {
		return ""
	}
	value := strings.TrimSpace(*decision.Value)
	if value == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(value); err == nil {
		return ip.Type(addr)
	}
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return ip.TypeFromPrefix(prefix)
	}
	return ""
}

func decisionRemediation(decision models.Decision) string {
	if decision.Type == nil {
		return ""
	}
	return strings.ToLower(*decision.Type)
}

func (dc *Cache) reconcileActiveDecisionMetrics() {
	if dc.MetricsService == nil {
		return
	}

	desiredActiveDecisions := make(map[string]crowdsec.Metric)
	for key, count := range dc.getOriginIPTypeCounts() {
		metricKey := "active_decisions:" + key.Origin + ":" + key.IPType
		desiredActiveDecisions[metricKey] = crowdsec.Metric{
			Name:   "active_decisions",
			Unit:   "decision",
			Value:  count,
			Labels: map[string]string{"origin": key.Origin, "ip_type": key.IPType},
		}
	}

	for metricKey, metric := range desiredActiveDecisions {
		dc.MetricsService.Set(metricKey, metric.Name, metric.Unit, metric.Value, metric.Labels)
	}
	for key := range dc.MetricsService.GetSnapshot() {
		if !strings.HasPrefix(key, "active_decisions:") {
			continue
		}
		if _, ok := desiredActiveDecisions[key]; ok {
			continue
		}
		dc.MetricsService.Delete(key)
	}
}

func (dc *Cache) buildIndex(ctx context.Context) *bart.Table[models.Decision] {
	logger := logger.FromContext(ctx).With(slog.String("component", "bouncer"), slog.String("method", "build_index"))

	var newCidrs bart.Table[models.Decision]

	for _, decision := range dc.allDecisions() {
		if decision.Value == nil {
			continue
		}

		value := strings.TrimSpace(*decision.Value)
		if value == "" {
			continue
		}

		if !isScope(decision, "Range") {
			continue
		}

		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			logger.Warn("skipping invalid decision cidr", slog.String("value", value), slog.Any("error", err))
			continue
		}

		prefix = prefix.Masked()

		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				logger.Warn("skipping invalid mapped cidr", slog.String("value", value))
				continue
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}

		if prefix.Bits() == prefix.Addr().BitLen() {
			continue
		}

		existing, ok := newCidrs.Get(prefix)
		if ok && !displaces(existing, decision) {
			continue
		}

		newCidrs.Insert(prefix, decision)
	}

	return &newCidrs
}

func (dc *Cache) Sync(ctx context.Context) error {
	if dc.stream == nil {
		return errors.New("stream not initialized")
	}

	logger := logger.FromContext(ctx).With(slog.String("component", "bouncer"), slog.String("method", "sync"))
	go func() {
		dc.stream.Run(ctx)
	}()

	for {
		select {
		case <-ctx.Done():
			logger.Debug("sync context done")
			dc.prom.SetLAPIStreamConnected(false)
			return nil
		case d, ok := <-dc.stream.Stream:
			if !ok {
				logger.Warn("decision stream closed; stopping sync")
				dc.prom.SetLAPIStreamConnected(false)
				return nil
			}
			if d == nil {
				continue
			}

			cidrChanged := false

			for _, decision := range d.Deleted {
				if decision == nil || decision.Value == nil {
					continue
				}

				logger.Debug("deleting decision", "decision", decision)
				if decision.Type == nil {
					logger.Warn("deleting decision with no type, removing every remediation for value", slog.String("value", *decision.Value))
				}
				dc.deleteDecision(*decision.Value, *decision)
				if decision.Origin != nil {
					dc.prom.IncLAPIDecisionsDeletedTotal(*decision.Origin)
				}
				if isScope(*decision, "Range") {
					cidrChanged = true
				}
			}

			for _, decision := range d.New {
				if decision == nil || decision.Value == nil {
					continue
				}
				logger.Debug("received new decision", "decision", decision)
				dc.setDecision(*decision.Value, *decision)
				if decision.Origin != nil {
					dc.knownOrigins.Set(*decision.Origin, struct{}{})
					dc.prom.IncLAPIDecisionsAddedTotal(*decision.Origin)
				}
				if isScope(*decision, "Range") {
					cidrChanged = true
				}
			}

			originCounts := dc.GetOriginCounts()

			for origin, count := range originCounts {
				dc.prom.SetDecisionCacheSize(origin, float64(count))
			}

			dc.reconcileActiveDecisionMetrics()

			dc.prom.SetLAPILastSyncTimestamp()

			if cidrChanged {
				dc.cidrs.Store(dc.buildIndex(ctx))
			}

			if dc.syncComplete.CompareAndSwap(false, true) {
				dc.prom.SetLAPIStreamConnected(true)
				logger.Info("initial decision sync complete")
			}
		}
	}
}

func isScope(decision models.Decision, scope string) bool {
	return decision.Scope != nil && *decision.Scope == scope
}
