package decisions

import (
	"context"
	"fmt"
	"testing"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/kdwils/envoy-proxy-bouncer/config"
	"github.com/kdwils/envoy-proxy-bouncer/pkg/crowdsec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCache(t *testing.T) *Cache {
	t.Helper()
	dc, err := NewCache(config.Bouncer{ApiKey: "test-key", LAPIURL: "http://localhost:8080"}, nil, nil)
	require.NoError(t, err)
	return dc
}

func newCacheWithMetrics(t *testing.T) (*Cache, *crowdsec.MetricsService) {
	t.Helper()
	metricsService, err := crowdsec.NewMetricsService(crowdsec.MetricsConfig{
		APIClient:   &apiclient.ApiClient{},
		Name:        "test-bouncer",
		BouncerType: "test-bouncer-type",
		Version:     "v1.0.0",
	})
	require.NoError(t, err)
	dc, err := NewCache(config.Bouncer{ApiKey: "test-key", LAPIURL: "http://localhost:8080"}, metricsService, nil)
	require.NoError(t, err)
	return dc, metricsService
}

func TestCache_GetDecisionBeforeInitialSync(t *testing.T) {
	dc := newCache(t)
	got, err := dc.GetDecision(t.Context(), "192.0.2.1")
	require.ErrorContains(t, err, "initial decision sync")
	assert.Nil(t, got)

	dc.syncComplete.Store(true)
	got, err = dc.GetDecision(t.Context(), "192.0.2.1")
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestCache_GetDecision(t *testing.T) {
	t.Run("empty ip", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		got, err := dc.GetDecision(t.Context(), "")
		require.Error(t, err)
		assert.Nil(t, got)
	})

	t.Run("empty cache returns nil", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.cidrs.Store(dc.buildIndex(t.Context()))
		got, err := dc.GetDecision(t.Context(), "192.168.1.1")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("decision found in cache", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		decision := models.Decision{Value: new("192.168.1.100"), Type: new("ban")}
		dc.setDecision("192.168.1.100", decision)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, decision, *got)
	})

	t.Run("re-delivery of the same remediation replaces it", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		ban := models.Decision{Value: new("192.168.1.100"), Type: new("ban"), Until: "2026-11-28T00:00:00Z"}
		extended := models.Decision{Value: new("192.168.1.100"), Type: new("ban"), Until: "2026-11-29T00:00:00Z"}
		dc.setDecision("192.168.1.100", ban)
		dc.setDecision("192.168.1.100", extended)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, extended, *got)
	})

	t.Run("ban outranks captcha for the same ip", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("192.168.1.100"), Type: new("ban")}
		dc.setDecision("192.168.1.100", models.Decision{Value: new("192.168.1.100"), Type: new("captcha")})
		dc.setDecision("192.168.1.100", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("ban outranks an unrecognised remediation for the same ip", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("192.168.1.100"), Type: new("ban")}
		dc.setDecision("192.168.1.100", want)
		dc.setDecision("192.168.1.100", models.Decision{Value: new("192.168.1.100"), Type: new("geo_block")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("unrecognised remediation outranks captcha for the same ip", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("192.168.1.100"), Type: new("geo_block")}
		dc.setDecision("192.168.1.100", models.Decision{Value: new("192.168.1.100"), Type: new("captcha")})
		dc.setDecision("192.168.1.100", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("tie between unrecognised remediations resolves by name", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("192.168.1.100"), Type: new("account_taken_over")}
		dc.setDecision("192.168.1.100", models.Decision{Value: new("192.168.1.100"), Type: new("zeta_block")})
		dc.setDecision("192.168.1.100", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("deleting a captcha leaves the ban", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("192.168.1.100"), Type: new("ban")}
		captcha := models.Decision{Value: new("192.168.1.100"), Type: new("captcha")}
		dc.setDecision("192.168.1.100", want)
		dc.setDecision("192.168.1.100", captcha)
		dc.deleteDecision("192.168.1.100", captcha)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("deleting a ban restores the captcha", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		ban := models.Decision{Value: new("192.168.1.100"), Type: new("ban")}
		want := models.Decision{Value: new("192.168.1.100"), Type: new("captcha")}
		dc.setDecision("192.168.1.100", ban)
		dc.setDecision("192.168.1.100", want)
		dc.deleteDecision("192.168.1.100", ban)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("deleting a decision with no type removes every remediation", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("192.168.1.100", models.Decision{Value: new("192.168.1.100"), Type: new("ban")})
		dc.setDecision("192.168.1.100", models.Decision{Value: new("192.168.1.100"), Type: new("captcha")})
		dc.deleteDecision("192.168.1.100", models.Decision{Value: new("192.168.1.100")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("deleting an absent remediation leaves the cache untouched", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("192.168.1.100"), Type: new("ban")}
		dc.setDecision("192.168.1.100", want)
		dc.deleteDecision("192.168.1.100", models.Decision{Value: new("192.168.1.100"), Type: new("captcha")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("decision not found in cache", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("192.168.1.100", models.Decision{Value: new("192.168.1.100"), Type: new("ban")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.99")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("exact ipv4 match", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("192.168.1.100"), Type: new("ban")}
		dc.setDecision("192.168.1.100", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("exact ipv6 match", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("2001:db8::1"), Type: new("captcha")}
		dc.setDecision("2001:db8::1", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "2001:db8::1")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("ipv4 cidr match", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Range")}
		dc.setDecision("10.0.0.0/8", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.1.2.3")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("ipv6 cidr match", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("2001:db8::/32"), Type: new("ban"), Scope: new("Range")}
		dc.setDecision("2001:db8::/32", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "2001:db8::abcd")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("no match", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("10.0.0.0/8", models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "172.16.0.1")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("exact ip overrides cidr", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("10.0.0.0/8", models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Range")})
		want := models.Decision{Value: new("10.0.0.50"), Type: new("captcha"), Scope: new("Ip")}
		dc.setDecision("10.0.0.50", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.0.0.50")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("more specific cidr overrides broader", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("10.0.0.0/8", models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Range")})
		want := models.Decision{Value: new("10.1.0.0/16"), Type: new("captcha"), Scope: new("Range")}
		dc.setDecision("10.1.0.0/16", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.1.5.5")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("invalid decision value is ignored", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("1.2.3.4"), Type: new("ban")}
		dc.setDecision("1.2.3.4", want)
		dc.setDecision("bad-key", models.Decision{Value: new("not-an-ip"), Type: new("ban")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "1.2.3.4")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)

		got2, err := dc.GetDecision(t.Context(), "not-an-ip")
		require.NoError(t, err)
		assert.Nil(t, got2)
	})

	t.Run("invalid ip format returns nil", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("1.2.3.4", models.Decision{Value: new("1.2.3.4"), Type: new("ban")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "not-an-ip")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("rebuild after delete removes entry", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("192.168.1.100", models.Decision{Value: new("192.168.1.100"), Type: new("ban")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))
		dc.deleteDecision("192.168.1.100", models.Decision{Value: new("192.168.1.100"), Type: new("ban")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "192.168.1.100")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("ipv4 mapped ipv6 cidr normalized", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("::ffff:10.0.0.0/104"), Type: new("ban"), Scope: new("Range")}
		dc.setDecision("::ffff:10.0.0.0/104", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.5.5.5")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("ipv4 mapped ipv6 cidr with bits less than 96 skipped", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("::ffff:10.0.0.0/64", models.Decision{Value: new("::ffff:10.0.0.0/64"), Type: new("ban"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.5.5.5")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("host prefix range decision skipped from cidr index", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("10.0.0.1/32", models.Decision{Value: new("10.0.0.1/32"), Type: new("ban"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.0.0.1")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("ipv6 host prefix range decision skipped from cidr index", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("2001:db8::1/128", models.Decision{Value: new("2001:db8::1/128"), Type: new("ban"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "2001:db8::1")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("ip scope decision with cidr value excluded from cidr index", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("10.0.0.0/8", models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Ip")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.5.5.5")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("nil decision value skipped", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("nil-key", models.Decision{Value: nil, Type: new("ban"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.0.0.1")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("empty decision value skipped", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("empty-key", models.Decision{Value: new(""), Type: new("ban"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.0.0.1")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("whitespace decision value skipped", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("ws-key", models.Decision{Value: new("   "), Type: new("ban"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.0.0.1")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("host bits normalized in cidr value", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("10.5.0.0/8"), Type: new("ban"), Scope: new("Range")}
		dc.setDecision("10.5.0.0/8", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.1.2.3")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("overlapping ipv6 cidrs longest prefix match", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("2001:db8::/32", models.Decision{Value: new("2001:db8::/32"), Type: new("ban"), Scope: new("Range")})
		want := models.Decision{Value: new("2001:db8:1::/48"), Type: new("captcha"), Scope: new("Range")}
		dc.setDecision("2001:db8:1::/48", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "2001:db8:1::5")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("weaker remediation does not displace a banned prefix", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		want := models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Range")}
		dc.setDecision("10.0.0.0/8", want)
		dc.setDecision("10.0.0.0/8", models.Decision{Value: new("10.0.0.0/8"), Type: new("captcha"), Scope: new("Range")})
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.1.1.1")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("banning a prefix displaces its captcha", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("10.0.0.0/8", models.Decision{Value: new("10.0.0.0/8"), Type: new("captcha"), Scope: new("Range")})
		want := models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Range")}
		dc.setDecision("10.0.0.0/8", want)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.1.1.1")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, want, *got)
	})

	t.Run("equal severity prefix tie resolves by remediation name", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		captcha := models.Decision{Value: new("10.0.0.0/24"), Type: new("captcha"), Scope: new("Range")}
		challenge := models.Decision{Value: new("10.0.0.0/24"), Type: new("challenge"), Scope: new("Range")}
		dc.setDecision("10.0.0.0/24", captcha)
		dc.setDecision("10.0.0.0/24", challenge)

		for range 400 {
			dc.cidrs.Store(dc.buildIndex(t.Context()))

			got, err := dc.GetDecision(t.Context(), "10.0.0.7")
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, captcha, *got)
		}
	})

	t.Run("nil cidrs table falls through to nil result", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		dc.setDecision("10.0.0.0/8", models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Range")})

		got, err := dc.GetDecision(t.Context(), "10.5.5.5")
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("rebuild after cidr deletion removes from index", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		ban := models.Decision{Value: new("10.0.0.0/8"), Type: new("ban"), Scope: new("Range")}
		captcha := models.Decision{Value: new("172.16.0.0/12"), Type: new("captcha"), Scope: new("Range")}
		dc.setDecision("10.0.0.0/8", ban)
		dc.setDecision("172.16.0.0/12", captcha)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "10.1.1.1")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, ban, *got)

		got2, err := dc.GetDecision(t.Context(), "172.16.5.5")
		require.NoError(t, err)
		require.NotNil(t, got2)
		assert.Equal(t, captcha, *got2)

		dc.deleteDecision("10.0.0.0/8", ban)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got3, err := dc.GetDecision(t.Context(), "10.1.1.1")
		require.NoError(t, err)
		assert.Nil(t, got3)

		got4, err := dc.GetDecision(t.Context(), "172.16.5.5")
		require.NoError(t, err)
		require.NotNil(t, got4)
		assert.Equal(t, captcha, *got4)
	})

	t.Run("buildIndex with only non-range decisions returns empty cidr index", func(t *testing.T) {
		dc := newCache(t)
		dc.syncComplete.Store(true)
		wantBan := models.Decision{Value: new("1.2.3.4"), Type: new("ban"), Scope: new("Ip")}
		wantCaptcha := models.Decision{Value: new("5.6.7.8"), Type: new("captcha"), Scope: new("Ip")}
		dc.setDecision("1.2.3.4", wantBan)
		dc.setDecision("5.6.7.8", wantCaptcha)
		dc.cidrs.Store(dc.buildIndex(t.Context()))

		got, err := dc.GetDecision(t.Context(), "1.2.3.4")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, wantBan, *got)

		got2, err := dc.GetDecision(t.Context(), "9.9.9.9")
		require.NoError(t, err)
		assert.Nil(t, got2)
	})
}

func makeDecisions(tb testing.TB, ctx context.Context, count int, cidrRatio float64) *Cache {
	tb.Helper()
	dc, err := NewCache(config.Bouncer{ApiKey: "test-key", LAPIURL: "http://localhost:8080"}, nil, nil)
	require.NoError(tb, err)

	dc.syncComplete.Store(true)

	cidrCount := int(float64(count) * cidrRatio)
	for i := 0; i < count-cidrCount; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		dec := models.Decision{Value: new(ip), Type: new("ban"), Scope: new("Ip")}
		dc.setDecision(ip, dec)
	}

	for i := range cidrCount {
		cidr := fmt.Sprintf("172.%d.0.0/16", i%256)
		dec := models.Decision{Value: new(cidr), Type: new("ban"), Scope: new("Range")}
		dc.setDecision(cidr, dec)
	}

	dc.cidrs.Store(dc.buildIndex(ctx))
	return dc
}

func BenchmarkGetDecision_ExactIP_1k(b *testing.B) {
	dc := makeDecisions(b, b.Context(), 1000, 0)
	ctx := b.Context()
	ips := make([]string, 1000)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
	}
	for i := 0; b.Loop(); i++ {
		dc.GetDecision(ctx, ips[i%1000])
	}
}

func BenchmarkGetDecision_ExactIP_10k(b *testing.B) {
	dc := makeDecisions(b, b.Context(), 10000, 0)
	ctx := b.Context()
	ips := make([]string, 10000)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
	}
	for i := 0; b.Loop(); i++ {
		dc.GetDecision(ctx, ips[i%10000])
	}
}

func BenchmarkGetDecision_CIDR_1k(b *testing.B) {
	dc := makeDecisions(b, b.Context(), 1000, 0.5)
	ctx := b.Context()
	ips := make([]string, 256)
	for i := range ips {
		ips[i] = fmt.Sprintf("172.%d.5.5", i)
	}
	for i := 0; b.Loop(); i++ {
		dc.GetDecision(ctx, ips[i%256])
	}
}

func BenchmarkGetDecision_Mixed_10k(b *testing.B) {
	dc := makeDecisions(b, b.Context(), 10000, 0.3)
	ctx := b.Context()
	ips := make([]string, 10000)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
	}
	for i := 0; b.Loop(); i++ {
		dc.GetDecision(ctx, ips[i%10000])
	}
}

func TestDecisionIPType(t *testing.T) {
	tests := []struct {
		name     string
		decision models.Decision
		want     string
	}{
		{
			name:     "ipv4 exact",
			decision: models.Decision{Value: new("192.168.1.100")},
			want:     "ipv4",
		},
		{
			name:     "ipv6 exact",
			decision: models.Decision{Value: new("2001:db8::1")},
			want:     "ipv6",
		},
		{
			name:     "ipv4 mapped ipv6 exact unmaps to ipv4",
			decision: models.Decision{Value: new("::ffff:192.168.1.100")},
			want:     "ipv4",
		},
		{
			name:     "ipv4 cidr",
			decision: models.Decision{Value: new("10.0.0.0/8")},
			want:     "ipv4",
		},
		{
			name:     "ipv6 cidr",
			decision: models.Decision{Value: new("2001:db8::/32")},
			want:     "ipv6",
		},
		{
			name:     "nil value",
			decision: models.Decision{Value: nil},
			want:     "",
		},
		{
			name:     "invalid value",
			decision: models.Decision{Value: new("not-an-ip")},
			want:     "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, decisionIPType(tt.decision))
		})
	}
}

func TestDecisionRemediation(t *testing.T) {
	tests := []struct {
		name     string
		decision models.Decision
		want     string
	}{
		{
			name:     "ban lowercased",
			decision: models.Decision{Type: new("BAN")},
			want:     "ban",
		},
		{
			name:     "captcha lowercased",
			decision: models.Decision{Type: new("Captcha")},
			want:     "captcha",
		},
		{
			name:     "nil type",
			decision: models.Decision{Type: nil},
			want:     "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, decisionRemediation(tt.decision))
		})
	}
}

func TestCache_ActiveDecisionsByOriginRemediationIPType(t *testing.T) {
	t.Run("aggregates decisions in cache", func(t *testing.T) {
		dc := newCache(t)

		ban := models.Decision{
			Value:    new("192.168.1.100"),
			Type:     new("ban"),
			Origin:   new("cscli"),
			Scenario: new("crowdsecurity/test"),
		}
		captcha := models.Decision{
			Value:  new("2001:db8::1"),
			Type:   new("captcha"),
			Origin: new("CAPI"),
		}

		dc.setDecision(*ban.Value, ban)
		dc.setDecision("192.168.1.101", ban)
		dc.setDecision(*captcha.Value, captcha)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "cscli", Remediation: "ban", IPType: "ipv4"}:    2,
			{Origin: "CAPI", Remediation: "captcha", IPType: "ipv6"}: 1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("removing decisions updates counts", func(t *testing.T) {
		dc := newCache(t)

		ban := models.Decision{
			Value:  new("192.168.1.100"),
			Type:   new("ban"),
			Origin: new("cscli"),
		}
		captcha := models.Decision{
			Value:  new("2001:db8::1"),
			Type:   new("captcha"),
			Origin: new("CAPI"),
		}

		dc.setDecision(*ban.Value, ban)
		dc.setDecision(*captcha.Value, captcha)
		dc.deleteDecision(*ban.Value, ban)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "CAPI", Remediation: "captcha", IPType: "ipv6"}: 1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("lists origin includes scenario", func(t *testing.T) {
		dc := newCache(t)

		list := models.Decision{
			Value:    new("10.0.0.0/8"),
			Type:     new("ban"),
			Origin:   new("lists"),
			Scenario: new("blocklist-name"),
		}

		dc.setDecision(*list.Value, list)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "lists:blocklist-name", Remediation: "ban", IPType: "ipv4"}: 1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("skips decisions without valid ip type", func(t *testing.T) {
		dc := newCache(t)

		invalid := models.Decision{
			Value:  new("not-an-ip"),
			Type:   new("ban"),
			Origin: new("cscli"),
		}
		ban := models.Decision{
			Value:  new("192.168.1.100"),
			Type:   new("ban"),
			Origin: new("cscli"),
		}

		dc.setDecision(*invalid.Value, invalid)
		dc.setDecision(*ban.Value, ban)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "cscli", Remediation: "ban", IPType: "ipv4"}: 1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("cidr range decisions", func(t *testing.T) {
		dc := newCache(t)

		ipv4Range := models.Decision{
			Value:  new("10.0.0.0/8"),
			Type:   new("ban"),
			Origin: new("cscli"),
			Scope:  new("Range"),
		}
		ipv6Range := models.Decision{
			Value:  new("2001:db8::/32"),
			Type:   new("ban"),
			Origin: new("CAPI"),
			Scope:  new("Range"),
		}

		dc.setDecision(*ipv4Range.Value, ipv4Range)
		dc.setDecision(*ipv6Range.Value, ipv6Range)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "cscli", Remediation: "ban", IPType: "ipv4"}: 1,
			{Origin: "CAPI", Remediation: "ban", IPType: "ipv6"}:  1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("refresh of the same remediation does not double count", func(t *testing.T) {
		dc := newCache(t)

		ban := models.Decision{
			Value:  new("192.168.1.100"),
			Type:   new("ban"),
			Origin: new("cscli"),
		}
		extended := models.Decision{
			Value:  new("192.168.1.100"),
			Type:   new("ban"),
			Origin: new("cscli"),
			Until:  "2026-11-29T00:00:00Z",
		}

		dc.setDecision(*ban.Value, ban)
		dc.setDecision(*extended.Value, extended)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "cscli", Remediation: "ban", IPType: "ipv4"}: 1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("distinct remediations for one ip count as two decisions", func(t *testing.T) {
		dc := newCache(t)

		ban := models.Decision{
			Value:  new("192.168.1.100"),
			Type:   new("ban"),
			Origin: new("cscli"),
		}
		captcha := models.Decision{
			Value:  new("192.168.1.100"),
			Type:   new("captcha"),
			Origin: new("CAPI"),
		}

		dc.setDecision(*ban.Value, ban)
		dc.setDecision(*captcha.Value, captcha)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "CAPI", Remediation: "captcha", IPType: "ipv4"}: 1,
			{Origin: "cscli", Remediation: "ban", IPType: "ipv4"}:    1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("nil origin defaults to crowdsec", func(t *testing.T) {
		dc := newCache(t)

		ban := models.Decision{
			Value: new("192.168.1.100"),
			Type:  new("ban"),
		}

		dc.setDecision(*ban.Value, ban)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "crowdsec", Remediation: "ban", IPType: "ipv4"}: 1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("nil type uses empty remediation", func(t *testing.T) {
		dc := newCache(t)

		ban := models.Decision{
			Value:  new("192.168.1.100"),
			Origin: new("cscli"),
		}

		dc.setDecision(*ban.Value, ban)

		assert.Equal(t, map[OriginRemediationIPType]int64{
			{Origin: "cscli", Remediation: "", IPType: "ipv4"}: 1,
		}, dc.GetOriginRemediationIPTypeCounts())
	})

	t.Run("reconcile sets metrics from cache", func(t *testing.T) {
		dc, metricsService := newCacheWithMetrics(t)

		ban := models.Decision{
			Value:  new("192.168.1.100"),
			Type:   new("ban"),
			Origin: new("cscli"),
		}
		dc.setDecision(*ban.Value, ban)

		dc.reconcileActiveDecisionMetrics()

		assert.Equal(t, map[string]crowdsec.Metric{
			"active_decisions:cscli:ipv4": {
				Name:   "active_decisions",
				Unit:   "decision",
				Value:  1,
				Labels: map[string]string{"origin": "cscli", "ip_type": "ipv4"},
			},
		}, metricsService.GetSnapshot())
	})

	t.Run("reconcile removes stale metrics", func(t *testing.T) {
		dc, metricsService := newCacheWithMetrics(t)

		metricsService.Set("active_decisions:cscli:ban:ipv4", "active_decisions", "decision", 1, map[string]string{"origin": "cscli", "remediation": "ban", "ip_type": "ipv4"})
		metricsService.Set("active_decisions:CAPI:captcha:ipv6", "active_decisions", "decision", 1, map[string]string{"origin": "CAPI", "remediation": "captcha", "ip_type": "ipv6"})

		ban := models.Decision{
			Value:  new("192.168.1.100"),
			Type:   new("ban"),
			Origin: new("cscli"),
		}
		dc.setDecision(*ban.Value, ban)

		dc.reconcileActiveDecisionMetrics()

		assert.Equal(t, map[string]crowdsec.Metric{
			"active_decisions:cscli:ipv4": {
				Name:   "active_decisions",
				Unit:   "decision",
				Value:  1,
				Labels: map[string]string{"origin": "cscli", "ip_type": "ipv4"},
			},
		}, metricsService.GetSnapshot())
	})
}

func TestCache_PublishedSlotMapIsNotMutated(t *testing.T) {
	dc := newCache(t)
	dc.syncComplete.Store(true)

	ban := models.Decision{Value: new("192.0.2.11"), Type: new("ban"), Scope: new("Exact")}
	dc.setDecision(*ban.Value, ban)

	published, ok := dc.decisions.Get(*ban.Value)
	require.True(t, ok)
	assert.Equal(t, map[string]models.Decision{"ban": ban}, published)

	captcha := models.Decision{Value: new("192.0.2.11"), Type: new("captcha"), Scope: new("Exact")}
	dc.setDecision(*captcha.Value, captcha)
	dc.deleteDecision(*ban.Value, ban)

	assert.Equal(t, map[string]models.Decision{"ban": ban}, published)
}

func TestCache_GetOriginCounts(t *testing.T) {
	dc := newCache(t)
	dc.syncComplete.Store(true)

	ban := models.Decision{Value: new("192.0.2.10"), Type: new("ban"), Scope: new("Exact"), Origin: new("cscli")}
	captcha := models.Decision{Value: new("192.0.2.10"), Type: new("captcha"), Scope: new("Exact"), Origin: new("cscli")}
	dc.setDecision(*ban.Value, ban)
	dc.setDecision(*captcha.Value, captcha)

	assert.Equal(t, map[string]int{"cscli": 2}, dc.GetOriginCounts())
	assert.Equal(t, 1, dc.Size())
}
