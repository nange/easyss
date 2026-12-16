package config

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nange/easyss/v3/config"
)

func TestH3CongestionDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := ParseConfigJSON(`{"version":3,"servers":[{"host":"example.com","default":true}]}`)
	require.NoError(t, err)
	require.Equal(t, config.H3CongestionAuto, cfg.Transport.H3Congestion)
	require.Equal(t, uint64(config.DefaultClientH3MaxTxMbps), cfg.Transport.H3MaxTxMbps)
	require.Equal(t, uint64(config.DefaultClientH3MaxRxMbps), cfg.Transport.H3MaxRxMbps)
}

func TestH3CongestionValidation(t *testing.T) {
	t.Parallel()

	base := `{"version":3,"servers":[{"host":"example.com","default":true}],"transport":%s}`
	cases := []struct {
		name      string
		transport string
		wantMode  string
		wantTx    uint64
		wantRx    uint64
		wantErr   bool
	}{
		{name: "cubic", transport: `{"h3_congestion":"cubic"}`, wantErr: true},
		{name: "brutal_without_tx", transport: `{"h3_congestion":"brutal"}`, wantMode: config.H3CongestionBrutal, wantTx: config.DefaultClientH3MaxTxMbps, wantRx: config.DefaultClientH3MaxRxMbps},
		{name: "brutal_with_tx", transport: `{"h3_congestion":"brutal","h3_max_tx_mbps":100}`, wantMode: config.H3CongestionBrutal, wantTx: 100, wantRx: config.DefaultClientH3MaxRxMbps},
		{name: "auto_zero", transport: `{"h3_congestion":"auto"}`, wantMode: config.H3CongestionAuto, wantTx: config.DefaultClientH3MaxTxMbps, wantRx: config.DefaultClientH3MaxRxMbps},
		{name: "bbr_zero", transport: `{"h3_congestion":"bbr"}`, wantMode: config.H3CongestionBBR, wantTx: config.DefaultClientH3MaxTxMbps, wantRx: config.DefaultClientH3MaxRxMbps},
		{name: "clamped", transport: `{"h3_congestion":"auto","h3_max_tx_mbps":20000,"h3_max_rx_mbps":20000}`, wantMode: config.H3CongestionAuto, wantTx: config.MaxH3BandwidthMbps, wantRx: config.MaxH3BandwidthMbps},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseConfigJSON(fmt.Sprintf(base, tc.transport))
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantMode, cfg.Transport.H3Congestion)
			require.Equal(t, tc.wantTx, cfg.Transport.H3MaxTxMbps)
			require.Equal(t, tc.wantRx, cfg.Transport.H3MaxRxMbps)
		})
	}

	cfg, err := ParseConfigJSON(fmt.Sprintf(base, `{"h3_congestion":"auto","h3_max_tx_mbps":20000,"h3_max_rx_mbps":20000}`))
	require.NoError(t, err)
	require.Equal(t, uint64(config.MaxH3BandwidthMbps), cfg.Transport.H3MaxTxMbps)
	require.Equal(t, uint64(config.MaxH3BandwidthMbps), cfg.Transport.H3MaxRxMbps)
}

func TestExampleConfigH3Fields(t *testing.T) {
	t.Parallel()

	cfg := ExampleConfig()
	require.Equal(t, config.DefaultH3Congestion, cfg.Transport.H3Congestion)
	require.Equal(t, uint64(config.DefaultClientH3MaxTxMbps), cfg.Transport.H3MaxTxMbps)
	require.Equal(t, uint64(config.DefaultClientH3MaxRxMbps), cfg.Transport.H3MaxRxMbps)
	require.False(t, cfg.Transport.H3AutoUpgrade)
}

func TestH3AutoUpgradeConfig(t *testing.T) {
	t.Parallel()

	base := `{"version":3,"servers":[{"host":"example.com","default":true}],"transport":%s}`
	off, err := ParseConfigJSON(fmt.Sprintf(base, `{}`))
	require.NoError(t, err)
	require.False(t, off.Transport.H3AutoUpgrade, "h3_auto_upgrade must default to false")

	on, err := ParseConfigJSON(fmt.Sprintf(base, `{"h3_auto_upgrade":true}`))
	require.NoError(t, err)
	require.True(t, on.Transport.H3AutoUpgrade)
}
