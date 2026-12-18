package config

import (
	"encoding/json"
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
}

func TestBuildSimpleConfigH3Fields(t *testing.T) {
	t.Parallel()

	t.Run("默认值", func(t *testing.T) {
		cfg, err := BuildSimpleConfig(&config.SimpleConfig{Server: "example.com", Password: "secret"})
		require.NoError(t, err)
		require.Equal(t, config.ProtocolAuto, cfg.Transport.Protocol)
		require.Equal(t, config.DefaultH3Congestion, cfg.Transport.H3Congestion)
		require.Equal(t, uint64(config.DefaultClientH3MaxTxMbps), cfg.Transport.H3MaxTxMbps)
		require.Equal(t, uint64(config.DefaultClientH3MaxRxMbps), cfg.Transport.H3MaxRxMbps)
	})

	t.Run("显式配置", func(t *testing.T) {
		cfg, err := BuildSimpleConfig(&config.SimpleConfig{
			Server:        "example.com",
			Password:      "secret",
			OutboundProto: "h3",
			H3Congestion:  "brutal",
			H3MaxTxMbps:   100,
			H3MaxRxMbps:   200,
		})
		require.NoError(t, err)
		require.Equal(t, config.ProtocolH3, cfg.Transport.Protocol)
		require.Equal(t, config.H3CongestionBrutal, cfg.Transport.H3Congestion)
		require.Equal(t, uint64(100), cfg.Transport.H3MaxTxMbps)
		require.Equal(t, uint64(200), cfg.Transport.H3MaxRxMbps)
	})

	t.Run("模式与带宽归一化", func(t *testing.T) {
		cfg, err := BuildSimpleConfig(&config.SimpleConfig{
			Server:       "example.com",
			Password:     "secret",
			H3Congestion: " BBR ",
			H3MaxTxMbps:  0,
			H3MaxRxMbps:  20000,
		})
		require.NoError(t, err)
		require.Equal(t, config.H3CongestionBBR, cfg.Transport.H3Congestion)
		require.Equal(t, uint64(config.DefaultClientH3MaxTxMbps), cfg.Transport.H3MaxTxMbps)
		require.Equal(t, uint64(config.MaxH3BandwidthMbps), cfg.Transport.H3MaxRxMbps)
	})

	t.Run("非法拥塞模式", func(t *testing.T) {
		_, err := BuildSimpleConfig(&config.SimpleConfig{
			Server:       "example.com",
			Password:     "secret",
			H3Congestion: "cubic",
		})
		require.ErrorContains(t, err, "h3_congestion")
	})

	t.Run("负带宽", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			tx   int64
			rx   int64
		}{
			{name: "tx", tx: -1},
			{name: "rx", rx: -1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := BuildSimpleConfig(&config.SimpleConfig{
					Server:      "example.com",
					Password:    "secret",
					H3MaxTxMbps: tc.tx,
					H3MaxRxMbps: tc.rx,
				})
				require.ErrorContains(t, err, "must be >= 0")
			})
		}
	})

	t.Run("出口协议", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			proto string
			want  string
		}{
			{name: "empty", want: config.ProtocolAuto},
			{name: "auto", proto: "auto", want: config.ProtocolAuto},
			{name: "h2", proto: "h2", want: config.ProtocolH2},
			{name: "h3", proto: "h3", want: config.ProtocolH3},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg, err := BuildSimpleConfig(&config.SimpleConfig{
					Server:        "example.com",
					Password:      "secret",
					OutboundProto: tc.proto,
				})
				require.NoError(t, err)
				require.Equal(t, tc.want, cfg.Transport.Protocol)
			})
		}
	})
}

func TestExampleSimpleConfigH3Fields(t *testing.T) {
	t.Parallel()

	cfg := ExampleSimpleConfig()
	require.Equal(t, config.DefaultH3Congestion, cfg.H3Congestion)
	require.Equal(t, int64(config.DefaultClientH3MaxTxMbps), cfg.H3MaxTxMbps)
	require.Equal(t, int64(config.DefaultClientH3MaxRxMbps), cfg.H3MaxRxMbps)
}

func TestSimpleConfigJSONH3Fields(t *testing.T) {
	t.Parallel()

	var sc config.SimpleConfig
	require.NoError(t, json.Unmarshal([]byte(`{
		"server": "example.com",
		"password": "secret",
		"outbound_proto": "h3",
		"h3_congestion": "brutal",
		"h3_max_tx_mbps": 120,
		"h3_max_rx_mbps": 130
	}`), &sc))

	cfg, err := BuildSimpleConfig(&sc)
	require.NoError(t, err)
	require.Equal(t, config.ProtocolH3, cfg.Transport.Protocol)
	require.Equal(t, config.H3CongestionBrutal, cfg.Transport.H3Congestion)
	require.Equal(t, uint64(120), cfg.Transport.H3MaxTxMbps)
	require.Equal(t, uint64(130), cfg.Transport.H3MaxRxMbps)
}
