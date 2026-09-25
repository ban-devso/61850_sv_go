package analysis

import (
	"reflect"
	"slices"
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/svtest"
)

// PRP-0 (Config.PRP0) [02, 3.1 п. 10], [05, 6.1]: кадр с трейлером PRP-0
// анализируется как кадр с RCT PRP-1 — LAN, SeqNr, объединённый поток A+B.

// withPRP0 — поток cfg с RCT PRP-0 вместо PRP-1.
func withPRP0(cfg svtest.StreamConfig) svtest.StreamConfig {
	p := *cfg.PRP
	p.PRP0 = true
	cfg.PRP = &p
	return cfg
}

// prp0Config — умолчания с поиском PRP-0.
func prp0Config() Config {
	c := DefaultConfig()
	c.PRP0 = true
	return c
}

// sameAnalysis сравнивает события и метрики потоков, кроме зависящих от
// длины кадра (у PRP-0 трейлер на 2 байта короче).
func sameAnalysis(t *testing.T, got, want *Result) {
	t.Helper()
	if g, w := gotCodes(got), gotCodes(want); !slices.Equal(g, w) {
		t.Errorf("коды событий %v, у PRP-1 %v", g, w)
	}
	if g, w := streamList(got), streamList(want); !slices.Equal(g, w) {
		t.Fatalf("потоки %v, у PRP-1 %v", g, w)
	}
	for i := range got.Streams {
		g, w := &got.Streams[i], &want.Streams[i]
		if g.Frames != w.Frames || g.ASDUs != w.ASDUs || !reflect.DeepEqual(g.PRP, w.PRP) {
			t.Errorf("%s/%+v: кадров %d, ASDU %d, PRP %+v; у PRP-1 %d, %d, %+v",
				g.Key.SvID, g.Source, g.Frames, g.ASDUs, g.PRP, w.Frames, w.ASDUs, w.PRP)
		}
	}
	if len(got.Events) != len(want.Events) {
		t.Fatalf("событий %d, у PRP-1 %d", len(got.Events), len(want.Events))
	}
	for i := range got.Events {
		g, w := &got.Events[i], &want.Events[i]
		if g.Code != w.Code || g.Source != w.Source || g.StartFrame != w.StartFrame ||
			g.EndFrame != w.EndFrame || g.Count != w.Count {
			t.Errorf("событие %d: %s %+v %d–%d ×%d, у PRP-1 %s %+v %d–%d ×%d", i,
				g.Code, g.Source, g.StartFrame, g.EndFrame, g.Count,
				w.Code, w.Source, w.StartFrame, w.EndFrame, w.Count)
		}
	}
}

func TestPRP0LikePRP1(t *testing.T) {
	tests := []struct {
		name    string
		defects []svtest.Defect
		pair    bool // файлы eth0 и eth1, иначе обе LAN в одном файле
		// codes — события у PRP-1; разрыв SeqNr вместе с разрывом smpCnt —
		// атрибут SMPCNT_GAP, а не PRP_SEQ_GAP [PLAN, уточнения п. 8].
		codes []Code
	}{
		{name: "чистый поток, eth0 + eth1", pair: true},
		{name: "чистый поток, обе LAN в одном файле"},
		{
			name: "потеря в LAN A", defects: []svtest.Defect{lossIn(svtest.LanA, 3000, 3)}, pair: true,
			codes: []Code{CodeSmpCntGap, CodePRPLanMissing},
		},
		{
			name: "потеря в LAN B, один файл", defects: []svtest.Defect{lossIn(svtest.LanB, 2000, 1)},
			codes: []Code{CodeSmpCntGap, CodePRPLanMissing},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := func(cfg svtest.StreamConfig) [][]svtest.Packet {
				pkts := svtest.Generate(cfg, tt.defects...)
				if tt.pair {
					eth0, eth1 := svtest.FilterLan(pkts, svtest.LanA), svtest.FilterLan(pkts, svtest.LanB)
					return [][]svtest.Packet{eth0, eth1}
				}
				return [][]svtest.Packet{pkts}
			}
			cfg := svtest.StreamLE("AMU1", 6000)
			res0 := run(t, prp0Config(), files(withPRP0(cfg))...)
			res1 := run(t, DefaultConfig(), files(cfg)...)
			wantCodes(t, res1, tt.codes...)
			sameAnalysis(t, res0, res1)
			m := mustStream(t, res0, "AMU1", combSrc)
			if m.PRP.Pairs == 0 || !m.PRP.RCT {
				t.Errorf("объединённый поток: %+v", m.PRP)
			}
		})
	}
}

// TestPRP0Off: без Config.PRP0 трейлер PRP-0 не ищется — кадры обеих LAN
// одного файла дают один поток без RCT, в нём каждый отсчёт дважды.
func TestPRP0Off(t *testing.T) {
	pkts := svtest.Generate(withPRP0(svtest.StreamLE("AMU1", 4000)))
	res := run(t, DefaultConfig(), pkts)
	if len(res.Streams) != 1 {
		t.Fatalf("потоки %v", streamList(res))
	}
	m := mustStream(t, res, "AMU1", Source{0, LANNone})
	if m.PRP.RCT || m.Frames != 8000 {
		t.Errorf("кадров %d, PRP %+v", m.Frames, m.PRP)
	}
	if !run(t, prp0Config(), pkts).decode.PRP0 {
		t.Errorf("Result.decode без PRP0")
	}
}

// TestPRP0SeriesDetail: детальный ряд перечитывает файл с теми же
// настройками разбора, что и анализ, — кадры PRP-0 находятся в потоке LAN A.
func TestPRP0SeriesDetail(t *testing.T) {
	c := withPRP0(ethStream("AMU1", macA, 8000))
	fx := runSeriesCfg(t, prp0Config(), svtest.Generate(c))
	s := fx.stream(t, "AMU1", LANA)
	d := fx.query(t, SeriesQuery{Stream: s, Metric: MetricDt, From: frameTS(4000), To: frameTS(4004), Open: fx.open})
	if d.LevelNs != 0 || len(d.X) != 4 || d.Frame[0] != 4002 {
		t.Fatalf("детальный ряд: шаг %d, кадры %v", d.LevelNs, d.Frame)
	}
}
