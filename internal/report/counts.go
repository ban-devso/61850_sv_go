package report

import "github.com/ban-devso/61850_sv_go/internal/analysis"

// Counts — число событий (с учётом повторов и сверх лимита) по кодам
// и по серьёзности.
type Counts struct {
	// ByCode — коды с ненулевым числом событий, по порядку кодов [02, 3.4].
	ByCode []CodeCount
	// E, W, I — по серьёзности; Total — всего.
	E, W, I, Total uint64
}

// CodeCount — число событий кода по серьёзности. Серьёзность события может
// отличаться от серьёзности кода: SMPCNT0_PHASE — W или E, артефакты старта
// PRP_SEQ_GAP и PRP_LAN_MISSING — I.
type CodeCount struct {
	Code     string // "PUBLISHER_PAUSE"
	Severity string // серьёзность кода: "E", "W", "I"
	E, W, I  uint64
	Total    uint64
}

// newCounts считает события по кодам и серьёзности. Иная, чем у кода,
// серьёзность считается по сохранённым событиям, серьёзность кода —
// остаток Result.Counts (события сверх лимита попадают в неё).
func newCounts(res *analysis.Result) Counts {
	var other [analysis.NumCodes][analysis.Error + 1]uint64
	for i := range res.Events {
		ev := &res.Events[i]
		if int(ev.Code) < analysis.NumCodes && ev.Severity != ev.Code.DefaultSeverity() && ev.Severity <= analysis.Error {
			other[ev.Code][ev.Severity] += uint64(ev.Count)
		}
	}
	var c Counts
	for code := analysis.Code(1); int(code) < analysis.NumCodes; code++ {
		total := res.Counts[code]
		if total == 0 {
			continue
		}
		def := code.DefaultSeverity()
		var bySev [analysis.Error + 1]uint64
		rest := total
		for sev, n := range other[code] {
			n = min(n, rest)
			bySev[sev] = n
			rest -= n
		}
		bySev[def] += rest
		cc := CodeCount{
			Code: code.String(), Severity: def.String(),
			E: bySev[analysis.Error], W: bySev[analysis.Warning], I: bySev[analysis.Info], Total: total,
		}
		c.ByCode = append(c.ByCode, cc)
		c.E += cc.E
		c.W += cc.W
		c.I += cc.I
		c.Total += total
	}
	return c
}
