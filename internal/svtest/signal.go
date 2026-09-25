package svtest

import "math"

// ThreePhase — трёхфазная система токов и напряжений для StreamConfig.Signal
// в единицах 9-2LE [05, 2]: ток — 1 мА на единицу, напряжение — 10 мВ.
// Каналы — как в датасете PhsMeas1: 0–3 Ia, Ib, Ic, In, 4–7 Ua, Ub, Uc, Un;
// нейтраль — сумма фаз. Каналы с номером ≥ 8 — 0.
//
// Мгновенное значение фазы: √2·X·cos(2π·f·t + θ), где X — действующее
// значение, θ фазы A — UAngle (напряжение) или UAngle + IAngle (ток),
// фазы B и C отстают на 120° и 240°.
type ThreePhase struct {
	Freq float64 // частота сети, Гц; 0 — 50
	I, U float64 // действующие значения тока (А) и напряжения (В)
	// UAngle — угол Ua в момент t = 0, IAngle — сдвиг тока относительно
	// напряжения своей фазы, градусы (ток отстаёт — отрицательный).
	UAngle, IAngle float64
	// Offset — постоянная составляющая всех каналов в единицах датасета.
	Offset int32
}

// Масштаб 9-2LE: единиц датасета на ампер и на вольт [05, 2].
const (
	unitsPerAmp  = 1000
	unitsPerVolt = 100
)

// Signal возвращает функцию значений каналов для StreamConfig.Signal.
func (p ThreePhase) Signal() func(t float64, c int) int32 {
	f := p.Freq
	if f == 0 {
		f = 50
	}
	phase := func(amp, deg, t float64, k int) float64 {
		return math.Sqrt2 * amp * math.Cos(2*math.Pi*f*t+(deg-120*float64(k))*math.Pi/180)
	}
	return func(t float64, c int) int32 {
		var v float64
		switch {
		case c < 3:
			v = phase(p.I, p.UAngle+p.IAngle, t, c) * unitsPerAmp
		case c == 3:
			for k := range 3 {
				v += phase(p.I, p.UAngle+p.IAngle, t, k) * unitsPerAmp
			}
		case c < 7:
			v = phase(p.U, p.UAngle, t, c-4) * unitsPerVolt
		case c == 7:
			for k := range 3 {
				v += phase(p.U, p.UAngle, t, k) * unitsPerVolt
			}
		default:
			return 0
		}
		return int32(math.Round(v)) + p.Offset
	}
}
