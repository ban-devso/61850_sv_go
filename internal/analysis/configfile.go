package analysis

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Файл порогов --config в YAML (решение этапа 2, docs/PLAN.md «Открытые
// решения»). Ключи — теги yaml полей Config; незаданные ключи берутся из
// DefaultConfig. Длительности — строки Go ("5ms", "1.2s", "300us"), доли —
// числа. Неизвестные и повторные ключи, значения не того типа и вне
// допустимых границ — ошибка. Файл принадлежит группе
// «агрегация/метрики/CLI».

// LoadConfig читает файл порогов поверх DefaultConfig.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return Config{}, fmt.Errorf("конфиг: %w", err)
	}
	cfg, err := ParseConfig(data)
	if err != nil {
		return Config{}, fmt.Errorf("конфиг %s: %w", path, err)
	}
	return cfg, nil
}

// ParseConfig разбирает YAML порогов поверх DefaultConfig и проверяет
// результат (Validate).
func ParseConfig(data []byte) (Config, error) {
	cfg := DefaultConfig()
	root, err := configRoot(data)
	if err != nil || root == nil {
		return cfg, err
	}
	if root.Kind != yaml.MappingNode {
		return cfg, fmt.Errorf("строка %d: ожидается словарь «ключ: значение»", root.Line)
	}
	v := reflect.ValueOf(&cfg).Elem()
	seen := make(map[string]bool, len(root.Content)/2)
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, val := root.Content[i], root.Content[i+1]
		idx, ok := configIndex[k.Value]
		switch {
		case !ok:
			return cfg, fmt.Errorf("строка %d: неизвестный ключ %q", k.Line, k.Value)
		case seen[k.Value]:
			return cfg, fmt.Errorf("строка %d: ключ %q задан повторно", k.Line, k.Value)
		}
		seen[k.Value] = true
		if err := setConfigField(v.Field(idx), val); err != nil {
			return cfg, fmt.Errorf("строка %d: %s: %w", val.Line, k.Value, err)
		}
	}
	return cfg, cfg.Validate()
}

// configRoot возвращает корневой узел единственного документа YAML или nil
// для пустого файла.
func configRoot(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, fmt.Errorf("разбор YAML: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("ожидается один документ YAML")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, nil
	}
	return doc.Content[0], nil
}

var (
	errWantDuration = errors.New(`ожидается длительность вида "5ms", "1.2s", "300us"`)
	errWantInt      = errors.New("ожидается целое число")
	errWantNumber   = errors.New("ожидается число")
	errWantString   = errors.New("ожидается строка")
	errWantBool     = errors.New("ожидается true или false")
)

var durationType = reflect.TypeFor[time.Duration]()

// setConfigField записывает скаляр n в поле f (Duration, int, float64,
// string или bool).
func setConfigField(f reflect.Value, n *yaml.Node) error {
	tag := n.ShortTag()
	if n.Kind != yaml.ScalarNode {
		tag = "" // не скаляр: не подходит ни одному типу
	}
	switch {
	case f.Type() == durationType:
		if tag != "!!str" {
			return errWantDuration
		}
		d, err := time.ParseDuration(n.Value)
		if err != nil {
			return errWantDuration
		}
		f.SetInt(int64(d))
	case f.Kind() == reflect.Int:
		var x int
		if tag != "!!int" || n.Decode(&x) != nil {
			return errWantInt
		}
		f.SetInt(int64(x))
	case f.Kind() == reflect.Float64:
		var x float64
		if tag != "!!int" && tag != "!!float" || n.Decode(&x) != nil {
			return errWantNumber
		}
		f.SetFloat(x)
	case f.Kind() == reflect.String:
		if tag != "!!str" {
			return errWantString
		}
		f.SetString(n.Value)
	case f.Kind() == reflect.Bool:
		var x bool
		if tag != "!!bool" || n.Decode(&x) != nil {
			return errWantBool
		}
		f.SetBool(x)
	default:
		return fmt.Errorf("тип поля %s не поддержан", f.Type())
	}
	return nil
}

// configIndex — индекс поля Config по ключу yaml.
var configIndex = func() map[string]int {
	typ := reflect.TypeFor[Config]()
	m := make(map[string]int, typ.NumField())
	for i := range typ.NumField() {
		if k := typ.Field(i).Tag.Get("yaml"); k != "" {
			m[k] = i
		}
	}
	return m
}()

// Validate проверяет пороги; ошибки по всем ключам объединяются.
func (c *Config) Validate() error {
	var errs []error
	add := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	add(positiveDur("warmup_max_duration", c.WarmupMaxDuration))
	add(minInt("warmup_max_asdu", c.WarmupMaxASDU, 2)) // медиана dt — от двух кадров
	add(share("rate_mismatch", c.RateMismatch, false))
	add(greaterOne("stream_lost_k1", c.StreamLostK1))
	add(greaterOne("stream_lost_kn", c.StreamLostKN))
	add(positiveDur("whole_second_tol", c.WholeSecondTol))
	if c.WholeSecondTol >= time.Second/2 {
		add(fmt.Errorf("whole_second_tol: %v не меньше 500ms", c.WholeSecondTol))
	}
	add(minInt("publisher_pause_seq_max", c.PublisherPauseSeqMax, 0))
	add(positiveDur("capture_loss_window", c.CaptureLossWindow))
	add(share("capture_loss_share", c.CaptureLossShare, true))
	add(minInt("capture_loss_min_streams", c.CaptureLossMinStreams, 1))
	add(nonNegDur("start_artifact", c.StartArtifact))
	add(positiveDur("jitter_min", c.JitterMin))
	add(positiveDur("jitter_aggregate", c.JitterAggregate))
	add(greaterOne("jitter_delay_max_frames", c.JitterDelayMaxFrames))
	add(positiveDur("phase_warn", c.PhaseWarn))
	add(positiveDur("phase_error", c.PhaseError))
	if c.PhaseError < c.PhaseWarn {
		add(fmt.Errorf("phase_error: %v меньше phase_warn %v", c.PhaseError, c.PhaseWarn))
	}
	add(positiveDur("phase_window", c.PhaseWindow))
	add(minInt("max_events", c.MaxEvents, 0))
	add(nonNegDur("smpcnt_restart_max", c.SmpCntRestartMax))
	add(positiveDur("phase_period_tol", c.PhasePeriodTol))
	add(share("phase_window_min_share", c.PhaseWindowMinShare, false))
	add(positiveDur("prp_pair_window", c.PRPPairWindow))
	add(minInt("vlan_priority", c.VLANPriority, 0))
	if c.VLANPriority > maxVLANPriority {
		add(fmt.Errorf("vlan_priority: %d больше %d", c.VLANPriority, maxVLANPriority))
	}
	add(c.validateIface())
	add(positiveDur("jitter_common_window", c.JitterCommonWindow))
	add(share("jitter_common_share", c.JitterCommonShare, true))
	add(minInt("jitter_common_min_streams", c.JitterCommonMinStreams, 1))
	if c.GridFrequency != 50 && c.GridFrequency != 60 {
		add(fmt.Errorf("grid_frequency: %d Гц, допустимо 50 или 60", c.GridFrequency))
	}
	add(share("zero_cross_hysteresis", c.ZeroCrossHysteresis, false))
	if c.ZeroCrossHysteresis >= 1 {
		add(fmt.Errorf("zero_cross_hysteresis: %g не меньше 1", c.ZeroCrossHysteresis))
	}
	add(share("grid_frequency_tol", c.GridFrequencyTol, true))
	if c.GridFrequencyTol >= 1 {
		add(fmt.Errorf("grid_frequency_tol: %g не меньше 1", c.GridFrequencyTol))
	}
	return errors.Join(errs...)
}

func nonNegDur(key string, d time.Duration) error {
	if d < 0 {
		return fmt.Errorf("%s: %v меньше 0", key, d)
	}
	return nil
}

func positiveDur(key string, d time.Duration) error {
	if d == 0 {
		return fmt.Errorf("%s: должно быть больше 0", key)
	}
	return nonNegDur(key, d)
}

func minInt(key string, v, lo int) error {
	if v < lo {
		return fmt.Errorf("%s: %d меньше %d", key, v, lo)
	}
	return nil
}

// share проверяет долю: [0, 1] или, при openZero, (0, 1].
func share(key string, v float64, openZero bool) error {
	switch {
	case openZero && !(v > 0 && v <= 1):
		return fmt.Errorf("%s: %g вне (0, 1]", key, v)
	case !openZero && !(v >= 0 && v <= 1):
		return fmt.Errorf("%s: %g вне [0, 1]", key, v)
	}
	return nil
}

func greaterOne(key string, v float64) error {
	if !(v > 1) || math.IsInf(v, 1) {
		return fmt.Errorf("%s: %g должно быть больше 1", key, v)
	}
	return nil
}

// configDocs — комментарии к ключам в FormatConfig (источники — как
// в config.go).
var configDocs = map[string]string{
	"warmup_max_duration": "Прогрев потока до вывода частоты: до первого переноса smpCnt,\n" +
		"но не дольше этого времени захвата [PLAN 2.2].",
	"warmup_max_asdu": "Прогрев потока: не больше этого числа ASDU [PLAN 2.2].",
	"rate_mismatch": "Допустимое расхождение оценок частоты по smpCnt и по медиане\n" +
		"интервала, доля; сверх — флаг RateMismatch в метриках [02, 3.3].",
	"stream_lost_k1": "STREAM_LOST: dt > k·Δt_frame, k при noASDU = 1 (эвристика) [02, 3.4], [05, 12.3].",
	"stream_lost_kn": "STREAM_LOST: k при noASDU ≥ 2 (эвристика) [02, 3.4], [05, 12.3].",
	"whole_second_tol": "WHOLE_SECOND_SKIP: |dt − N с| меньше этого допуска, N ≥ 1\n" +
		"[02, 3.4], [05, 11.3].",
	"publisher_pause_seq_max": "PUBLISHER_PAUSE: разрыв PRP SeqNr источника не больше этого\n" +
		"значения [02, 3.4], [05, 12.3].",
	"capture_loss_window": "CAPTURE_LOSS: окно сопоставления разрывов между потоками\n" +
		"файла (эвристика) [02, 3.4], [05, 11.4].",
	"capture_loss_share": "CAPTURE_LOSS: доля потоков файла с разрывом в окне, (0, 1]\n" +
		"(эвристика) [02, 3.4].",
	"capture_loss_min_streams": "CAPTURE_LOSS: не меньше этого числа потоков (эвристика) [02, 3.4].",
	"start_artifact": "CAPTURE_LOSS в первые это время файла — «артефакт старта захвата»\n" +
		"[02, 3.4], [05, 11.4].",
	"jitter_min": "TIME_JITTER: |dt − Δt_frame| ≥ max(jitter_min, Δt_frame)\n" +
		"(эвристика) [02, 3.4], [05, 11.6].",
	"jitter_aggregate": "TIME_JITTER: агрегация за это время [02, 3.4], [05, 11.6].",
	"jitter_delay_max_frames": "Задержка кадра без потерь (dt > k·Δt_frame при непрерывном smpCnt,\n" +
		"не целые секунды, не PUBLISHER_PAUSE) — TIME_JITTER при dt не больше\n" +
		"этого числа Δt_frame, дольше — STREAM_LOST (эвристика) [PLAN, уточнения п. 7].",
	"phase_warn": "SMPCNT0_PHASE W: размах φ синхронных потоков или скачок φ больше\n" +
		"этого значения (эвристика) [02, 3.4], [05, 11.5].",
	"phase_error":  "SMPCNT0_PHASE E: размах φ больше этого значения (эвристика) [02, 3.4].",
	"phase_window": "SMPCNT0_PHASE: окно кругового среднего φ для скачков [PLAN 2.4].",
	"max_events": "Лимит событий в памяти; сверх него ведутся только счётчики\n" +
		"и выставляется флаг переполнения [PLAN 2.5]. По умолчанию 200 000:\n" +
		"1 млн событий занимает ~317 МБ [PLAN, уточнения п. 15].",
	"smpcnt_restart_max": "SMPCNT_BACK: перезапуск MU — smpCnt после шага назад не больше\n" +
		"частота·smpcnt_restart_max (счёт начат заново) (эвристика) [02, 3.4], [05, 12.3].",
	"phase_period_tol": "SMPCNT0_PHASE: расхождение φ с медианой группы кратно периоду\n" +
		"отсчёта с этим допуском [PLAN, уточнения п. 4].",
	"phase_window_min_share": "SMPCNT0_PHASE: окно скачков учитывается, если в нём не меньше\n" +
		"этой доли номинального числа кадров (эвристика) [02, 3.4].",
	"prp_pair_window": "PRP_LAN_MISSING: ожидание второй копии отсчёта в объединённом\n" +
		"потоке A+B, время захвата (эвристика) [02, 3.2, 3.4], [05, 11.1].",
	"vlan_priority": "VLAN_PRIORITY: ожидаемый priority тега 802.1Q, 0…7; по умолчанию 4\n" +
		"по 9-2 [02, 3.4], [05, 1.1].",
	"iface_lan_a": "Роль файла LAN A по имени интерфейса: шаблоны через запятую, слово\n" +
		"в имени файла без учёта регистра (eth0_dump_….pcap). Кадр LAN B в таком\n" +
		"файле — PRP_WRONG_LAN; пусто — роль не определяется [PLAN, уточнения п. 19].",
	"iface_lan_b": "Роль файла LAN B по имени интерфейса, как iface_lan_a: кадр LAN A\n" +
		"в таком файле — PRP_WRONG_LAN [PLAN, уточнения п. 19].",
	"iface_lre": "Роль файла «выход LRE» по имени интерфейса, как iface_lan_a: дубль\n" +
		"в таком файле — PRP_DUP_LEAK вместо DUPLICATE [PLAN, уточнения п. 17].",
	"jitter_common_window": "TIME_JITTER, общая причина: окно сопоставления задержек кадров\n" +
		"между потоками файла, время захвата (эвристика) [PLAN, этап 5].",
	"jitter_common_share": "TIME_JITTER, общая причина: доля активных потоков файла с задержкой\n" +
		"в окне, (0, 1] (эвристика) [PLAN, этап 5].",
	"jitter_common_min_streams": "TIME_JITTER, общая причина: не меньше этого числа потоков\n" +
		"(эвристика) [PLAN, этап 5].",
	"prp0": "Искать трейлер PRP-0 (4 байта без суффикса 0x88FB) эвристикой Wireshark,\n" +
		"если PRP-1 не найден; кадр PRP-0 анализируется как кадр с RCT. По умолчанию\n" +
		"выключено: случайный хвост кадра может дать ложный трейлер [02, 3.1 п. 10], [05, 6.1].",
	"grid_frequency": "Номинальная частота сети, Гц: 50 или 60 [05, 2]. Окно RMS (один период)\n" +
		"и ДПФ векторов на осциллограмме интерфейса [PLAN, этап 6].",
	"zero_cross_hysteresis": "Частота сети по переходам через ноль: переход вверх засчитывается,\n" +
		"если сигнал до него опускался ниже −(эта доля)·пик опорного канала,\n" +
		"[0, 1) (эвристика) [PLAN, этап 6].",
	"grid_frequency_tol": "Частота сети: период засчитывается, если частота по нему в пределах\n" +
		"grid_frequency·(1 ± эта доля), (0, 1); иначе — шум канала без сигнала\n" +
		"(эвристика) [PLAN, этап 6].",
}

// FormatConfig возвращает YAML порогов c со всеми ключами и комментариями
// к ним; результат разбирается ParseConfig обратно в c.
func FormatConfig(c *Config) []byte {
	var b bytes.Buffer
	b.WriteString("# Пороги анализа svanalyzer: svanalyzer analyze --config <файл>.\n" +
		"# Незаданные ключи берутся по умолчанию; длительности — строки Go\n" +
		"# (\"5ms\", \"1.2s\", \"300us\"). Ссылки: [02] — docs/02-sv-analyzer-business-logic.md,\n" +
		"# [05] — docs/05-iec61850-sv-reference.md, [PLAN] — docs/PLAN.md.\n")
	v := reflect.ValueOf(c).Elem()
	typ := v.Type()
	for i := range typ.NumField() {
		key := typ.Field(i).Tag.Get("yaml")
		b.WriteByte('\n')
		for line := range strings.SplitSeq(configDocs[key], "\n") {
			b.WriteString("# " + line + "\n")
		}
		b.WriteString(key + ": " + formatValue(v.Field(i)) + "\n")
	}
	return b.Bytes()
}

// formatValue форматирует значение поля Config для YAML.
func formatValue(f reflect.Value) string {
	switch {
	case f.Type() == durationType:
		return strconv.Quote(strings.ReplaceAll(time.Duration(f.Int()).String(), "µ", "u"))
	case f.Kind() == reflect.Float64:
		return strconv.FormatFloat(f.Float(), 'g', -1, 64)
	case f.Kind() == reflect.String:
		return strconv.Quote(f.String())
	case f.Kind() == reflect.Bool:
		return strconv.FormatBool(f.Bool())
	default:
		return strconv.FormatInt(f.Int(), 10)
	}
}
