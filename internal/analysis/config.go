package analysis

import (
	"time"

	"github.com/ban-devso/61850_sv_go/internal/decode"
)

// Config — пороги анализа. Все эвристики [02, 3.4] задаются здесь; значения
// по умолчанию — DefaultConfig. Теги yaml — для файла --config.
type Config struct {
	// Буфер прогрева на поток до вывода частоты [PLAN 2.2]: до первого
	// переноса smpCnt, но не дольше WarmupMaxDuration времени захвата
	// и не больше WarmupMaxASDU ASDU.
	WarmupMaxDuration time.Duration `yaml:"warmup_max_duration"`
	WarmupMaxASDU     int           `yaml:"warmup_max_asdu"`
	// RateMismatch — допустимое расхождение оценок частоты по smpCnt и по
	// медиане интервала, доля [02, 3.3].
	RateMismatch float64 `yaml:"rate_mismatch"`

	// STREAM_LOST: dt > k·Δt_frame; k = StreamLostK1 при noASDU = 1,
	// StreamLostKN при noASDU ≥ 2 (эвристика) [02, 3.4], [05, 12.3].
	StreamLostK1 float64 `yaml:"stream_lost_k1"`
	StreamLostKN float64 `yaml:"stream_lost_kn"`
	// WHOLE_SECOND_SKIP: |dt − N с| < WholeSecondTol, N ≥ 1 [05, 11.3].
	WholeSecondTol time.Duration `yaml:"whole_second_tol"`
	// PUBLISHER_PAUSE: разрыв PRP SeqNr источника ≤ PublisherPauseSeqMax
	// [02, 3.4], [05, 12.3].
	PublisherPauseSeqMax int `yaml:"publisher_pause_seq_max"`

	// CAPTURE_LOSS: разрывы задерживаются на CaptureLossWindow и
	// сопоставляются между потоками одного источника; при доле
	// ≥ CaptureLossShare, но не меньше CaptureLossMinStreams потоков —
	// потери захвата; в первые StartArtifact файла — «артефакт старта»
	// (эвристика) [02, 3.4], [05, 11.4].
	CaptureLossWindow     time.Duration `yaml:"capture_loss_window"`
	CaptureLossShare      float64       `yaml:"capture_loss_share"`
	CaptureLossMinStreams int           `yaml:"capture_loss_min_streams"`
	StartArtifact         time.Duration `yaml:"start_artifact"`

	// TIME_JITTER: |dt − Δt_frame| ≥ max(JitterMin, Δt_frame), агрегация
	// за JitterAggregate (эвристика) [02, 3.4], [05, 11.6].
	JitterMin       time.Duration `yaml:"jitter_min"`
	JitterAggregate time.Duration `yaml:"jitter_aggregate"`
	// JitterDelayMaxFrames — предел задержки кадра без потерь: переход
	// с dt > k·Δt_frame при непрерывном smpCnt (не целые секунды, не
	// PUBLISHER_PAUSE) — TIME_JITTER, если dt ≤ JitterDelayMaxFrames·Δt_frame,
	// иначе STREAM_LOST (эвристика) [PLAN, уточнения п. 7].
	JitterDelayMaxFrames float64 `yaml:"jitter_delay_max_frames"`

	// SMPCNT0_PHASE: W — размах φ синхронных потоков или скачок φ потока
	// > PhaseWarn; E — размах > PhaseError; скачки ищутся в окне PhaseWindow
	// (эвристика) [02, 3.4], [05, 11.5].
	PhaseWarn   time.Duration `yaml:"phase_warn"`
	PhaseError  time.Duration `yaml:"phase_error"`
	PhaseWindow time.Duration `yaml:"phase_window"`

	// MaxEvents — лимит событий в памяти; сверх него ведутся только
	// счётчики и выставляется флаг переполнения [PLAN 2.5]. 200 000 —
	// [PLAN, уточнения п. 15]: 1 млн событий занимает ~317 МБ, больше
	// предела RSS.
	MaxEvents int `yaml:"max_events"`

	// SMPCNT_BACK: перезапуск MU — smpCnt после шага назад не больше
	// частота·SmpCntRestartMax, то есть счёт начат заново с 0 или малого
	// значения (эвристика) [02, 3.4], [05, 12.3].
	SmpCntRestartMax time.Duration `yaml:"smpcnt_restart_max"`

	// SMPCNT0_PHASE: расхождение φ потока с медианой группы кратно периоду
	// отсчёта, если отличается от целого числа (≥ 1) периодов 1/частота не
	// больше PhasePeriodTol [PLAN, уточнения п. 4]; окно скачков учитывается,
	// если в нём не меньше PhaseWindowMinShare номинального числа кадров —
	// окна с секундной паузой пропускаются (эвристика) [02, 3.4].
	PhasePeriodTol      time.Duration `yaml:"phase_period_tol"`
	PhaseWindowMinShare float64       `yaml:"phase_window_min_share"`

	// PRPPairWindow — сколько времени захвата объединённый поток A+B ждёт
	// вторую копию отсчёта, прежде чем признать его пришедшим только по
	// одной LAN (PRP_LAN_MISSING) (эвристика) [02, 3.2, 3.4]. На 23 парах
	// eth0/eth1 [05, 11.1] задержка копии B относительно A — от −80 до
	// +153 мкс (2,19 млн пар); окно с запасом больше чем в 30 раз.
	PRPPairWindow time.Duration `yaml:"prp_pair_window"`

	// VLANPriority — ожидаемый priority тега 802.1Q кадров SV: остальные
	// значения дают VLAN_PRIORITY (I). По умолчанию 4 — значение 9-2
	// [02, 3.4], [05, 1.1]; на объектах используются 6 и 7 [05, 11.1].
	VLANPriority int `yaml:"vlan_priority"`

	// Роль файла по имени интерфейса [PLAN, уточнения п. 17, 19]: шаблоны
	// через запятую, слово в имени файла (iface.go). IfaceLANA и IfaceLANB —
	// файл одной сети: кадр другой LAN — PRP_WRONG_LAN; IfaceLRE — выход
	// LRE: дубль — PRP_DUP_LEAK вместо DUPLICATE [02, 3.4], [05, 11.1].
	IfaceLANA string `yaml:"iface_lan_a"`
	IfaceLANB string `yaml:"iface_lan_b"`
	IfaceLRE  string `yaml:"iface_lre"`

	// TIME_JITTER, флаг «общая причина» (jitter_common.go): задержки кадров
	// (переходы TIME_JITTER), совпавшие в окне JitterCommonWindow времени
	// захвата у не меньше JitterCommonShare активных потоков файла и не
	// меньше JitterCommonMinStreams потоков, — общие: хост захвата или
	// коммутатор, а не MU (эвристика) [PLAN, этап 5]. На xun.pcap задержки
	// повторяются через 256 мс у 7 из 8 потоков, разброс в группе до
	// 4,7 мс; у восьмого потока — свои, через 64 мс после группы.
	JitterCommonWindow     time.Duration `yaml:"jitter_common_window"`
	JitterCommonShare      float64       `yaml:"jitter_common_share"`
	JitterCommonMinStreams int           `yaml:"jitter_common_min_streams"`

	// PRP0 — искать трейлер PRP-0 (4 байта без суффикса 0x88FB) эвристикой
	// Wireshark, если PRP-1 не найден (decode.Options.PRP0) [02, 3.1 п. 10],
	// [05, 6.1]. Кадр с PRP-0 анализируется как кадр с RCT: LAN, SeqNr
	// (PRP_SEQ_GAP, объединённый поток A+B). По умолчанию выключено: в Wireshark
	// эвристика включена [05, 6.1 п. 4], но PRP-0 (IEC 62439-3:2010) в дампах
	// проекта не встречается, а поиск без суффикса может принять за трейлер
	// случайный хвост кадра — появятся ложные потоки LAN A/B и события PRP.
	PRP0 bool `yaml:"prp0"`

	// GridFrequency — номинальная частота сети, Гц: 50 или 60 [05, 2]
	// (9-2LE, конфигурация MU). По ней считаются осциллограмма, RMS и
	// векторы по запросу интерфейса [PLAN, этап 6]: окно RMS — один
	// период, окно ДПФ — целое число периодов.
	GridFrequency int `yaml:"grid_frequency"`
	// ZeroCrossHysteresis — частота сети по переходам через ноль: переход
	// вверх засчитывается, если до него сигнал опускался ниже
	// −ZeroCrossHysteresis·пик (доля пика опорного канала на интервале),
	// чтобы шум около нуля не давал ложных переходов (эвристика)
	// [PLAN, этап 6].
	ZeroCrossHysteresis float64 `yaml:"zero_cross_hysteresis"`
	// GridFrequencyTol — период между переходами засчитывается, если
	// частота по нему в пределах GridFrequency·(1 ± GridFrequencyTol):
	// у канала без сигнала (шум вокруг нуля) переходы случайны
	// (эвристика) [PLAN, этап 6].
	GridFrequencyTol float64 `yaml:"grid_frequency_tol"`
}

// DecodeOptions — настройки разбора кадров для анализа: кадры, которые
// подаются в Engine.Feed и перечитываются для детальных рядов, должны
// разбираться с ними.
func (c *Config) DecodeOptions() decode.Options {
	return decode.Options{PRP0: c.PRP0}
}

// DefaultConfig возвращает пороги по умолчанию.
func DefaultConfig() Config {
	return Config{
		WarmupMaxDuration: 1200 * time.Millisecond, // [PLAN 2.2]
		WarmupMaxASDU:     20000,                   // [PLAN 2.2]
		RateMismatch:      0.05,                    // [02, 3.3]

		StreamLostK1:         5,                    // [02, 3.4]
		StreamLostKN:         3,                    // [02, 3.4]
		WholeSecondTol:       5 * time.Millisecond, // [02, 3.4], [05, 11.3]
		PublisherPauseSeqMax: 2,                    // [02, 3.4], [05, 11.3]

		CaptureLossWindow:     time.Millisecond,      // [02, 3.4]
		CaptureLossShare:      0.5,                   // [02, 3.4]
		CaptureLossMinStreams: 2,                     // [02, 3.4]
		StartArtifact:         50 * time.Millisecond, // [02, 3.4], [05, 11.4]

		JitterMin:       300 * time.Microsecond, // [02, 3.4], [05, 10] (DigSubAnalyzer)
		JitterAggregate: 5 * time.Second,        // [02, 3.4], [05, 10]

		JitterDelayMaxFrames: 10, // эвристика [PLAN, уточнения п. 7]

		PhaseWarn:   time.Millisecond,      // [02, 3.4]
		PhaseError:  10 * time.Millisecond, // [02, 3.4]
		PhaseWindow: time.Second,           // [PLAN 2.4]

		MaxEvents: 200_000, // [PLAN, уточнения п. 15]

		SmpCntRestartMax: 10 * time.Millisecond, // [02, 3.4], эвристика

		PhasePeriodTol:      20 * time.Microsecond, // [PLAN, уточнения п. 4]
		PhaseWindowMinShare: 0.5,                   // эвристика
		PRPPairWindow:       5 * time.Millisecond,  // эвристика [02, 3.2], [05, 11.1]

		VLANPriority: 4, // [02, 3.4], [05, 1.1]

		IfaceLANA: "eth0", // [PLAN, уточнения п. 19], [05, 11.1]
		IfaceLANB: "eth1", // [PLAN, уточнения п. 19], [05, 11.1]
		IfaceLRE:  "prp0", // [PLAN, уточнения п. 17], [05, 11.1]

		JitterCommonWindow:     10 * time.Millisecond, // эвристика, xun.pcap: разброс ≤ 4,7 мс
		JitterCommonShare:      0.5,                   // эвристика, как CAPTURE_LOSS [02, 3.4]
		JitterCommonMinStreams: 3,                     // эвристика: пара потоков — не «многие»

		GridFrequency:       50,  // [05, 2]: 50 или 60 Гц
		ZeroCrossHysteresis: 0.1, // эвристика
		GridFrequencyTol:    0.2, // эвристика: 40–60 Гц при 50 Гц
	}
}
