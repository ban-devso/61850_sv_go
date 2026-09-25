package analysis

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// exampleConfigPath — пример файла порогов в документации.
const exampleConfigPath = "../../docs/config.example.yaml"

func TestParseConfig(t *testing.T) {
	def := DefaultConfig()
	tests := []struct {
		name    string
		yaml    string
		want    func(c *Config)
		wantErr string // подстрока ошибки
	}{
		{name: "пустой файл — умолчания", yaml: ""},
		{name: "только комментарий — умолчания", yaml: "# пороги\n"},
		{
			name: "частичный: незаданные — по умолчанию",
			yaml: "whole_second_tol: 3ms\nstream_lost_k1: 6\n",
			want: func(c *Config) { c.WholeSecondTol, c.StreamLostK1 = 3*time.Millisecond, 6 },
		},
		{
			name: "дробные длительности и целые для float",
			yaml: "warmup_max_duration: 1.5s\nrate_mismatch: 0\njitter_min: 250us\nmax_events: 1_000\n",
			want: func(c *Config) {
				c.WarmupMaxDuration, c.RateMismatch, c.JitterMin, c.MaxEvents = 1500*time.Millisecond, 0, 250*time.Microsecond, 1000
			},
		},
		{name: "неизвестный ключ", yaml: "whole_second_tol: 3ms\nfoo: 1\n", wantErr: `строка 2: неизвестный ключ "foo"`},
		{name: "повтор ключа", yaml: "max_events: 1\nmax_events: 2\n", wantErr: `строка 2: ключ "max_events" задан повторно`},
		{name: "длительность числом", yaml: "whole_second_tol: 5\n", wantErr: `строка 1: whole_second_tol: ожидается длительность`},
		{name: "длительность с опечаткой", yaml: "jitter_min: 5 мс\n", wantErr: "jitter_min: ожидается длительность"},
		{name: "дробное для целого", yaml: "max_events: 2.5\n", wantErr: "max_events: ожидается целое число"},
		{name: "строка для доли", yaml: "rate_mismatch: пять\n", wantErr: "rate_mismatch: ожидается число"},
		{name: "список вместо значения", yaml: "max_events: [1]\n", wantErr: "max_events: ожидается целое число"},
		{name: "prp0 включён", yaml: "prp0: true\n", want: func(c *Config) { c.PRP0 = true }},
		{name: "prp0 строкой", yaml: "prp0: \"true\"\n", wantErr: "prp0: ожидается true или false"},
		{name: "prp0 числом", yaml: "prp0: 1\n", wantErr: "prp0: ожидается true или false"},
		{name: "не словарь", yaml: "- 1\n", wantErr: "ожидается словарь"},
		{name: "синтаксис", yaml: "a: [\n", wantErr: "разбор YAML"},
		{name: "два документа", yaml: "max_events: 1\n---\nmax_events: 2\n", wantErr: "один документ"},
		{name: "отрицательная длительность", yaml: "start_artifact: -1ms\n", wantErr: "start_artifact: -1ms меньше 0"},
		{name: "нулевое окно", yaml: "capture_loss_window: 0s\n", wantErr: "capture_loss_window: должно быть больше 0"},
		{name: "доля больше 1", yaml: "capture_loss_share: 1.5\n", wantErr: "capture_loss_share: 1.5 вне (0, 1]"},
		{name: "доля 0", yaml: "capture_loss_share: 0\n", wantErr: "capture_loss_share: 0 вне (0, 1]"},
		{name: "rate_mismatch вне [0, 1]", yaml: "rate_mismatch: -0.1\n", wantErr: "rate_mismatch: -0.1 вне [0, 1]"},
		{name: "NaN", yaml: "rate_mismatch: .nan\n", wantErr: "rate_mismatch: NaN вне [0, 1]"},
		{name: "k ≤ 1", yaml: "stream_lost_kn: 1\n", wantErr: "stream_lost_kn: 1 должно быть больше 1"},
		{
			name: "предел задержки ≤ 1", yaml: "jitter_delay_max_frames: 0.5\n",
			wantErr: "jitter_delay_max_frames: 0.5 должно быть больше 1",
		},
		{name: "E меньше W", yaml: "phase_warn: 5ms\nphase_error: 2ms\n", wantErr: "phase_error: 2ms меньше phase_warn 5ms"},
		{name: "частота сети 60", yaml: "grid_frequency: 60\n", want: func(c *Config) { c.GridFrequency = 60 }},
		{name: "частота сети не 50/60", yaml: "grid_frequency: 55\n", wantErr: "grid_frequency: 55 Гц, допустимо 50 или 60"},
		{name: "целое меньше минимума", yaml: "warmup_max_asdu: 1\n", wantErr: "warmup_max_asdu: 1 меньше 2"},
		{
			name:    "все ошибки сразу",
			yaml:    "max_events: -1\npublisher_pause_seq_max: -2\n",
			wantErr: "publisher_pause_seq_max: -2 меньше 0\nmax_events: -1 меньше 0",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseConfig([]byte(tt.yaml))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("ошибка %v, ожидается с %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := def
			if tt.want != nil {
				tt.want(&want)
			}
			if got != want {
				t.Errorf("конфиг\n%+v\nожидается\n%+v", got, want)
			}
		})
	}
}

// TestParseConfigFull: файл со всеми ключами задаёт все поля.
func TestParseConfigFull(t *testing.T) {
	c := DefaultConfig()
	c.WarmupMaxDuration, c.WarmupMaxASDU, c.RateMismatch = 2*time.Second, 1000, 0.1
	c.StreamLostK1, c.StreamLostKN, c.WholeSecondTol, c.PublisherPauseSeqMax = 6, 4, 4*time.Millisecond, 3
	c.CaptureLossWindow, c.CaptureLossShare, c.CaptureLossMinStreams = 2*time.Millisecond, 0.6, 3
	c.StartArtifact, c.JitterMin, c.JitterAggregate = 40*time.Millisecond, 200*time.Microsecond, 10*time.Second
	c.PhaseWarn, c.PhaseError, c.PhaseWindow, c.MaxEvents = 2*time.Millisecond, 20*time.Millisecond, 2*time.Second, 500
	c.SmpCntRestartMax, c.PhasePeriodTol = 20*time.Millisecond, 30*time.Microsecond
	c.PhaseWindowMinShare, c.PRPPairWindow = 0.7, 3*time.Millisecond
	c.JitterDelayMaxFrames = 12
	c.VLANPriority = 6
	c.IfaceLANA, c.IfaceLANB, c.IfaceLRE = "lan1, enp1s0", "lan2", "lre0,prp1"
	c.JitterCommonWindow, c.JitterCommonShare, c.JitterCommonMinStreams = 20*time.Millisecond, 0.7, 4
	c.PRP0 = true
	c.GridFrequency, c.ZeroCrossHysteresis, c.GridFrequencyTol = 60, 0.2, 0.1
	data := FormatConfig(&c)
	got, err := ParseConfig(data)
	if err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	if got != c {
		t.Errorf("конфиг\n%+v\nожидается\n%+v", got, c)
	}
	// Все поля отличаются от умолчаний: иначе тест не проверяет ключ.
	d := DefaultConfig()
	gv, dv := reflect.ValueOf(got), reflect.ValueOf(d)
	for i := range gv.NumField() {
		if gv.Field(i).Equal(dv.Field(i)) {
			t.Errorf("поле %s совпадает с умолчанием", gv.Type().Field(i).Name)
		}
	}
}

// TestConfigKeys: у каждого поля Config есть ключ yaml и описание.
func TestConfigKeys(t *testing.T) {
	typ := reflect.TypeFor[Config]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		key := f.Tag.Get("yaml")
		if key == "" {
			t.Errorf("поле %s без тега yaml", f.Name)
			continue
		}
		if configDocs[key] == "" {
			t.Errorf("ключ %s без описания в configDocs", key)
		}
	}
	if len(configDocs) != typ.NumField() {
		t.Errorf("описаний %d, полей %d", len(configDocs), typ.NumField())
	}
}

// TestConfigExample: docs/config.example.yaml — это FormatConfig умолчаний
// и разбирается в DefaultConfig. Обновить: UPDATE_EXAMPLE=1 go test.
func TestConfigExample(t *testing.T) {
	def := DefaultConfig()
	want := FormatConfig(&def)
	if os.Getenv("UPDATE_EXAMPLE") != "" {
		if err := os.WriteFile(exampleConfigPath, want, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(exampleConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("%s устарел, обновите: UPDATE_EXAMPLE=1 go test -run TestConfigExample", exampleConfigPath)
	}
	cfg, err := ParseConfig(got)
	if err != nil || cfg != def {
		t.Errorf("пример разобран в %+v, %v", cfg, err)
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(path, []byte("max_events: 10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(path)
	if err != nil || c.MaxEvents != 10 {
		t.Fatalf("LoadConfig: %+v, %v", c, err)
	}
	if err := os.WriteFile(path, []byte("foo: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("ошибка без имени файла: %v", err)
	}
	if _, err := LoadConfig(filepath.Join(dir, "нет.yaml")); err == nil {
		t.Error("нет ошибки для отсутствующего файла")
	}
}

func TestDefaultConfigValid(t *testing.T) {
	c := DefaultConfig()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// Лимит событий [PLAN, уточнения п. 15]: 1 млн событий ≈ 317 МБ —
	// больше предела RSS.
	if c.MaxEvents != 200_000 {
		t.Errorf("MaxEvents %d, ожидается 200 000", c.MaxEvents)
	}
}
