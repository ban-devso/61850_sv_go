package report

import (
	"testing"

	"github.com/ban-devso/61850_sv_go/internal/analysis"
)

// TestIdentityAttrs: атрибуты событий группы «конфигурация
// и идентификация».
func TestIdentityAttrs(t *testing.T) {
	tests := []struct {
		name string
		ev   analysis.Event
		want string
	}{
		{"confRev", analysis.Event{Code: analysis.CodeConfRevChange, Before: 1, After: 2}, "confRev до=1; confRev после=2"},
		{"smpSynch", analysis.Event{Code: analysis.CodeSmpSynchReserved, Before: 1, After: 3}, "smpSynch до=1; smpSynch=3"},
		{"smpSynch первый", analysis.Event{Code: analysis.CodeSmpSynchReserved, Before: -1, After: 255}, "smpSynch=255"},
		{"Simulate", analysis.Event{Code: analysis.CodeSimulation, After: 1}, "Simulate=1"},
		{"без VLAN", analysis.Event{Code: analysis.CodeVLANMissing}, "тег 802.1Q=нет"},
		{
			"priority",
			analysis.Event{Code: analysis.CodeVLANPriority, Before: 11<<48 | 2<<56, After: 4},
			"priority 6, потоков=11; priority 7, потоков=2; ожидается=4",
		},
		{"APPID", analysis.Event{Code: analysis.CodeAPPIDRange, Before: 0x8000}, "APPID=0x8000"},
		{"dst", analysis.Event{Code: analysis.CodeDstMACBad, Before: 0x010CCD010001}, "dst MAC=01:0c:cd:01:00:01"},
		{
			"svID от разных MAC",
			analysis.Event{Code: analysis.CodeSvIDConflict, Before: 0x9CD33200A6B8, After: 0x9CD33200A6BC},
			"src MAC первого=9c:d3:32:00:a6:b8; src MAC=9c:d3:32:00:a6:bc",
		},
		{
			"svID с разными APPID/VLAN",
			analysis.Event{
				Code: analysis.CodeSvIDConflict, Flags: analysis.FlagAPPIDVLANConflict,
				Before: 0x4000<<16 | 2, After: 0x4000<<16 | int64(analysis.NoVLAN),
			},
			"APPID/VLAN первого=0x4000/2; APPID/VLAN=0x4000/без VLAN",
		},
		{
			"gmIdentity",
			analysis.Event{Code: analysis.CodeMUAsync, Before: 0x001B19FFFE000002, After: 0x001B19FFFE000001},
			"gmIdentity=00:1b:19:ff:fe:00:00:02; gmIdentity большинства=00:1b:19:ff:fe:00:00:01",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev := tt.ev
			if got := attrsText(eventAttrs(&ev)); got != tt.want {
				t.Errorf("атрибуты\n%q\nожидается\n%q", got, tt.want)
			}
		})
	}
}
