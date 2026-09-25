package oui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestGoldenSrc проверяет производителя для src MAC всех потоков эталонов
// реальных дампов: все MU на объектах — PLC Technology.
func TestGoldenSrc(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "golden", "real", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("нет эталонов testdata/golden/real/*.json")
	}
	seen := map[string]bool{}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var golden struct {
			Streams []struct {
				Src string `json:"src"`
			} `json:"streams"`
		}
		if err := json.Unmarshal(data, &golden); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, s := range golden.Streams {
			seen[s.Src] = true
		}
	}
	for src := range seen {
		if got := Describe(mustMAC(t, src)); got != "PLC Technology Ltd" {
			t.Errorf("Describe(%s) = %q, ожидалось PLC Technology Ltd", src, got)
		}
	}
	t.Logf("src MAC в эталонах: %d", len(seen))
}
