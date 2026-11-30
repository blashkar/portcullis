package config

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// The repository's example configs must parse to exactly the same values
// when the config is reorganized.
func TestGoldenConfigs(t *testing.T) {
	for name, path := range map[string]string{
		"example": "../../portcullis.example.yaml",
		"demo":    "../../demo/portcullis.yaml",
	} {
		t.Run(name, func(t *testing.T) {
			c, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			// Paths resolved against the file's directory differ by checkout.
			abs, _ := filepath.Abs(filepath.Dir(path))
			got, err := json.MarshalIndent(c, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			got = append(bytes.ReplaceAll(got, []byte(abs), []byte("$DIR")), '\n')
			golden := filepath.Join("testdata", "golden_"+name+".json")
			if *update {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(golden, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s parses differently:\n%s", path, got)
			}
		})
	}
}
