package main

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marioscodes/locard/sensor/internal/record"
)

func TestDryRunCLI(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "locard-sensor")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(build.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	cmd := exec.Command(bin, "--dry-run")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("locard-sensor --dry-run failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 NDJSON lines (hello, loss, bye), got %d:\n%s", len(lines), out)
	}
	wantTypes := []string{record.TypeSensorHello, record.TypeSensorLoss, record.TypeSensorBye}
	for i, line := range lines {
		var env map[string]any
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&env); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i, err)
		}
		if env["type"] != wantTypes[i] {
			t.Fatalf("line %d type=%v, want %s", i, env["type"], wantTypes[i])
		}
		wantSeq := string(rune('1' + i))
		if gotSeq := env["seq"].(json.Number).String(); gotSeq != wantSeq {
			t.Fatalf("line %d seq=%s, want %s", i, gotSeq, wantSeq)
		}
		if i == 0 {
			data := env["data"].(map[string]any)
			hooksOK := data["hooks_ok"].([]any)
			if len(hooksOK) != 0 {
				t.Fatalf("dry-run must report hooks_ok=[], got %v", hooksOK)
			}
		}
	}
}
