package record

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestRecordJSONMatchesSchema(t *testing.T) {
	const (
		epochNS   = int64(1_765_000_000_000_000_123)
		helloBoot = int64(50_000_000_987)
		lossBoot  = int64(51_000_000_654)
		hbBoot    = int64(60_000_000_321)
		byeBoot   = int64(70_000_000_111)
	)
	hello := NewEnvelope(1, TypeSensorHello, helloBoot, nil, SensorHelloData{
		StreamID:          "63a95355-4849-4ad0-8565-d54672b203a8",
		BootID:            "550e8400-e29b-41d4-a716-446655440000",
		BootEpochNS:       epochNS,
		RealtimeNS:        epochNS + helloBoot,
		SensorVersion:     "0.1.0",
		Kernel:            "7.3.5-100.fc43.x86_64",
		Arch:              "x86_64",
		SensorPID:         4200,
		SensorStartBootNS: 49_000_000_000,
		HostNS:            HostNamespaces{Mnt: 4026531841, Pid: 4026531836, Net: 4026531840, User: 4026531837},
		HooksOK:           []string{"noop"},
		HooksFailed:       []string{},
	})
	loss := NewEnvelope(2, TypeSensorLoss, lossBoot, nil, SensorLossData{
		RingbufDropsTotal: 10,
		MapDropsTotal:     2,
		SocketDropsTotal:  1,
		WindowNS:          1_000_000_000,
	})
	hb := NewEnvelope(3, TypeSensorHeartbeat, hbBoot, nil, SensorHeartbeatData{
		BootEpochNS: epochNS,
		RealtimeNS:  epochNS + hbBoot,
	})
	bye := NewEnvelope(4, TypeSensorBye, byeBoot, nil, SensorByeData{Reason: "dry_run"})

	wantSeq := []string{"1", "2", "3", "4"}
	wantTS := []string{"50000000987", "51000000654", "60000000321", "70000000111"}

	for idx, env := range []Envelope{hello, loss, hb, bye} {
		line, err := MarshalLine(env)
		if err != nil {
			t.Fatalf("MarshalLine(%s): %v", env.Type, err)
		}
		if len(line) == 0 || line[len(line)-1] != '\n' {
			t.Fatalf("expected trailing newline for %s", env.Type)
		}
		if bytes.Contains(line[:len(line)-1], []byte{'\n'}) {
			t.Fatalf("expected single-line NDJSON for %s", env.Type)
		}
		var raw map[string]any
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&raw); err != nil {
			t.Fatalf("decode %s: %v", env.Type, err)
		}
		if got := raw["v"].(json.Number).String(); got != "1" {
			t.Fatalf("%s v=%s, want 1", env.Type, got)
		}
		if got := raw["seq"].(json.Number).String(); got != wantSeq[idx] {
			t.Fatalf("%s seq=%s, want %s", env.Type, got, wantSeq[idx])
		}
		if got := raw["ts_boot_ns"].(json.Number).String(); got != wantTS[idx] {
			t.Fatalf("%s ts_boot_ns=%s, want %s", env.Type, got, wantTS[idx])
		}
		if _, hasProc := raw["proc"]; hasProc {
			t.Fatalf("%s should omit proc", env.Type)
		}
		if env.Type == TypeSensorHello {
			data := raw["data"].(map[string]any)
			if got := data["boot_epoch_ns"].(json.Number).String(); got != "1765000000000000123" {
				t.Fatalf("exact int64 boot_epoch_ns lost precision: %s", got)
			}
		}
	}
}
