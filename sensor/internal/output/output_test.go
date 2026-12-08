package output

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marioscodes/locard/sensor/internal/record"
)

func testHello() record.Envelope {
	return record.NewEnvelope(0, record.TypeSensorHello, 50_000_000_000, nil, record.SensorHelloData{
		StreamID:          "stream-test",
		BootID:            "boot-test",
		BootEpochNS:       1_765_000_000_000_000_000,
		RealtimeNS:        1_765_000_050_000_000_000,
		SensorVersion:     "0.1.0",
		Kernel:            "test",
		Arch:              "x86_64",
		SensorPID:         100,
		SensorStartBootNS: 49_000_000_000,
		HooksOK:           []string{},
		HooksFailed:       []string{},
	})
}

func TestSocketPermissionsHelloReplayAndCleanup(t *testing.T) {
	dir := t.TempDir()

	// Must refuse to clobber a non-socket regular file.
	regFile := filepath.Join(dir, "regular.txt")
	if err := os.WriteFile(regFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWriter(&bytes.Buffer{}, regFile); err == nil {
		t.Fatalf("expected error when socket path is a regular file")
	}

	sockPath := filepath.Join(dir, "sensor.sock")
	var stdout bytes.Buffer
	w, err := NewWriter(&stdout, sockPath)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	// Second writer must refuse to hijack a live listener.
	if _, err := NewWriter(&bytes.Buffer{}, sockPath); err == nil {
		t.Fatalf("expected error when socket path already has an active listener")
	}

	fi, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected socket mode 0600, got %#o", perm)
	}

	// Emit sensor_hello BEFORE client connects; late client must receive it first.
	if err := w.Emit(testHello()); err != nil {
		t.Fatalf("Emit(hello): %v", err)
	}

	conn, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))

	sc := bufio.NewScanner(conn)
	if !sc.Scan() {
		t.Fatalf("expected replayed hello line, err=%v", sc.Err())
	}
	var gotHello map[string]any
	if err := json.Unmarshal(sc.Bytes(), &gotHello); err != nil {
		t.Fatalf("unmarshal hello: %v", err)
	}
	if gotHello["type"] != record.TypeSensorHello {
		t.Fatalf("expected first socket frame sensor_hello, got %v", gotHello["type"])
	}

	// Emit a live record and bye, then Close(); healthy client must still receive both.
	loss := record.NewEnvelope(0, record.TypeSensorLoss, 51_000_000_000, nil, record.SensorLossData{
		WindowNS: 1_000_000_000,
	})
	bye := record.NewEnvelope(0, record.TypeSensorBye, 52_000_000_000, nil, record.SensorByeData{Reason: "test"})
	if err := w.Emit(loss); err != nil {
		t.Fatalf("Emit(loss): %v", err)
	}
	if err := w.Emit(bye); err != nil {
		t.Fatalf("Emit(bye): %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := w.Emit(loss); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed after Close, got %v", err)
	}

	if !sc.Scan() || !strings.Contains(sc.Text(), `"sensor_loss"`) {
		t.Fatalf("expected live sensor_loss, got %q (err=%v)", sc.Text(), sc.Err())
	}
	if !sc.Scan() || !strings.Contains(sc.Text(), `"sensor_bye"`) {
		t.Fatalf("expected drained sensor_bye, got %q (err=%v)", sc.Text(), sc.Err())
	}
	if !strings.Contains(stdout.String(), `"seq":1`) || !strings.Contains(stdout.String(), `"seq":3`) {
		t.Fatalf("stdout missing monotonic seq numbers:\n%s", stdout.String())
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket %s to be unlinked on Close", sockPath)
	}
}

func TestSlowSocketClientDroppedWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "slow.sock")
	var stdout bytes.Buffer
	w, err := NewWriter(&stdout, sockPath)
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	defer w.Close()

	if err := w.Emit(testHello()); err != nil {
		t.Fatal(err)
	}

	// Connect a healthy client that drains continuously, and a slow client that never reads.
	healthy, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer healthy.Close()
	healthyAck := make(chan struct{}, 16)
	healthyDone := make(chan int, 1)
	go func() {
		sc := bufio.NewScanner(healthy)
		count := 0
		for sc.Scan() {
			count++
			healthyAck <- struct{}{}
		}
		healthyDone <- count
	}()

	// Wait for healthy client to receive the replayed sensor_hello.
	select {
	case <-healthyAck:
	case <-time.After(2 * time.Second):
		t.Fatalf("healthy client did not receive sensor_hello")
	}

	slow, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	// Wait until both clients are registered.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		w.mu.Lock()
		n := len(w.clients)
		w.mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Emit ~2 KiB records paced to the healthy reader so healthy never overflows,
	// while the unread slow client fills its kernel socket buffer + 64-frame queue and is evicted.
	payload := record.SensorByeData{Reason: strings.Repeat("a", 2048)}
	emitted := 0
	start := time.Now()
	for i := 0; i < 600; i++ {
		env := record.NewEnvelope(0, record.TypeSensorBye, int64(50_000_000_000+i), nil, payload)
		if err := w.Emit(env); err != nil {
			t.Fatalf("Emit(%d): %v", i, err)
		}
		emitted++
		select {
		case <-healthyAck:
		case <-time.After(2 * time.Second):
			t.Fatalf("healthy client stalled at frame %d", i)
		}
		w.mu.Lock()
		remaining := len(w.clients)
		w.mu.Unlock()
		if remaining == 1 && w.SocketDropsTotal() > 0 {
			break
		}
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Emit blocked on slow client (%v)", elapsed)
	}
	if drops := w.SocketDropsTotal(); drops == 0 {
		t.Fatalf("expected SocketDropsTotal > 0 after slow client overflow")
	}

	// Slow client must have been evicted (writer's client count is now 1: only healthy).
	w.mu.Lock()
	remaining := len(w.clients)
	w.mu.Unlock()
	if remaining != 1 {
		t.Fatalf("expected slow client to be evicted (1 healthy client remaining), got %d", remaining)
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	gotHealthy := <-healthyDone
	if gotHealthy != 1+emitted {
		t.Fatalf("healthy client received %d lines, want %d (hello + %d emitted)", gotHealthy, 1+emitted, emitted)
	}
}
