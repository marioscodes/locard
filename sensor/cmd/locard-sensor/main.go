// Command locard-sensor is Locard's observe-only eBPF telemetry collector (Stage K1).
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/marioscodes/locard/sensor/bpf"
	"github.com/marioscodes/locard/sensor/internal/output"
	"github.com/marioscodes/locard/sensor/internal/record"
)

const sensorVersion = "0.1.0-k1"

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("locard-sensor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sockPath := fs.String("socket", "", "optional mode-0600 Unix domain socket path for NDJSON fanout")
	dryRun := fs.Bool("dry-run", false, "verify embedded BPF spec and emit hello, zero loss, and bye without attaching hooks")
	showVersion := fs.Bool("version", false, "print sensor version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		_, _ = fmt.Fprintln(stdout, sensorVersion)
		return 0
	}

	// Verify the bpf2go-embedded ELF parses cleanly (unprivileged in-memory check).
	if _, err := bpf.LoadNoop(); err != nil {
		_, _ = fmt.Fprintf(stderr, "locard-sensor: embedded BPF spec invalid: %v\n", err)
		return 1
	}

	w, err := output.NewWriter(stdout, *sockPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "locard-sensor: %v\n", err)
		return 1
	}
	defer func() { _ = w.Close() }()

	bootNS, realNS, bootEpochNS, err := record.SampleClock()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "locard-sensor: sample clock: %v\n", err)
		return 1
	}
	hello := record.NewEnvelope(0, record.TypeSensorHello, bootNS, nil, record.SensorHelloData{
		StreamID:          record.NewStreamID(),
		BootID:            record.ReadBootID(),
		BootEpochNS:       bootEpochNS,
		RealtimeNS:        realNS,
		SensorVersion:     sensorVersion,
		Kernel:            record.KernelRelease(),
		Arch:              record.HostArch(),
		SensorPID:         os.Getpid(),
		SensorStartBootNS: bootNS,
		HostNS:            record.ReadHostNamespaces(),
		HooksOK:           []string{},
		HooksFailed:       []string{},
	})
	if err := w.Emit(hello); err != nil {
		_, _ = fmt.Fprintf(stderr, "locard-sensor: emit hello: %v\n", err)
		return 1
	}

	if *dryRun {
		lossTS, err := record.BootNowNS()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "locard-sensor: clock: %v\n", err)
			return 1
		}
		loss := record.NewEnvelope(0, record.TypeSensorLoss, lossTS, nil, record.SensorLossData{
			RingbufDropsTotal: 0,
			MapDropsTotal:     0,
			SocketDropsTotal:  w.SocketDropsTotal(),
			WindowNS:          0,
		})
		if err := w.Emit(loss); err != nil {
			_, _ = fmt.Fprintf(stderr, "locard-sensor: emit loss: %v\n", err)
			return 1
		}
		byeTS, err := record.BootNowNS()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "locard-sensor: clock: %v\n", err)
			return 1
		}
		bye := record.NewEnvelope(0, record.TypeSensorBye, byeTS, nil, record.SensorByeData{
			Reason: "dry_run",
		})
		if err := w.Emit(bye); err != nil {
			_, _ = fmt.Fprintf(stderr, "locard-sensor: emit bye: %v\n", err)
			return 1
		}
		return 0
	}

	_, _ = fmt.Fprintln(stderr, "locard-sensor: K1 scaffold has no live hooks yet; use --dry-run (hooks land in K2+)")
	return 2
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
