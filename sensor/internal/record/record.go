// Package record defines the local NDJSON record envelope and K1 lifecycle payloads
// emitted by locard-sensor (schema/sensor-record.schema.json, v=1).
//
// All timestamps use CLOCK_BOOTTIME (ts_boot_ns) paired with a boot_epoch_ns anchor
// carried in sensor_hello and sensor_heartbeat (C1 Q3: never CLOCK_MONOTONIC).
package record

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	SchemaVersion = 1

	TypeSensorHello     = "sensor_hello"
	TypeSensorHeartbeat = "sensor_heartbeat"
	TypeSensorLoss      = "sensor_loss"
	TypeSensorBye       = "sensor_bye"
)

// ProcContext is the optional live-task subject attached to process-attributed records.
// ProcStartBootNS is task->group_leader->start_boottime (Linux kernel/fork.c; sure: verified
// in v6.8, process-wide start time shared by all threads of a thread group).
type ProcContext struct {
	PID               int    `json:"pid"`
	TID               int    `json:"tid"`
	PPID              int    `json:"ppid"`
	ProcStartBootNS   int64  `json:"proc_start_boot_ns"`
	ThreadStartBootNS int64  `json:"thread_start_boot_ns,omitempty"`
	UID               uint32 `json:"uid"`
	EUID              uint32 `json:"euid"`
	CgroupID          uint64 `json:"cgroup_id"`
	Comm              string `json:"comm"`
}

// Envelope is the tagged-union wrapper for every locard-sensor NDJSON record.
type Envelope struct {
	V         int          `json:"v"`
	Type      string       `json:"type"`
	Seq       uint64       `json:"seq"`
	TSBootNS  int64        `json:"ts_boot_ns"`
	CPU       *uint32      `json:"cpu,omitempty"`
	Truncated []string     `json:"truncated,omitempty"`
	Proc      *ProcContext `json:"proc,omitempty"`
	Data      any          `json:"data"`
}

// HostNamespaces holds the inode numbers of the sensor's own host namespaces
// (from stat(2) on /proc/self/ns/*; used for self-exclusion and container boundary checks).
type HostNamespaces struct {
	Mnt  uint64 `json:"mnt,omitempty"`
	Pid  uint64 `json:"pid,omitempty"`
	Net  uint64 `json:"net,omitempty"`
	User uint64 `json:"user,omitempty"`
}

// SensorHelloData is the payload of record #1 (and replayed to every new --socket client).
type SensorHelloData struct {
	StreamID          string         `json:"stream_id"`
	BootID            string         `json:"boot_id"`
	BootEpochNS       int64          `json:"boot_epoch_ns"`
	RealtimeNS        int64          `json:"realtime_ns"`
	SensorVersion     string         `json:"sensor_version"`
	Kernel            string         `json:"kernel"`
	Arch              string         `json:"arch"`
	SensorPID         int            `json:"sensor_pid"`
	SensorStartBootNS int64          `json:"sensor_start_boot_ns"`
	HostNS            HostNamespaces `json:"host_ns"`
	HooksOK           []string       `json:"hooks_ok"`
	HooksFailed       []string       `json:"hooks_failed"`
}

// SensorHeartbeatData carries periodic liveness and wall-clock anchor samples.
type SensorHeartbeatData struct {
	BootEpochNS int64 `json:"boot_epoch_ns"`
	RealtimeNS  int64 `json:"realtime_ns"`
}

// SensorLossData carries cumulative monotonic drop counters since stream start.
type SensorLossData struct {
	RingbufDropsTotal uint64 `json:"ringbuf_drops_total"`
	MapDropsTotal     uint64 `json:"map_drops_total"`
	SocketDropsTotal  uint64 `json:"socket_drops_total"`
	PacketDropsTotal  uint64 `json:"packet_drops_total,omitempty"`
	WindowNS          int64  `json:"window_ns"`
}

// SensorByeData marks a clean shutdown of the sensor stream.
type SensorByeData struct {
	Reason string `json:"reason"`
}

// NewEnvelope constructs a v1 tagged-union record.
func NewEnvelope(seq uint64, recType string, tsBootNS int64, proc *ProcContext, data any) Envelope {
	return Envelope{
		V:        SchemaVersion,
		Type:     recType,
		Seq:      seq,
		TSBootNS: tsBootNS,
		Proc:     proc,
		Data:     data,
	}
}

// MarshalLine encodes env as a single-line NDJSON record terminated by '\n'.
func MarshalLine(env Envelope) ([]byte, error) {
	b, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Linux CLOCK_BOOTTIME constant from include/uapi/linux/time.h (sure: verified).
const clockBoottime = 7

// BootNowNS returns the current Linux CLOCK_BOOTTIME in nanoseconds.
func BootNowNS() (int64, error) {
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, uintptr(clockBoottime), uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 {
		return 0, fmt.Errorf("clock_gettime(CLOCK_BOOTTIME): %w", errno)
	}
	return ts.Sec*1_000_000_000 + ts.Nsec, nil
}

// SampleClock returns (tsBootNS, realtimeNS, bootEpochNS, err) sampled back-to-back.
func SampleClock() (int64, int64, int64, error) {
	boot, err := BootNowNS()
	if err != nil {
		return 0, 0, 0, err
	}
	realNS := time.Now().UnixNano()
	return boot, realNS, realNS - boot, nil
}

func readNSIno(name string) uint64 {
	fi, err := os.Stat("/proc/self/ns/" + name)
	if err != nil {
		return 0
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0
	}
	return st.Ino
}

// ReadHostNamespaces reads the current process's namespace inode numbers from /proc/self/ns/.
func ReadHostNamespaces() HostNamespaces {
	return HostNamespaces{
		Mnt:  readNSIno("mnt"),
		Pid:  readNSIno("pid"),
		Net:  readNSIno("net"),
		User: readNSIno("user"),
	}
}

// NewStreamID returns a random 128-bit hex stream identifier.
func NewStreamID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("stream-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// ReadBootID returns /proc/sys/kernel/random/boot_id or "unknown".
func ReadBootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "unknown"
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "unknown"
	}
	return s
}

// KernelRelease returns uname -r or "unknown".
func KernelRelease() string {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return "unknown"
	}
	var buf []byte
	for _, c := range uts.Release {
		if c == 0 {
			break
		}
		buf = append(buf, byte(c))
	}
	if len(buf) == 0 {
		return "unknown"
	}
	return string(buf)
}

// HostArch returns the Go architecture mapped to Linux uname naming where applicable.
func HostArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	default:
		return runtime.GOARCH
	}
}
