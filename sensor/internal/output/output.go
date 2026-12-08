// Package output writes locard-sensor NDJSON records to stdout and an optional
// mode-0600 Unix domain socket with non-blocking fanout.
//
// Slow socket clients never stall stdout or healthy clients: each client gets a
// bounded send queue and is disconnected after 2 consecutive overflows (matching
// Locard's E180 live TUI socket contract). The first sensor_hello record is cached
// and replayed as frame 0 to every newly connected client.
//
// Monotonic sequence numbers (`seq`) are assigned inside Emit under lock so
// concurrent emitters never produce out-of-order sequence numbers on the stream.
package output

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/marioscodes/locard/sensor/internal/record"
)

const (
	clientQueueSize = 64
	maxOverflows    = 2
	maxClients      = 16
	writeTimeout    = 250 * time.Millisecond
	probeTimeout    = 100 * time.Millisecond
)

// ErrClosed is returned when Emit is called after Close.
var ErrClosed = errors.New("output writer is closed")

// umask(2) is process-wide on Linux (man 2 umask; sure: verified); serialize
// temporary umask narrowing across concurrent NewWriter calls.
var umaskMu sync.Mutex

type client struct {
	conn      net.Conn
	ch        chan []byte
	overflows int
	closed    bool
}

// Writer fans out NDJSON lines to stdout and an optional Unix domain socket.
type Writer struct {
	stdout   io.Writer
	stdoutMu sync.Mutex

	mu          sync.Mutex
	listener    net.Listener
	sockPath    string
	sockDev     uint64
	sockIno     uint64
	clients     map[*client]struct{}
	helloLine   []byte
	nextSeq     uint64
	closed      bool
	wg          sync.WaitGroup
	socketDrops atomic.Uint64
}

// NewWriter creates an output Writer. If sockPath is non-empty, it binds a mode-0600
// Unix domain socket (refusing to clobber a non-socket file or a live listener).
func NewWriter(stdout io.Writer, sockPath string) (*Writer, error) {
	w := &Writer{
		stdout:  stdout,
		clients: make(map[*client]struct{}),
	}
	if sockPath == "" {
		return w, nil
	}

	if fi, err := os.Lstat(sockPath); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("socket path %q exists and is not a Unix socket", sockPath)
		}
		// Probe for an active listener before removing a stale socket (matches tui_socket.py).
		if probe, dialErr := net.DialTimeout("unix", sockPath, probeTimeout); dialErr == nil {
			_ = probe.Close()
			return nil, fmt.Errorf("socket path %q already has an active listener", sockPath)
		}
		if err := os.Remove(sockPath); err != nil {
			return nil, fmt.Errorf("remove stale socket %q: %w", sockPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat socket path %q: %w", sockPath, err)
	}

	// Linux AF_UNIX bind(2) applies current_umask() when creating the socket inode
	// (net/unix/af_unix.c; sure: verified), so 0177 creates the socket mode 0600 atomically.
	umaskMu.Lock()
	oldMask := syscall.Umask(0o177)
	ln, err := net.Listen("unix", sockPath)
	syscall.Umask(oldMask)
	umaskMu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("listen unix %q: %w", sockPath, err)
	}
	// Prevent Go's net.UnixListener.Close() from blindly unlinking a path we verify ourselves.
	if uln, ok := ln.(*net.UnixListener); ok {
		uln.SetUnlinkOnClose(false)
	}
	fi, err := os.Lstat(sockPath)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		_ = ln.Close()
		return nil, fmt.Errorf("verify bound socket %q: %v", sockPath, err)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		w.sockDev = st.Dev
		w.sockIno = st.Ino
	}

	w.listener = ln
	w.sockPath = sockPath
	w.wg.Add(1)
	go w.acceptLoop()
	return w, nil
}

func (w *Writer) acceptLoop() {
	defer w.wg.Done()
	for {
		conn, err := w.listener.Accept()
		if err != nil {
			w.mu.Lock()
			closed := w.closed
			w.mu.Unlock()
			if closed {
				return
			}
			// Transient accept error (e.g. EMFILE): back off briefly instead of exiting.
			time.Sleep(50 * time.Millisecond)
			continue
		}
		w.mu.Lock()
		if w.closed || len(w.clients) >= maxClients {
			w.mu.Unlock()
			_ = conn.Close()
			continue
		}
		c := &client{
			conn: conn,
			ch:   make(chan []byte, clientQueueSize),
		}
		if len(w.helloLine) > 0 {
			c.ch <- w.helloLine
		}
		w.clients[c] = struct{}{}
		w.mu.Unlock()

		w.wg.Add(1)
		go w.serveClient(c)
	}
}

func (w *Writer) serveClient(c *client) {
	defer w.wg.Done()
	defer func() {
		w.removeClient(c)
		_ = c.conn.Close()
	}()
	for line := range c.ch {
		_ = c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := c.conn.Write(line); err != nil {
			// Count the failed frame plus any remaining queued frames.
			w.socketDrops.Add(uint64(1 + len(c.ch)))
			return
		}
	}
}

func (w *Writer) removeClient(c *client) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.clients[c]; ok {
		delete(w.clients, c)
		if !c.closed {
			c.closed = true
			close(c.ch)
		}
	}
}

// Emit assigns the next monotonic seq, serializes env to one NDJSON line, fans it out
// non-blockingly to connected Unix socket clients, and writes it to stdout.
func (w *Writer) Emit(env record.Envelope) error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return ErrClosed
	}
	w.nextSeq++
	env.Seq = w.nextSeq
	line, err := record.MarshalLine(env)
	if err != nil {
		w.mu.Unlock()
		return err
	}
	if env.Type == record.TypeSensorHello {
		w.helloLine = line
	}
	var evict []*client
	for c := range w.clients {
		select {
		case c.ch <- line:
			c.overflows = 0
		default:
			w.socketDrops.Add(1)
			c.overflows++
			if c.overflows >= maxOverflows {
				evict = append(evict, c)
			}
		}
	}
	for _, c := range evict {
		delete(w.clients, c)
		w.socketDrops.Add(uint64(len(c.ch)))
		if !c.closed {
			c.closed = true
			close(c.ch)
		}
		_ = c.conn.Close()
	}
	w.mu.Unlock()

	if w.stdout != nil {
		w.stdoutMu.Lock()
		_, err = w.stdout.Write(line)
		w.stdoutMu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

// SocketDropsTotal returns the cumulative number of frames dropped due to slow socket clients.
func (w *Writer) SocketDropsTotal() uint64 {
	return w.socketDrops.Load()
}

// Close shuts down the Unix socket listener, drains queued frames to healthy clients,
// and unlinks the socket file only if it still matches our bound inode.
func (w *Writer) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	ln := w.listener
	sockPath := w.sockPath
	sockDev := w.sockDev
	sockIno := w.sockIno
	// Close each client channel so serveClient drains queued frames (e.g. sensor_bye)
	// within writeTimeout before closing the underlying connection.
	for c := range w.clients {
		delete(w.clients, c)
		if !c.closed {
			c.closed = true
			close(c.ch)
		}
	}
	w.mu.Unlock()

	var closeErr error
	if ln != nil {
		closeErr = ln.Close()
	}
	w.wg.Wait()
	if sockPath != "" {
		if fi, err := os.Lstat(sockPath); err == nil && fi.Mode()&os.ModeSocket != 0 {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Dev == sockDev && st.Ino == sockIno {
				if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) && closeErr == nil {
					closeErr = err
				}
			}
		}
	}
	return closeErr
}
