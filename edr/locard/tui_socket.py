"""Serve live TUI frames over a Unix socket.

What: same-UID clients receive L1 frames with raw local process identities.

Why: each client has a bounded backlog and gets one non-blocking send per
publish, so a slow TUI cannot hold up the sensor or another client.
"""

from __future__ import annotations

import logging
import os
import socket
import stat
import struct
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from itertools import islice
from pathlib import Path

from locard.snapshot import Snapshot
from locard.tui_frame import MAX_PAYLOADS, MAX_ROOTS, FrameError, encode_frame

log = logging.getLogger(__name__)

# L2/E180: match the TUI refresh rate and bound per-client buffering and client count.
FRAME_S = 0.1
MAX_BACKLOG = 4096
MAX_CLIENTS = 4


class TuiSocketError(Exception):
    """The sensor could not start listening on the requested TUI path."""


def _peer_uid(sock: socket.socket) -> int:
    # Linux socket(7): SO_PEERCRED returns the PID, UID and GID of the connected peer.
    credentials = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _, uid, _ = struct.unpack("3i", credentials)
    return uid


def _close_socket(sock: socket.socket) -> None:
    try:
        sock.close()
    except OSError as exc:
        log.debug("could not close TUI socket: %s", exc)


def _unlink_if_same(path: Path, entry: os.stat_result) -> None:
    """Leave a replacement path alone if the original socket has moved or gone."""
    try:
        if os.path.samestat(path.lstat(), entry):
            path.unlink()
    except FileNotFoundError:
        pass


def _remove_stale_socket(path: Path) -> None:
    try:
        entry = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(entry.st_mode):
        raise TuiSocketError(f"TUI socket {path}: existing path is not a socket")

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        # A live listener's accept queue may be full. Only ECONNREFUSED means stale (L2).
        probe.setblocking(False)
        try:
            probe.connect(str(path))
        except ConnectionRefusedError:
            _unlink_if_same(path, entry)
            return
    raise TuiSocketError(f"TUI socket {path}: a listener is already running")


def _listen(path: Path) -> tuple[socket.socket, os.stat_result]:
    try:
        _remove_stale_socket(path)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        bound_entry = None
        try:
            listener.setblocking(False)
            # Linux unix(7): bind applies the umask to 0777. L2 requires 0600 at creation.
            previous_umask = os.umask(0o177)
            try:
                listener.bind(str(path))
            finally:
                os.umask(previous_umask)
            bound_entry = path.lstat()
            listener.listen()
        except BaseException:
            _close_socket(listener)
            if bound_entry is not None:
                _unlink_if_same(path, bound_entry)
            raise
    except (OSError, ValueError) as exc:
        raise TuiSocketError(f"TUI socket {path}: {exc}") from exc
    return listener, bound_entry


def _trim_roots(snapshot: Snapshot) -> tuple[Snapshot, int]:
    dropped = len(snapshot.roots) - MAX_ROOTS
    if dropped <= 0:
        return snapshot, 0
    # L2 keeps the strongest evidence and prefers the newer root on a tie.
    roots = sorted(snapshot.roots, key=lambda root: (root.total_bits, root.key.start_ns), reverse=True)
    return replace(snapshot, roots=tuple(roots[:MAX_ROOTS])), dropped


@dataclass(eq=False)
class _Client:
    sock: socket.socket
    backlog: deque[dict] = field(default_factory=deque)
    pending: memoryview | None = None
    dropped_payloads: int = 0
    overflow_streak: int = 0

    def enqueue(self, payloads: Sequence[dict]) -> None:
        self.backlog.extend(payloads)
        excess = max(0, len(self.backlog) - MAX_BACKLOG)
        for _ in range(excess):
            self.backlog.popleft()
        self.dropped_payloads += excess
        self.overflow_streak = self.overflow_streak + 1 if excess else 0

    def prepare_frame(self, now_ns: int, snapshot: Snapshot, dropped_roots: int) -> None:
        payloads = list(islice(self.backlog, MAX_PAYLOADS))
        # Commit payloads and counters to the pending frame only after encoding succeeds.
        self.pending = memoryview(encode_frame(
            now_ns, snapshot, payloads,
            dropped_roots=dropped_roots, dropped_payloads=self.dropped_payloads,
        ))
        for _ in payloads:
            self.backlog.popleft()
        self.dropped_payloads = 0

    def send(self) -> bool:
        """Try once and keep the remainder of the current line for the next publish."""
        assert self.pending is not None
        try:
            sent = self.sock.send(self.pending)
        except BlockingIOError:
            return True
        except OSError as exc:
            log.debug("TUI client send failed: %s", exc)
            return False
        if sent == 0:
            log.debug("TUI client send returned zero bytes")
            return False
        self.pending = self.pending[sent:] or None
        if self.pending is None:
            # A client that finishes its frame is keeping up even after a producer burst.
            self.overflow_streak = 0
        return True


class TuiServer:
    """Own the listener and connected clients for one sensor run."""

    def __init__(
        self,
        path: Path,
        *,
        peer_uid: Callable[[socket.socket], int] | None = None,
        max_clients: int = MAX_CLIENTS,
    ) -> None:
        self._path = path
        self._uid = os.getuid()
        self._peer_uid = _peer_uid if peer_uid is None else peer_uid
        self._max_clients = max_clients
        self._rejected_uids: set[int] = set()
        self._clients: list[_Client] = []
        listener, self._bound_entry = _listen(path)
        self._listener: socket.socket | None = listener

    @property
    def clients(self) -> int:
        return len(self._clients)

    def add_client(self, sock: socket.socket) -> bool:
        """Register a socket after peer verification, or directly in tests."""
        if self._listener is None or self.clients >= self._max_clients:
            _close_socket(sock)
            return False
        try:
            sock.setblocking(False)
        except OSError as exc:
            log.debug("could not set TUI client non-blocking: %s", exc)
            _close_socket(sock)
            return False
        self._clients.append(_Client(sock))
        return True

    def _accept_pending(self) -> None:
        if self._listener is None:
            return
        while True:
            try:
                sock, _ = self._listener.accept()
            except BlockingIOError:
                return
            except OSError as exc:
                log.debug("TUI socket accept failed: %s", exc)
                return
            try:
                uid = self._peer_uid(sock)
            except OSError as exc:
                log.debug("could not read TUI client credentials: %s", exc)
                _close_socket(sock)
                continue
            if uid == self._uid:
                self.add_client(sock)
            else:
                _close_socket(sock)
                if uid not in self._rejected_uids:
                    self._rejected_uids.add(uid)
                    log.info("rejected TUI client with UID %d", uid)

    def publish(
        self, now_ns: int, snapshot_fn: Callable[[], Snapshot], payloads: Sequence[dict]
    ) -> None:
        """Accept peers and give each client one chance to make progress."""
        self._accept_pending()
        snapshot = None
        dropped_roots = 0
        for client in self._clients[:]:
            client.enqueue(payloads)
            # L2 closes a slow client before sending on the second consecutive overflow.
            if client.overflow_streak >= 2:
                log.debug("closing slow TUI client after consecutive backlog overflows")
                self._drop_client(client)
                continue
            if client.pending is None:
                if snapshot is None:
                    snapshot, dropped_roots = _trim_roots(snapshot_fn())
                try:
                    client.prepare_frame(now_ns, snapshot, dropped_roots)
                except FrameError as exc:
                    log.debug("could not encode TUI frame: %s", exc)
                    continue
            if not client.send():
                self._drop_client(client)

    def _drop_client(self, client: _Client) -> None:
        self._clients.remove(client)
        _close_socket(client.sock)

    def close(self) -> None:
        """End all streams and remove the path created by this listener."""
        if self._listener is None:
            return
        for client in self._clients:
            _close_socket(client.sock)
        self._clients.clear()
        _close_socket(self._listener)
        self._listener = None
        try:
            _unlink_if_same(self._path, self._bound_entry)
        except OSError as exc:
            log.debug("could not remove TUI socket %s: %s", self._path, exc)
