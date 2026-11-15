"""Fake AI endpoint for the dev VM: a tiny HTTPS server plus the DNS config that points AI domains at it.

What it does
------------
- `load_domains` reads `edr/config/ai_domains.toml` (AI API domain -> fake address in 127.10.0.0/16).
- `render_dnsmasq` / `render_resolved_dropin` turn that into a dnsmasq config and a
  systemd-resolved drop-in. `dev/vm/fakeai-setup.sh` writes them in the VM.
- `make_server` builds an HTTP(S) server that answers the OpenAI, Anthropic and Gemini request
  paths with canned JSON after a random, realistic delay. When the request body says
  `"stream": true` and the route has a `stream` format in routes.toml, the same canned text is
  sent as server-sent events instead (T12, E29/E30): agent-sim, like real agents, asks for streams.

Why it is built this way
------------------------
- Real DNS, never /etc/hosts (E26): enrollment learns IP -> domain from DNS answers, and
  /etc/hosts produces no DNS packet, so an AI recording made with it would be silently wrong.
  The resolved drop-in routes ONLY the AI domains to dnsmasq; every other name keeps the VM's DNS.
- Every fake address is in 127.10.0.0/16: the whole 127/8 block is loopback on Linux, so no
  network setup is needed, nothing leaves the VM, and a fake address is never a real IP.
- Routes, canned bodies and latency settings live in `fakeai_responses/` (R4, E23): data with a
  source per entry, not tables in code.
- `rng` and `sleep` are injected so tests are fast and reproducible: same seed, same delays.
- Privacy (the contract's "raw content never travels" rule): the server reads the request body
  only to drain it (and to look at its `stream` flag) and never logs or stores it. A log line has method, path (without query string, which can
  hold an API key, e.g. Gemini's `?key=`), status and size.
- Python standard library only, so the VM needs nothing but python3.

Command line (used by fakeai-setup.sh and the systemd unit in the VM):
    python3 fakeai.py list            --domains FILE     # "<domain> <address>" per line
    python3 fakeai.py render-dnsmasq  --domains FILE
    python3 fakeai.py render-resolved --domains FILE
    python3 fakeai.py serve --domains FILE --responses DIR --cert CRT --key KEY [--port 443] [--seed N]
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import math
import random
import re
import ssl
import sys
import threading
import time
import tomllib
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

log = logging.getLogger("fakeai")

# E26: the fake addresses live in this block. Linux routes all of 127.0.0.0/8 to `lo`
# (sure: standard Linux loopback route, `ip route show table local`).
FAKE_NET = ipaddress.ip_network("127.10.0.0/16")
# T11c card: dnsmasq listens here, so no AI domain may use it.
DNS_LISTEN = "127.10.0.53"
# A DNS name: dot-separated labels of letters, digits and hyphens (RFC 1123 host names).
# Strict on purpose: the names are written into dnsmasq and systemd config files, so nothing
# else (spaces, "/", "#", newlines) may get through.
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN_RE = re.compile(rf"{_LABEL}(?:\.{_LABEL})+")  # used with fullmatch: "$" would accept a trailing "\n"
# All draws from the latency rng go through this one lock. One lock for the whole module (not one
# per server) because `serve` gives the same rng to several servers, one per fake address.
_RNG_LOCK = threading.Lock()


# ---------------------------------------------------------------- domains and DNS config


def load_domains(path: str | Path) -> dict[str, str]:
    """Read the domains file and return {domain: address} for the domains that have an address.

    E51: an entry without `address` is a real AI domain that is never faked (agy's Google
    domains, mcp-proxy.anthropic.com); it is skipped here. Every other check still applies to
    all entries. ValueError on any bad entry.
    """
    raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    entries = raw.get("domains")
    if not isinstance(entries, dict) or not entries:
        raise ValueError(f"{path}: needs a non-empty [domains.\"<name>\"] table")

    result: dict[str, str] = {}
    seen: dict[str, str] = {}  # address -> domain, to catch two domains on one address
    for domain, entry in entries.items():
        if not _DOMAIN_RE.fullmatch(domain):
            raise ValueError(f"{domain!r}: not a lower-case DNS name")
        if not isinstance(entry, dict):
            raise ValueError(f"{domain}: entry must be a table with address and source")
        source = entry.get("source")
        if not isinstance(source, str) or not source.strip():
            raise ValueError(f"{domain}: missing a non-empty 'source'")
        address = entry.get("address")
        if address is None:
            continue  # E51: listed for enrollment and taint only, not faked
        if not isinstance(address, str):
            raise ValueError(f"{domain}: 'address' must be a string")
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            raise ValueError(f"{domain}: {address!r} is not an IP address") from None
        if ip not in FAKE_NET:
            raise ValueError(f"{domain}: {address} is outside {FAKE_NET}")
        if address == DNS_LISTEN:
            raise ValueError(f"{domain}: {DNS_LISTEN} is reserved for dnsmasq")
        if address in seen:
            raise ValueError(f"{domain}: {address} is already used by {seen[address]}")
        seen[address] = domain
        result[domain] = address
    return result


def render_dnsmasq(domains: dict[str, str]) -> str:
    """dnsmasq config: answer only the AI domains, listen only on DNS_LISTEN, forward nothing."""
    lines = [
        "# Written by dev/vm/fakeai-setup.sh from edr/config/ai_domains.toml (T11c, E26). Do not edit.",
        "# Answers ONLY the AI domains below; no upstream server, so it resolves nothing else.",
        f"listen-address={DNS_LISTEN}",
        # Bind only that address. Without it dnsmasq binds 0.0.0.0:53, which clashes with
        # systemd-resolved's stub on 127.0.0.53 (dnsmasq man page, --bind-interfaces; fairly sure).
        "bind-interfaces",
        # No upstream servers from /etc/resolv.conf, and don't serve /etc/hosts (dnsmasq man page).
        "no-resolv",
        "no-hosts",
        # Log query names to the journal, so the acceptance check can see which names reach it.
        "log-queries",
    ]
    lines += [f"address=/{d}/{ip}" for d, ip in sorted(domains.items())]
    return "\n".join(lines) + "\n"


def render_resolved_dropin(domains: dict[str, str]) -> str:
    """systemd-resolved drop-in: send ONLY the AI domains to dnsmasq; other DNS untouched.

    `~name` is a routing-only domain (resolved.conf(5)): queries for it go to this DNS server,
    and it is not added to the search list. There is deliberately no `~.` (that would route
    every name here).
    """
    routed = " ".join(f"~{d}" for d in sorted(domains))
    return (
        "# Written by dev/vm/fakeai-setup.sh from edr/config/ai_domains.toml (T11c, E26). Do not edit.\n"
        "# Routes ONLY these AI domains to the fake endpoint's dnsmasq; every other name keeps the VM's DNS.\n"
        "[Resolve]\n"
        f"DNS={DNS_LISTEN}\n"
        f"Domains={routed}\n"
    )


# ---------------------------------------------------------------- canned replies


@dataclass(frozen=True)
class Route:
    method: str
    pattern: re.Pattern[str]
    body: bytes
    stream: str | None = None  # "openai" or "anthropic": SSE format used when the request asks for it


@dataclass(frozen=True)
class Latency:
    median_s: float
    sigma: float
    min_s: float
    max_s: float

    def draw(self, rng: random.Random) -> float:
        """Lognormal around the median, clipped to [min_s, max_s]."""
        value = rng.lognormvariate(math.log(self.median_s), self.sigma)
        return min(self.max_s, max(self.min_s, value))


def _path_pattern(path: str) -> re.Pattern[str]:
    """'/v1beta/models/{model}:generateContent' -> regex where {model} is one path piece."""
    parts = path.split("{model}")
    return re.compile("^" + "[^/]+".join(re.escape(p) for p in parts) + "$")


def _load_routes(responses_dir: Path) -> tuple[list[Route], int]:
    cfg = tomllib.loads((responses_dir / "routes.toml").read_text(encoding="utf-8"))
    routes = []
    for r in cfg["route"]:
        body_bytes = (responses_dir / r["body"]).read_bytes()
        json.loads(body_bytes)  # fail at start-up, not on the first request, if a body is broken
        stream = r.get("stream")
        if stream is not None and stream not in _STREAM_FORMATS:
            raise ValueError(f"routes.toml: unknown stream format {stream!r} for {r['path']}")
        routes.append(Route(r["method"].upper(), _path_pattern(r["path"]), body_bytes, stream))
    return routes, int(cfg["limits"]["max_body_bytes"])


def _load_latency(responses_dir: Path) -> Latency:
    cfg = tomllib.loads((responses_dir / "latency.toml").read_text(encoding="utf-8"))["latency"]
    lat = Latency(float(cfg["median_s"]), float(cfg["sigma"]), float(cfg["min_s"]), float(cfg["max_s"]))
    if not (0 <= lat.min_s <= lat.max_s and lat.median_s > 0 and lat.sigma >= 0):
        raise ValueError(f"latency.toml: inconsistent values {lat}")
    return lat


# ---------------------------------------------------------------- streaming (T12)

# Stream formats a route may name. Source: the two public API references (OpenAI "chat streaming",
# Anthropic "Messages streaming"); the event names and field paths below follow them. Sure for the
# fields used here; the exact chunking of real servers (tokens, not words) is not copied.
_STREAM_FORMATS = ("openai", "anthropic")
# Splits a text into word pieces that keep their trailing spaces, so joining the pieces gives
# the text back exactly (our own choice: a word per event is a rough stand-in for a token).
_PIECE_RE = re.compile(r"\S+\s*|\s+")


def _canned_text(fmt: str, body: bytes) -> str:
    data = json.loads(body)
    if fmt == "openai":
        return data["choices"][0]["message"]["content"]
    return data["content"][0]["text"]


def sse_events(fmt: str, body: bytes) -> list[bytes]:
    """The canned reply `body` as a list of server-sent events, one HTTP chunk each.

    openai:    `data: {...choices[0].delta...}` lines, then `data: [DONE]` (OpenAI streaming).
    anthropic: `event: <name>` + `data: {...}` pairs, from message_start to message_stop.
    """
    text = _canned_text(fmt, body)
    pieces = _PIECE_RE.findall(text)
    out: list[bytes] = []

    def data(obj: Any) -> bytes:
        return b"data: " + json.dumps(obj).encode() + b"\n\n"

    def named(name: str, obj: Any) -> bytes:
        return b"event: " + name.encode() + b"\n" + data(obj)

    if fmt == "openai":
        meta = {"id": "chatcmpl-fakeai-0001", "object": "chat.completion.chunk", "model": "fakeai-model"}
        out.append(data({**meta, "choices": [{"index": 0, "delta": {"role": "assistant"}}]}))
        for piece in pieces:
            out.append(data({**meta, "choices": [{"index": 0, "delta": {"content": piece}}]}))
        out.append(data({**meta, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}))
        out.append(b"data: [DONE]\n\n")
    else:
        out.append(named("message_start", {"type": "message_start", "message": {"id": "msg_fakeai_0001", "role": "assistant", "content": []}}))
        out.append(named("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}))
        for piece in pieces:
            out.append(named("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": piece}}))
        out.append(named("content_block_stop", {"type": "content_block_stop", "index": 0}))
        out.append(named("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"}}))
        out.append(named("message_stop", {"type": "message_stop"}))
    return out


# ---------------------------------------------------------------- the server


class _Server(ThreadingHTTPServer):
    """ThreadingHTTPServer that holds the canned data and does TLS per connection.

    The TLS handshake runs in the connection's own thread (finish_request), not in the accept
    loop, so one stuck client can't block the others.
    """

    daemon_threads = True

    def __init__(
        self,
        addr: tuple[str, int],
        routes: list[Route],
        max_body: int,
        latency: Latency,
        rng: random.Random,
        sleep: Callable[[float], Any],
        tls_context: ssl.SSLContext | None,
    ) -> None:
        self.routes = routes
        self.max_body = max_body
        self.latency = latency
        self.rng = rng
        self.sleep = sleep
        self.tls_context = tls_context
        super().__init__(addr, _Handler)

    def finish_request(self, request: Any, client_address: Any) -> None:
        if self.tls_context is not None:
            request = self.tls_context.wrap_socket(request, server_side=True)
        super().finish_request(request, client_address)

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Default prints a traceback to stderr; a failed TLS handshake (e.g. curl without -k) is
        # normal here, so one line is enough.
        log.warning("connection error: %s", sys.exc_info()[1].__class__.__name__)

    def next_delay(self) -> float:
        with _RNG_LOCK:
            return self.latency.draw(self.rng)


class _Handler(BaseHTTPRequestHandler):
    server: _Server
    protocol_version = "HTTP/1.1"  # keep-alive, like the real APIs; every reply sets Content-Length
    server_version = "fakeai"
    sys_version = ""
    timeout = 30  # seconds a connection may sit idle (our choice, not an API fact)

    def _dispatch(self) -> None:
        path = urlsplit(self.path).path
        self._wants_stream = False
        if not self._drain_body():
            return
        for route in self.server.routes:
            if route.method == self.command and route.pattern.match(path):
                self.server.sleep(self.server.next_delay())
                if self._wants_stream and route.stream:
                    self._reply_stream(route.stream, route.body)
                else:
                    self._reply(200, route.body)
                return
        self._reply(404, json.dumps({"error": "fakeai: no such route"}).encode())

    def _drain_body(self) -> bool:
        """Read and discard the request body (never stored, never logged).

        Chunked bodies are refused with 411 Length Required and the connection is closed: simpler
        than decoding chunks, and the SDKs send JSON bodies with a Content-Length.
        """
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            self.close_connection = True
            self._reply(411, json.dumps({"error": "fakeai: send a Content-Length, not chunked"}).encode())
            return False
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > self.server.max_body:
            self.close_connection = True
            self._reply(413, json.dumps({"error": "fakeai: bad or too large Content-Length"}).encode())
            return False
        if length:
            raw = self.rfile.read(length)
            # Only the `stream` flag is looked at; the body itself is dropped here.
            try:
                parsed = json.loads(raw)
                self._wants_stream = isinstance(parsed, dict) and parsed.get("stream") is True
            except ValueError:
                self._wants_stream = False
        return True

    def _reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        log.info("%s %s %d %d", self.command, urlsplit(self.path).path, status, len(body))

    def _reply_stream(self, fmt: str, body: bytes) -> None:
        """Send the canned reply as server-sent events in HTTP/1.1 chunked encoding.

        Chunked (not Content-Length) like real streaming APIs; the connection stays open for the
        next request (keep-alive), which agent-sim's `persistent` mode relies on.
        """
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        total = 0
        for event in sse_events(fmt, body):
            self.wfile.write(f"{len(event):x}\r\n".encode() + event + b"\r\n")
            self.wfile.flush()
            total += len(event)
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()
        log.info("%s %s 200 %d stream", self.command, urlsplit(self.path).path, total)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _dispatch

    # The base class logs the raw request line (which includes the query string) to stderr.
    # _reply logs our own line instead; errors log only their status code.
    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        pass

    def log_error(self, format: str, *args: Any) -> None:
        code = args[0] if args and isinstance(args[0], int) else "?"
        log.warning("request error, status %s", code)


def make_server(
    addr: str,
    port: int,
    responses_dir: str | Path,
    rng: random.Random,
    sleep: Callable[[float], Any],
    tls_context: ssl.SSLContext | None = None,
) -> ThreadingHTTPServer:
    """Build (not start) the fake endpoint on addr:port. Port 0 picks a free port."""
    responses_dir = Path(responses_dir)
    routes, max_body = _load_routes(responses_dir)
    latency = _load_latency(responses_dir)
    return _Server((addr, port), routes, max_body, latency, rng, sleep, tls_context)


# ---------------------------------------------------------------- command line


def _serve(args: argparse.Namespace) -> None:
    domains = load_domains(args.domains)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)
    rng = random.Random(args.seed)
    servers = []
    # One listening socket per fake address (we must not bind 0.0.0.0, which would expose the
    # endpoint on the VM's network interface). They share one rng, so a seed covers them all.
    for address in sorted(set(domains.values())):
        srv = make_server(address, args.port, args.responses, rng, time.sleep, ctx)
        servers.append(srv)
        log.info("listening on %s:%d", address, args.port)
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in servers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fake AI endpoint for the dev VM (T11c).")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("list", "render-dnsmasq", "render-resolved", "serve"):
        p = sub.add_parser(name)
        p.add_argument("--domains", required=True, type=Path)
    serve = sub.choices["serve"]
    serve.add_argument("--responses", required=True, type=Path)
    serve.add_argument("--cert", required=True)
    serve.add_argument("--key", required=True)
    serve.add_argument("--port", type=int, default=443)
    serve.add_argument("--seed", type=int, default=None, help="default: a fresh random seed")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(name)s %(levelname)s %(message)s")
    if args.cmd == "serve":
        _serve(args)
        return 0
    domains = load_domains(args.domains)
    if args.cmd == "list":
        out = "".join(f"{d} {ip}\n" for d, ip in sorted(domains.items()))
    elif args.cmd == "render-dnsmasq":
        out = render_dnsmasq(domains)
    else:
        out = render_resolved_dropin(domains)
    sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
