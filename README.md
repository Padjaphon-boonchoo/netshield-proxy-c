# NetShield Proxy (`netshield-proxy-c`)

Event-driven **C11 HTTP & HTTPS `CONNECT` Local Proxy** with **O(1) Open-Addressing FNV-1a Domain/Tracker Blocker** (subdomain suffix matching) and **Live Bandwidth Telemetry** (`/stats`).

[![CI](https://github.com/Padjaphon-boonchoo/netshield-proxy-c/actions/workflows/ci.yml/badge.svg)](https://github.com/Padjaphon-boonchoo/netshield-proxy-c/actions/workflows/ci.yml)

## Architecture

- **`poll(2)` Event Loop (`src/proxy.c`)**: One event-loop thread owns all connection state, up to 64 concurrent client connections. All client/upstream sockets are non-blocking; each direction has its own pending buffer and is only read when the other side has drained it (`POLLOUT`-driven backpressure), so slow peers never cause dropped bytes. Half-closes are propagated in `CONNECT` tunnels.
- **Non-blocking DNS**: `getaddrinfo()` runs on a pool of 4 resolver threads. The event loop queues the lookup (connection state `RESOLVING`) and is woken through a pipe when the result is ready, so a slow lookup only delays its own connection. Jobs carry a slot index plus generation number instead of a pointer, so a client that disconnects (or times out) mid-lookup is cleaned up safely: a queued lookup is dropped and a late result is discarded.
- **Timeouts** (monotonic clock, enforced through the `poll()` timeout): the whole request header must arrive within 15 s (`--header-timeout`, else `408`, which stops slowloris clients); tunnels and connections with no traffic in either direction for 300 s are closed (`--idle-timeout`); DNS and each upstream connect attempt get 10 s (`504` on timeout, `502` on failure). `0` disables the header or idle timeout.
- **HTTPS `CONNECT` Tunnels**: Opaque bidirectional relay after `200 Connection Established`; bytes the client sends right after the `CONNECT` header are forwarded, not lost.
- **Plain HTTP Forwarding**: One request per connection. The request line is rewritten to origin form, `Connection`/`Proxy-Connection`/`Keep-Alive` headers are replaced by `Connection: close`, only the declared request body (`Content-Length`, or until close for `Transfer-Encoding`) is forwarded, and the client connection is closed after the response. A keep-alive client therefore cannot send a second request on the same connection that skips the blocklist.
- **O(1) Open-Addressing Blocklist (`src/blocklist.c`)**: FNV-1a hash table with parent-label subdomain checks (`stats.g.doubleclick.net` matches `doubleclick.net`). Hostnames and bracketed IPv6 literals (`[::1]:8080`) are parsed strictly; malformed or overlong requests get `400`/`431` instead of being truncated.
- **Live Telemetry Endpoint**: Query `http://netshield.local/stats` through the proxy for JSON counters: `allowed_requests`, `blocked_requests`, and per-domain `blocked_hits` / `allowed_bytes`. Per-domain tracking is capped at 4096 distinct hosts (new hosts beyond that are not tracked); if the list does not fit in the response it is cut short and marked `"truncated":true`.

## Limitations

- A lookup that is already running cannot be interrupted (`getaddrinfo()` has no cancel): the client gets its `504` after 10 s, but the resolver thread stays busy until the lookup returns, and more than 4 simultaneous slow lookups queue behind each other. Shutdown waits for running lookups to finish.
- Listens on `127.0.0.1` only; no authentication, no TLS interception, no HTTP response parsing or caching.
- Plain-HTTP blocking is by request host; HTTPS blocking is by `CONNECT` host (no SNI inspection).

## Build & Test (ASan + UBSan)

```zsh
make
make test
```

## Usage

```zsh
./build/netshield --port 8888 --blocklist data/trackers.txt
./build/netshield --idle-timeout 60 --header-timeout 10   # seconds; 0 disables
curl -x http://127.0.0.1:8888 http://netshield.local/stats
```
