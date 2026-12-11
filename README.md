# NetShield Proxy (`netshield-proxy-c`)

Event-driven **C11 HTTP & HTTPS `CONNECT` Local Proxy** with **O(1) Open-Addressing FNV-1a Domain/Tracker Blocker** (subdomain suffix matching) and **Live Bandwidth Telemetry** (`/stats`).

[![CI](https://github.com/Padjaphon-boonchoo/netshield-proxy-c/actions/workflows/ci.yml/badge.svg)](https://github.com/Padjaphon-boonchoo/netshield-proxy-c/actions/workflows/ci.yml)

## Architecture

- **Non-Blocking `poll(2)` Event Multiplexer (`src/proxy.c`)**: Handles concurrent client requests, HTTP header parsing, HTTPS `CONNECT` bidirectional tunnels, and `403 Forbidden` instant rejections.
- **O(1) Open-Addressing Blocklist (`src/blocklist.c`)**: FNV-1a hash table with parent-label subdomain checks (`stats.g.doubleclick.net` matches `doubleclick.net`) and per-domain byte accounting.
- **Live Telemetry Endpoint**: Query `http://netshield.local/stats` through the proxy to inspect JSON counters (`allowed_requests`, `blocked_requests`, and per-domain `allowed_bytes`).

## Build & Test (ASan + UBSan)

```zsh
make
make test
```

## Usage

```zsh
./build/netshield --port 8888 --blocklist data/trackers.txt
curl -x http://127.0.0.1:8888 http://netshield.local/stats
```
