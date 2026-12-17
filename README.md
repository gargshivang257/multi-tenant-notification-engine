# High-Throughput Multi-Tenant Notification Engine

![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

A high-throughput, fault-tolerant C++20 notification delivery engine built for multi-tenant workloads. Engineered with concurrent work-stealing deques, thread-local hot-path optimizations, Redis-backed idempotency with local LRU fallback, per-tenant noisy-neighbor isolation, circuit breakers, and a one-command Prometheus + Grafana observability stack—tested under ASan, TSan, and UBSan and benchmarked up to **1.32M msg/s** in local load tests.

---

## Architecture

```mermaid
flowchart LR
    A[Incoming Notification] --> E{Queue Depth < 80%?}
    E -->|No| X3[Backpressure Shedding<br/>backpressure_drops_total]
    E -->|Yes| B[Per-Tenant Rate Limiter<br/>alignas64 Token Buckets + Global Ceiling]
    B -->|Throttled| X1[Drop / 429]
    B -->|Allowed| C[Idempotency Reserve<br/>SET key reserved NX EX reserve_ttl]
    C -->|Duplicate| X2[Deduplicated / 409]
    C -->|Unique| F[Enqueue to BoundedWorkQueue<br/>Release DEL key on failure]
    F --> G[Worker Pool]
    G --> D[Routing Agent<br/>string_view Inspection]
    D --> H{Poison Pill?<br/>retry_count >= max}
    H -->|Yes| DLQ[DLQ Manager<br/>DlqSanitizer + Redis Streams XADD / fsync JSONL]
    H -->|No| CB[Circuit Breaker<br/>CLOSED / OPEN / HALF_OPEN]
    CB -->|OPEN| DLQ
    CB -->|CLOSED / HALF_OPEN| P[Provider Adapter<br/>Send]
    P -->|Transient Failure| R[Non-Blocking Retry Scheduler<br/>Exponential Jittered Backoff]
    R --> F
    P -->|Delivered| CF[Confirm Idempotency<br/>SET key done EX 86400]
    P -->|Retries Exhausted| DLQ
    DLQ --> CF
    G -.-> M[MetricsEngine & TelemetryServer<br/>Prometheus /metrics]
```

---

## Live Observability (Docker Compose + Prometheus + Grafana)

![Live Grafana Observability Dashboard](docs/grafana-dashboard.png)

Spin up the full stack (**Engine load generator + Redis + Prometheus + auto-provisioned 6-panel Grafana dashboard**) with one command:

```bash
docker compose up --build
```

* **Grafana Dashboard:** `http://localhost:3000` (anonymous admin enabled; open **Dashboards → Notification Engine**)
* **Prometheus UI:** `http://localhost:9091` (scrapes `engine:9090/metrics` every 2s)

---

## Sustained Load Test & Tail Latency (`engine_loadtest`)

Measured across **600,000 notifications** (4 producers, 4 workers, Release build) with end-to-end message accounting (`submitted == delivered + dlq_routed + rate_limited + deduplicated + backpressure_dropped`):

| Scenario | Messages | Throughput (msg/s) | p50 (µs) | p95 (µs) | p99 (µs) | p99.9 (µs) | Delivered | Rate-Limited | DLQ | Lost |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1. Steady-State** | 200,000 | **1,324,030** | 868.4 | 14,707.0 | 22,740.2 | 26,186.8 | 200,000 | 0 | 0 | **0** |
| **2. Noisy-Neighbor** | 200,000 | **1,110,015** | 2,296.6 | 5,418.7 | 18,150.1 | 19,693.5 | 40,519 | 159,481 | 0 | **0** |
| **3. Chaos / Fault** | 200,000 | **652,062** | 1.6 | 16,789.3 | 22,243.8 | 22,575.3 | 126,734 | 0 | 73,266 | **0** |

* **Noisy-Neighbor Isolation:** `tenant_noisy` throttled to `0.32%` acceptance (`519 / 160,000`) while `tenant_good` maintained **`100.00%` acceptance (`40,000 / 40,000`)** at `18.18 ms` p99.
* **Chaos Recovery:** Verified full circuit breaker lifecycle (`CLOSED → OPEN → HALF_OPEN → CLOSED`) with exponential jittered retries and `73,266` sanitized payloads safely routed to DLQ.

---

## Micro-Benchmarks (Before vs. After Optimization)

Measured with **Google Benchmark** (`Release` build, 5 repetitions, median latency reported) on a 12-core x86_64 host with local Redis (`127.0.0.1:6379`). Raw exports are committed in [`before.json`](before.json) and [`after.json`](after.json).

| Benchmark | Before (`before.json`) | After (`after.json`) | Speedup | Latency Reduction |
| :--- | :---: | :---: | :---: | :---: |
| **`BM_Pipeline_E2E`** | 11,182 ns | **769 ns** | **14.5×** | -93.1% |
| **`BM_SHA256_HexEncode`** | 10,270 ns | **469 ns** | **21.9×** | -95.4% |
| **`BM_TryInsert_Serialized` (4 Threads)** | 176 ns | **19.3 ns** | **9.1×** | -89.0% |
| **`BM_TryInsert_Serialized` (1 Thread)** | 179 ns | **50.1 ns** | **3.6×** | -72.0% |
| **`BM_RoutingAgent`** | 270 ns | **112 ns** | **2.4×** | -58.5% |
| **`BM_LogStringstream`** | 1,270 ns | **872 ns** | **1.5×** | -31.3% |
| **`BM_RateLimiter_MultiTenant` (8 Threads)** | 15.7 ns | **12.1 ns** | **1.3×** | -22.9% |
| **`BM_StealContention` (4 Threads)** | 29.0 ns | **24.0 ns** | **1.2×** | -17.2% |
| **`BM_PushPopModulo`** | 114 ns | **105 ns** | **1.1×** | -7.9% |

---

## Core Engineering Highlights

* **Cache-Friendly Concurrency:** Per-worker mutex-guarded `BoundedWorkQueue` (`std::deque`) with `alignas(64)` cache-line padding and work-stealing via `pop_back`.
* **Low-Overhead Hot Paths:** `thread_local` OpenSSL `EVP_MD_CTX` reuse, compile-time LUT hex encoding, `std::string_view` case-insensitive routing, fixed-point `int64_t` millitoken atomics, and `thread_local` log buffers.
* **Redis-Backed Idempotency:** Strict ingress ordering (`Backpressure check → Per-tenant rate limit → Reserve → Enqueue`) with `tenant:<idempotency_key>` (fallback `tenant:recipient:template_id:body_hash`), `SET <key> reserved NX EX <reserve_ttl>` on reserve, `DEL <key>` release on enqueue failure, `SET <key> done EX 86400` on terminal outcome (delivered or dead-lettered), startup validation (`reserve_ttl > max_message_age + max_attempt_timeout`), automatic hiredis reconnection with exponential backoff + jitter + periodic `PING` health checks, and explicit `FailClosed` vs `FailOpenLRU` failure policies (exposed via the `redis_fallback_active` Prometheus gauge).
* **Delivery & Idempotency Semantics:**
  * Duplicate retries still consume rate-limit tokens in this ingress order (`Backpressure → Rate Limit → Reserve → Enqueue`).
  * Duplicate suppression during an in-flight crash window is bounded by `reserve_ttl`.
  * Delivery is **at-least-once** across crashes (a crash after provider delivery but before `Confirm` leaves the key `reserved`, allowing a duplicate retry after `reserve_ttl` expires).
  * Under `FailOpenLRU`, the local LRU mirrors `Reserve` (`NX` + `reserve_ttl`), `Release` (delete), and `Confirm` (`done` + 24h TTL), **but cannot deduplicate across multiple engine instances**.
  * When Redis recovers after a `FailOpenLRU` outage, **reservations held only in the local LRU are not migrated back to Redis**, so duplicate deliveries are possible across the switch.
* **Multi-Tenant Isolation:** Dedicated per-tenant `alignas(64)` token buckets (`std::shared_mutex` map) paired with a global system ceiling so a noisy tenant cannot starve others.
* **Fault Tolerance, Durable DLQ & Replay:** Per-(provider, channel) `CircuitBreaker` isolation with automatic `HALF_OPEN` recovery probes, poison-pill detection, non-blocking delayed retry min-heap + scheduler thread (workers never sleep; CB-open deferrals do not consume `attempt_count`; messages dead-letter on `attempt_count >= max_attempts` or `age >= max_message_age`), PII-sanitized `DlqManager` persisting to Redis Streams (`XADD`) or `fsync()`ed append-only JSONL fallback (`payload`, `tenant_id`, `idempotency_key`, `error`, `attempt_count`, `timestamp`), 80% queue-depth backpressure shedding, and strict shutdown ordering (delay scheduler stops and drains first—pushing due items to workers and dead-lettering/confirming future delayed items to durable DLQ—before setting `stop_` and joining workers).
* **DLQ Replay (`--replay-dlq` / `WorkerPool::ReplayDlq`):** Reads persisted DLQ entries and injects them directly into worker queues—bypassing ingress deduplication so the 24h `done` key does not reject replays—while forwarding the original `idempotency_key`. **Replay semantics are at-least-once.**
* **Hardened Observability:** Prometheus `/metrics` endpoint with `select()`-based non-blocking accept loops, 5s `SO_RCVTIMEO`/`SO_SNDTIMEO` socket timeouts, and strict path validation.

---

## Build & Test

### Linux (Ubuntu / Debian)
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libssl-dev libhiredis-dev

# Configure & build
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --target engine_tests notification_engine engine_loadtest --parallel

# Run unit & stress tests
ctest --test-dir build --output-on-failure

# Run sustained load & tail-latency benchmark
./build/engine_loadtest --scenario all --messages 200000 --producers 4 --workers 4
```

### Windows (MSVC + vcpkg)
```cmd
cmake -B build ^
  -DOPENSSL_ROOT_DIR="C:/Program Files/OpenSSL-Win64" ^
  -DCMAKE_TOOLCHAIN_FILE="<path-to-vcpkg>/scripts/buildsystems/vcpkg.cmake"

cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
.\build\Release\engine_loadtest.exe
```

### Reproducing Micro-Benchmarks
```bash
./build/Release/engine_bench \
  --benchmark_out=after.json \
  --benchmark_out_format=json \
  --benchmark_repetitions=5 \
  --benchmark_report_aggregates_only=true
```

---

## Continuous Integration & Sanitizers

Every push to `main` runs a 5-job GitHub Actions matrix on `ubuntu-latest` with a live `redis:7` service container:
* **Build & Test:** `Release` and `Debug` builds (Google Test suite).
* **AddressSanitizer (`-DENABLE_ASAN=ON`):** Memory safety & leak detection (`detect_leaks=1`).
* **ThreadSanitizer (`-DENABLE_TSAN=ON`):** Data-race and deadlock verification on work-stealing deques and worker pools.
* **UndefinedBehaviorSanitizer (`-DENABLE_UBSAN=ON`):** Strict UB verification.