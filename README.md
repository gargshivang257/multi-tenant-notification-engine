# High-Throughput Multi-Tenant Notification Engine

![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

A multi-tenant C++20 notification delivery engine engineered with mutex-protected work-stealing queues, `cv_mutex_`-synchronized worker wakeups, Redis-backed idempotency with `FailOpenLRU`/`FailClosed` policies, per-tenant noisy-neighbor rate limiting, per-(provider, channel) circuit breakers, a non-blocking delay scheduler, durable DLQ persistence (Redis Streams / `fsync()` JSONL), and live Prometheus telemetry. Verified across **42 tests across 10 suites** under ThreadSanitizer and AddressSanitizer+UBSan, and benchmarked at **331,725 msg/s** in-process steady-state and **2,294 msg/s** sustained end-to-end against real Redis (`127.0.0.1:6379`).

For lock ordering, wakeup invariants, 2-phase graceful shutdown, and crash-durability limits, see **[`docs/CONCURRENCY_AND_RELIABILITY.md`](docs/CONCURRENCY_AND_RELIABILITY.md)**.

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
    D --> H{Poison Pill / Expired?<br/>retry >= max or age >= max_age}
    H -->|Yes| DLQ[DLQ Manager<br/>DlqSanitizer + Redis Streams XADD / fsync JSONL]
    H -->|No| CB[Circuit Breaker<br/>Per Provider+Channel CLOSED / OPEN / HALF_OPEN]
    CB -->|OPEN| R[Non-Blocking Delay Heap<br/>delay_scheduler_ without counting retry]
    CB -->|CLOSED / HALF_OPEN| P[Provider Adapter<br/>Send]
    P -->|Transient Failure| R
    R -->|Due| F
    P -->|Delivered| CF[Confirm Idempotency<br/>SET key done EX 86400]
    DLQ --> CF
    G -.-> M[MetricsEngine & TelemetryServer<br/>Prometheus /metrics]
```

---

## Performance & Reliability Verification

All metrics below are directly measured on WSL2 Ubuntu (`12 × 3293.72 MHz` x86_64, `Release -O2`, live Redis `127.0.0.1:6379`) and verified with `TSan` and `ASan+UBSan`:

| Claim | Measured Evidence | Verification Artifact / Test |
| :--- | :--- | :--- |
| **Exact-once work-stealing** | **38,400** unique tasks across 1,200 iterations (`4P/4C`, capacity 4) + **1,000** pool tasks (`4P/4W`, capacity 4), **0** lost or duplicated, **0** TSan/ASan/UBSan errors | [`BoundedWorkQueueStressTest.ExactOnce4Producers4ConsumersAcross1200Iterations`](tests/test_work_queue.cpp), [`WorkerPoolWorkStealingTest.FourProducersFourWorkersExactOnceSmallCapacity`](tests/test_work_queue.cpp) |
| **No lost-wakeup race & sub-100 µs wakeup** | **77.8 µs** p50 idle single-worker wakeup (`p95=100.7 µs`, `p99=139.5 µs` across 600 samples in `Release -O2`) via `cv_mutex_`-guarded `pending_` | [`WorkerPoolWakeupLatencyTest.IdleSingleWorkerP50Under100Us`](tests/test_work_queue.cpp), [`docs/CONCURRENCY_AND_RELIABILITY.md`](docs/CONCURRENCY_AND_RELIABILITY.md) |
| **62s real-Redis E2E soak** | **142,347 / 142,347** delivered (`0` lost, `0` DLQ, `0` Redis fallbacks), **2,294.28 msg/s**, `p50=0.752 ms`, `p95=0.996 ms`, `p99=1.074 ms`, `p99.9=1.256 ms`, **8.56 MB** peak RSS (`VmHWM 8448 KB`) | `engine_loadtest --scenario soak --duration 62 --producers 2 --workers 6 --mean-latency-ms 0.5 --jitter-ms 0.25` ([`bench/load_test.cpp`](bench/load_test.cpp)) |
| **In-process engine throughput** | **331,725 msg/s** steady-state (`200k` delivered, `0` lost); **200,297 msg/s** chaos recovery (`200k` delivered, `0` DLQ, `0` lost) | `engine_loadtest --scenario all --messages 200000 --producers 4 --workers 4` ([`bench/load_test.cpp`](bench/load_test.cpp)) |
| **Noisy-neighbor fairness isolation** | **100.00%** acceptance (`600/600`) for steady Tenant B at **1.20×** unloaded baseline p99 (`3.367 ms` vs `2.806 ms`) while Tenant A floods at **10×** quota (`11.99%` accepted, `8,799` rate-limited) | `engine_loadtest --scenario fairness --duration 5` ([`bench/load_test.cpp`](bench/load_test.cpp)) |
| **Per-provider CB isolation & non-blocking retries** | Provider A outage defers Tenant A messages via `delay_heap_` without consuming `attempt_count` or degrading Provider B; recovers late with `0` DLQ; enforces `max_message_age` & 2-phase shutdown DLQ + confirm | [`Sprint3Test.ProviderAOutageDeferralRecoveryAndProviderBIsolation`](tests/test_sprint3.cpp), [`MaxMessageAgeExpiryRoutesToDlqBeforeMaxAttempts`](tests/test_sprint3.cpp), [`GracefulShutdownDeadLettersFutureDelayedItemsAndConfirmsDedup`](tests/test_sprint3.cpp) |
| **Crash, Redis chaos & replay resilience** | `fork()` + `SIGKILL` tests prove Redis Streams DLQ persistence, `fsync()` JSONL DLQ persistence, `reserve_ttl` retry recovery, 24h `done` bypass on `ReplayDlq`, and live Redis stop/restart reconnection (`redis_fallback_active` `0 → 1 → 0`) | [`IdempotencyTest.*`](tests/test_idempotency.cpp), [`DlqPersistenceTest.*`](tests/test_dlq_persistence.cpp) |
| **Multi-Instance Failover (Redis Streams)** | `RealRedis_MultiInstanceConsumerGroupFailover` (2 forked processes, `SIGKILL` mid-run, real Redis `127.0.0.1:6379`): **180 / 180** unique delivered, `final_xpending=0` in both runs — **TSan**: `14` reclaimed via `XAUTOCLAIM`, `0` duplicates; **ASan+UBSan**: `12` reclaimed, `1` duplicate delivery, `1` duplicate suppressed by Redis `"done"` state; plus `RealRedis_ConsumerGroupIdempotentCreationAndRestart` and `RealRedis_ConsumerGroupDeadLettersAfterRetriesAndXacks` (`3/3` `--gtest_repeat=3` passing under TSan and ASan+UBSan) | [`RedisConsumerGroupTest.*`](tests/test_redis_consumer_group.cpp), [`src/gateway/RedisStreamConsumer.hpp`](src/gateway/RedisStreamConsumer.hpp) |
| **Live telemetry accuracy** | Real enqueue-to-delivery Prometheus histogram (`notification_delivery_latency_seconds`), live `queue_depth` gauge, and jitter-configurable `MockProvider` | [`MetricsTest.*`](tests/test_metrics.cpp), [`src/gateway/MetricsEngine.hpp`](src/gateway/MetricsEngine.hpp) |
| **Sanitizer & full test coverage** | **42 / 42 tests across 10 suites** passing 100% under both **TSan** and **ASan+UBSan** (0 data races, 0 leaks, 0 UB) | [`tests/`](tests/) |

---

## Micro-Benchmarks (`engine_bench`, Release `-O2`)

| Benchmark | Measured Latency (`Time` / `CPU`) | Throughput | Source |
| :--- | :---: | :---: | :--- |
| **`BM_BuildDedupKey_WithClientKey`** | `42.2 ns` | `23.69M ops/s` | [`bench/bench_idempotency.cpp`](bench/bench_idempotency.cpp) |
| **`BM_FNV1a64_HexEncode`** | `171 ns` | `5.87M ops/s` | [`bench/bench_idempotency.cpp`](bench/bench_idempotency.cpp) |
| **`BM_SHA256_HexEncode`** | `760 ns` | `1.32M ops/s` | [`bench/bench_idempotency.cpp`](bench/bench_idempotency.cpp) |
| **`BM_BuildDedupKey_FallbackSha256`** | `739 ns` | `1.35M ops/s` | [`bench/bench_idempotency.cpp`](bench/bench_idempotency.cpp) |
| **`BM_TryInsert_Serialized` (`threads:1` / `threads:4`)** | `86.2 ns` / `172 ns` wall | `11.60M` / `1.72M ops/s` | [`bench/bench_idempotency.cpp`](bench/bench_idempotency.cpp) |
| **`BM_PushPopQueue` / `BM_PushPopQueue_Move`** | `269 ns` / `319 ns` | `3.71M` / `3.13M ops/s` | [`bench/bench_work_queue.cpp`](bench/bench_work_queue.cpp) |
| **`BM_StealContention` (`threads:4`)** | `184 ns` wall / `471 ns` CPU | `2.12M ops/s` | [`bench/bench_work_queue.cpp`](bench/bench_work_queue.cpp) |
| **`BM_RateLimiter_MultiTenant` (`1` / `4` / `8` threads)** | `92.1 ns` / `133 ns` / `152 ns` wall | — | [`bench/bench_rate_limiter.cpp`](bench/bench_rate_limiter.cpp) |
| **`BM_Pipeline_E2E`** | `1,334 ns` | — | [`bench/bench_pipeline_e2e.cpp`](bench/bench_pipeline_e2e.cpp) |

---

## Live Observability (Docker Compose + Prometheus + Grafana)

![Live Grafana Observability Dashboard](docs/grafana-dashboard.png)

Spin up the full stack (**Engine + Redis + Prometheus + Grafana**) with one command:

```bash
docker compose up --build
```

* **Grafana Dashboard:** `http://localhost:3000` (anonymous admin enabled; open **Dashboards → Notification Engine**)
* **Prometheus UI:** `http://localhost:9091` (scrapes `engine:9090/metrics` every 2s)

---

## Core Engineering Highlights

* **Mutex-Protected Work-Stealing Concurrency:** Per-worker mutex-guarded `BoundedWorkQueue` (`std::deque`) with `alignas(64)` cache-line padding, `std::optional<Task>` move extraction, work-stealing via `pop_back`, and `cv_mutex_`-synchronized `pending_` wakeup signaling ([`docs/CONCURRENCY_AND_RELIABILITY.md`](docs/CONCURRENCY_AND_RELIABILITY.md)).
* **Low-Overhead Hot Paths:** `thread_local` OpenSSL `EVP_MD_CTX` reuse, compile-time LUT hex encoding, `std::string_view` case-insensitive routing, fixed-point `int64_t` millitoken atomics, and `thread_local` log buffers.
* **Redis-Backed Idempotency:** Strict ingress ordering (`Backpressure check → Per-tenant rate limit → Reserve → Enqueue`) with `tenant:<idempotency_key>` (fallback `tenant:recipient:template_id:body_hash`), `SET <key> reserved NX EX <reserve_ttl>` on reserve, `DEL <key>` release on enqueue failure, `SET <key> done EX 86400` on terminal outcome (delivered or dead-lettered), startup validation (`reserve_ttl > max_message_age + max_attempt_timeout`), automatic hiredis reconnection with exponential backoff + jitter + periodic `PING` health checks, and explicit `FailClosed` vs `FailOpenLRU` failure policies (exposed via the `redis_fallback_active` Prometheus gauge).
* **Delivery & Idempotency Semantics:**
  * Duplicate retries still consume rate-limit tokens in this ingress order (`Backpressure → Rate Limit → Reserve → Enqueue`).
  * Duplicate suppression during an in-flight crash window is bounded by `reserve_ttl`.
  * Delivery is **at-least-once** across crashes (a crash after provider delivery but before `Confirm` leaves the key `reserved`, allowing a duplicate retry after `reserve_ttl` expires).
  * Under `FailOpenLRU`, the local LRU mirrors `Reserve` (`NX` + `reserve_ttl`), `Release`, and `Confirm` (`done` + 24h TTL), **but cannot deduplicate across multiple engine instances**.
  * When Redis recovers after a `FailOpenLRU` outage, **reservations held only in the local LRU are not migrated back to Redis**, so duplicate deliveries are possible across the switch.
* **Multi-Tenant Isolation:** Dedicated per-tenant `alignas(64)` token buckets (`std::shared_mutex` map) paired with a global system ceiling so a noisy tenant cannot starve others.
* **Fault Tolerance, Durable DLQ & Replay:** Per-(provider, channel) `CircuitBreaker` isolation with automatic `HALF_OPEN` recovery probes, poison-pill detection, non-blocking delayed retry min-heap + scheduler thread (workers never sleep; CB-open deferrals do not consume `attempt_count`; messages dead-letter on `attempt_count >= max_attempts` or `age >= max_message_age`), PII-sanitized `DlqManager` persisting to Redis Streams (`XADD`) or `fsync()`ed append-only JSONL fallback (`payload`, `tenant_id`, `idempotency_key`, `error`, `attempt_count`, `timestamp`), 80% queue-depth backpressure shedding, and strict 2-phase shutdown ordering (delay scheduler stops and drains first—pushing due items to workers and dead-lettering/confirming future delayed items to durable DLQ—before setting `stop_` and joining workers).
* **DLQ Replay (`--replay-dlq` / `WorkerPool::ReplayDlq`):** Reads persisted DLQ entries and injects them directly into worker queues—bypassing ingress deduplication so the 24h `done` key does not reject replays—while forwarding the original `idempotency_key`. **Replay semantics are at-least-once.**
* **Hardened Observability:** Prometheus `/metrics` endpoint exporting live `queue_depth` gauge, `notification_delivery_latency_seconds` histogram (`_bucket`, `_sum`, `_count`), `redis_fallback_active` gauge, per-tenant counters, circuit breaker state gauges, and DLQ counters over a `select()`-based non-blocking HTTP loop with 5s `SO_RCVTIMEO`/`SO_SNDTIMEO` socket timeouts.

---

## Build & Test

### Linux (Ubuntu / Debian)
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libssl-dev libhiredis-dev

# Configure & build
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --target engine_tests notification_engine engine_loadtest engine_bench --parallel

# Run unit & integration tests (42 tests across 10 suites)
ctest --test-dir build --output-on-failure

# Run 60s real-Redis soak test & noisy-neighbor fairness benchmark
./build/engine_loadtest --scenario soak --duration 62 --producers 2 --workers 6
./build/engine_loadtest --scenario fairness --duration 5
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

### Sanitizers
* **AddressSanitizer + UBSan (`-DENABLE_ASAN=ON -DENABLE_UBSAN=ON`):** Memory safety, leak detection (`detect_leaks=1`), and undefined-behavior checks (`42/42` passing).
* **ThreadSanitizer (`-DENABLE_TSAN=ON`):** Data-race and lock-order deadlock verification (`42/42` passing).
