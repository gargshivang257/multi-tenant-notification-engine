# Concurrency Architecture & Reliability Semantics

This document specifies the synchronization invariants, shutdown ordering, and durability boundaries of the **High-Throughput Multi-Tenant Notification Engine**.

---

## 1. Lock Hierarchy & Ordering Rules

Every mutex in the hot and background paths obeys a strict non-overlapping hierarchy—no thread ever nests a lower-level lock while holding a higher-level lock in the opposite order:

1. **Per-Worker Queue Locks (`BoundedWorkQueue<NotificationPayload>::mutex_`)**:
   - Each worker owns an `alignas(64)` cache-line-isolated `BoundedWorkQueue` backed by `std::deque<NotificationPayload>` and its own `std::mutex mutex_`.
   - Producers (`TryPush`), owners (`TryPop`), and stealers (`TrySteal`, `TryStealIf`) hold **at most one queue `mutex_` at a time** and move tasks out under the lock before returning `std::optional<NotificationPayload>`.
   - **Critical rule:** Never hold any `BoundedWorkQueue::mutex_` while acquiring `WorkerPool::cv_mutex_`.

2. **Wakeup Coordination Lock (`WorkerPool::cv_mutex_`)**:
   - Guards plain non-atomic `size_t pending_` and `bool stop_` paired with `std::condition_variable cv_`.
   - Producers lock `cv_mutex_` only **after** `TryPush` succeeds and `BoundedWorkQueue::mutex_` is released; they increment `++pending_`, unlock `cv_mutex_`, and call `cv_.notify_one()`.

3. **Delay Scheduler Lock (`WorkerPool::delay_mutex_`)**:
   - Guards the `std::priority_queue<DelayedItem, ...>` min-heap (`delay_heap_`) and `bool delay_stop_` paired with `std::condition_variable delay_cv_`.
   - `ScheduleDelayed()` locks `delay_mutex_`, pushes the `DelayedItem`, evaluates `is_new_earliest` before releasing `delay_mutex_`, and calls `delay_cv_.notify_one()` **after** releasing `delay_mutex_`.
   - `DelaySchedulerLoop()` waits on `delay_cv_.wait_until(lk, next_due, ...)`, drains due items into a local vector under `delay_mutex_`, **releases `delay_mutex_`**, and then re-enqueues via `PushToAnyQueueAndNotify()`. Thus `delay_mutex_` is never held while acquiring `BoundedWorkQueue::mutex_` or `cv_mutex_`.

4. **Leaf Sharded & Registry Locks (`std::shared_mutex` & CAS Atomics)**:
   - `ShardedRateLimiter::map_mutex_`, `CircuitBreakerRegistry::mutex_`, `WorkerPool::providers_mutex_`, and `MetricsEngine` maps (`tenant_mutex_`, `cb_mutex_`, `dlq_mutex_`) are leaf `std::shared_mutex` maps (shared read lock on steady-state lookups; unique lock only on lazy creation).
   - `ShardedRateLimiter::LimiterBucket` updates `millitokens` and `last_refill_time` via atomic CAS loops.
   - `RedisConnectionPool` acquires pooled hiredis slots via atomic `std::atomic<bool> in_use` CAS (`ScopedRedisSlot`), isolating reconnection/`PING` state under `health_mutex_`/`health_cv_`.

---

## 2. Wakeup Invariant (No Lost-Wakeup Race)

Checking queue emptiness via relaxed/separate atomics before calling `condition_variable::wait()` introduces a classic lost-wakeup race if a producer pushes and notifies between the empty check and entering `wait()`.

To eliminate this race:
- `pending_` (`size_t`, not `std::atomic`) and `stop_` (`bool`) are read and mutated **exclusively under `cv_mutex_`**.
- **Producer path:** `if (local_queues_[target]->TryPush(std::move(payload)))` (acquires/releases queue mutex) $\rightarrow$ lock `cv_mutex_` $\rightarrow$ `++pending_` $\rightarrow$ unlock `cv_mutex_` $\rightarrow$ `cv_.notify_one()`.
- **Worker path:**
  1. Lock `cv_mutex_` with `std::unique_lock<std::mutex> lk(cv_mutex_)`.
  2. `cv_.wait(lk, [&]() { return stop_ || pending_ > 0; });`
  3. If `stop_ || pending_ == 0`, return immediately.
  4. Decrement `--pending_` **before unlocking `lk`**—transferring ownership of exactly one queued item to this worker—then unlock `lk`.
  5. Scan own queue (`TryPop`) then victim queues (`TrySteal` via `pop_back`) with `std::this_thread::yield()` until one item is claimed (or `stop_` is observed under `cv_mutex_`).

Because every pushed item increments `pending_` under the same mutex checked by `cv_.wait()`, a worker cannot sleep while `pending_ > 0`, and any waking worker with a decremented `pending_` is guaranteed a corresponding item already exists in `local_queues_` (unless `DrainRemainingToDlq()` executes after workers have joined).

---

## 3. Graceful Shutdown Sequence (2-Phase Teardown)

Delayed retries sitting in `delay_heap_` are **not** counted in `pending_`. Stopping worker threads before draining the delay heap would strand scheduled retries or re-enqueue into stopped queues. `WorkerPool::GracefulShutdown(drain_timeout)` sets `accepting_ = false`, waits up to `drain_timeout` for `AllLocalQueuesEmpty() && in_flight_count_ == 0 && DelayHeapEmpty()`, and then executes `Stop()` followed by `DrainRemainingToDlq()` in strict order:

1. **Phase 1 — Stop & Drain Delay Scheduler (`StopAndDrainDelayScheduler()`)**:
   - Acquire `delay_mutex_`, set `delay_stop_ = true`, release, call `delay_cv_.notify_one()`, and join `delay_scheduler_`.
   - Drain `delay_heap_`: items with `due_time <= now` are pushed into worker queues via `PushToAnyQueueAndNotify()` (or routed to DLQ if unqueueable); future items (`due_time > now`) are immediately routed to durable DLQ and confirmed terminal via `DeadLetterAndConfirm()`.
   - Any in-flight worker calling `ScheduleDelayed()` after `delay_stop_ == true` immediately executes `DeadLetterAndConfirm()` so no item can be stranded.
2. **Phase 2 — Stop Workers & Drain Remaining Queues**:
   - Acquire `cv_mutex_`, set `stop_ = true`, release, call `cv_.notify_all()`, and join all worker `std::jthread`s (`workers_.clear()`).
   - Call `DrainRemainingToDlq()` to pop any unconsumed payloads from `local_queues_`, decrement `total_queue_depth_` and `MetricsEngine::queue_depth`, reconcile `pending_` under `cv_mutex_`, and call `DeadLetterAndConfirm()`.

---

## 4. Durability & Failure-Mode Limits

| Aspect | Verified Behavior & Explicit Boundary |
| :--- | :--- |
| **Delivery Guarantee** | **At-least-once** across process crashes. `ValidateGatewayConfig` enforces `reserve_ttl > max_message_age + max_attempt_timeout` so healthy in-flight messages cannot expire their Redis lock. However, a `SIGKILL` after downstream `Send()` succeeds but before `Confirm()` (`SET <key> done EX 86400`) leaves the key `reserved`, permitting a duplicate retry once `reserve_ttl` expires. |
| **Ingress Ordering** | Strictly `Backpressure → Rate Limit → Reserve → Enqueue`. Requests rejected with `429` never issue Redis commands, which means duplicate retries still consume per-tenant rate-limit tokens. Enqueue failures immediately `DEL <key>` (`Release`) so retries are unblocked. |
| **`FailOpenLRU` Scope** | Mirrors Redis `Reserve` (`NX` + `reserve_ttl`), `Release`, and `Confirm` (`done` + 24h TTL) in memory while `redis_fallback_active == 1`. **Single-instance only:** cannot deduplicate across multiple engine processes. |
| **Redis Recovery Gap** | When Redis reconnects after `FailOpenLRU` degradation, **reservations held only in the local LRU are not migrated back to Redis**, so duplicate deliveries are possible across the transition boundary. |
| **Durable DLQ & Replay** | `DlqManager` writes PII-sanitized JSON (`payload`, `tenant_id`, `idempotency_key`, `error`, `attempt_count`, `timestamp`) to Redis Streams (`XADD`) or an `fsync()`ed append-only JSONL fallback. `WorkerPool::ReplayDlq()` injects entries directly into worker queues—bypassing ingress dedup so 24h `done` keys do not block recovery—while forwarding `idempotency_key`. **Replay semantics are at-least-once.** |

---

## 5. Multi-Instance Consumer Group & Failover

`RedisStreamConsumer` is a standalone Redis Streams consumer-group driver (exercised by `tests/test_redis_consumer_group.cpp`, and not wired as the default `src/main.cpp` entrypoint unless explicitly integrated) built over `RedisConnectionPool` / `ScopedRedisSlot`:

- **Redis Streams Protocol:**
  - `EnsureConsumerGroup()` executes `XGROUP CREATE <stream> <group> <start_id> MKSTREAM` (default `$`, with `"0"` supported for pre-populated test streams) and handles `BUSYGROUP` idempotently.
  - `ReaderLoop()` issues `XREADGROUP GROUP <group> <consumer> COUNT <n> BLOCK <ms> STREAMS <stream> >` while respecting `WorkerPool::IsBackpressured()` and `max_in_flight`, plus periodic `XAUTOCLAIM <stream> <group> <consumer> <min_idle_ms> <cursor> COUNT <n>` (starting from `0-0`) driven by `min_idle_ms` / `reclaim_interval`.
  - Consumed entries flow through `NotificationGateway::Submit()`, `IdempotencyEngine`, `WorkerPool`, and `DlqManager`. `XACK` is invoked **only** after a terminal outcome: delivery confirmed (`ConfirmTerminal()`), durable DLQ persistence (`DlqManager::RouteToDeadLetterDetailed()` returning `REDIS_STREAM` or `JSONL_FILE`), or `IdempotencyEngine::GetDedupState()` returning `DedupState::DONE` for an already-confirmed key.
- **Graceful Shutdown Integration:**
  - `RedisStreamConsumer::GracefulShutdown(drain_timeout)` calls `StopReader()` to halt new `XREADGROUP` / `XAUTOCLAIM` reads and join the reader thread **before** running the 2-phase `WorkerPool::GracefulShutdown(drain_timeout)` drain.
  - Stream-backed entries carry `leave_pending_on_shutdown = true`; if shutdown aborts unfinished queued/delayed entries (`AbandonOrDeadLetterOnShutdown()`) or DLQ falls back to `MEMORY_ONLY`, `IdempotencyEngine::ReleaseIfReserved()` clears `"reserved"` and the entry remains unacked in the PEL for peer reclaim.
- **Explicit Concurrency & Crash Limits:**
  - Delivery across `SIGKILL` crashes or pauses exceeding `min_idle_ms` is **at-least-once**.
  - Within a single live instance, `AckContext::ActiveEntryToken` tracks in-flight `entry_id`s so `XAUTOCLAIM` does not self-reclaim or double-enqueue entries already active in that instance's `WorkerPool`.
  - Cross-instance duplicate suppression depends on Redis `"done"` state (`SET <key> done EX <confirm_ttl>`). `IdempotencyEngine::ReleaseIfReserved()` atomically clears `"reserved"` via Lua without an owner fencing token, so a stalled consumer paused past `min_idle_ms` before `Confirm()` can overlap with a reclaiming peer and produce a duplicate delivery.
