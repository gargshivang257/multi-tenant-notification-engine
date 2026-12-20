cmake_minimum_required(VERSION 3.20)
project(MultiTenantNotificationEngine
    DESCRIPTION "High-Throughput Multi-Tenant Notification Engine"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(ENABLE_ASAN "Enable AddressSanitizer" OFF)
option(ENABLE_TSAN "Enable ThreadSanitizer" OFF)
option(ENABLE_UBSAN "Enable UndefinedBehaviorSanitizer" OFF)

if(MSVC)
    add_compile_options(/W4 $<$<NOT:$<CONFIG:Debug>>:/O2>)
    if(ENABLE_ASAN)
        add_compile_options(/fsanitize=address)
    endif()
    if(ENABLE_TSAN)
        message(WARNING "ThreadSanitizer (TSan) is not supported on MSVC.")
    endif()
    if(ENABLE_UBSAN)
        message(WARNING "UndefinedBehaviorSanitizer (UBSan) is not supported on MSVC.")
    endif()
elseif(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Wall -Wextra -Wpedantic -O2)
    if(ENABLE_ASAN)
        add_compile_options(-fsanitize=address -fno-omit-frame-pointer)
        add_link_options(-fsanitize=address)
    endif()
    if(ENABLE_TSAN)
        add_compile_options(-fsanitize=thread -fno-omit-frame-pointer)
        add_link_options(-fsanitize=thread)
    endif()
    if(ENABLE_UBSAN)
        add_compile_options(-fsanitize=undefined -fno-omit-frame-pointer)
        add_link_options(-fsanitize=undefined)
    endif()
endif()

# Find packages provided via vcpkg registry mapping
find_package(Threads REQUIRED)
find_package(OpenSSL 3.0 REQUIRED)
find_package(hiredis CONFIG QUIET)
if(NOT hiredis_FOUND)
    find_path(HIREDIS_INCLUDE_DIR hiredis/hiredis.h REQUIRED)
    find_library(HIREDIS_LIBRARY hiredis REQUIRED)
    add_library(hiredis::hiredis UNKNOWN IMPORTED)
    set_target_properties(hiredis::hiredis PROPERTIES
        IMPORTED_LOCATION "${HIREDIS_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${HIREDIS_INCLUDE_DIR}"
    )
endif()

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/src)

# Define the static engine core compilation library target
add_library(gateway_lib STATIC
    src/gateway/IdempotencyEngine.cpp
    src/gateway/NotificationGateway.cpp
    src/gateway/RedisStreamConsumer.cpp
    src/gateway/ShardedRateLimiter.cpp
    src/worker/WorkerPool.cpp
    src/worker/DlqCrypto.cpp
    src/worker/DlqRecord.cpp
    src/worker/DlqKeyLoader.cpp
    src/worker/DlqManager.cpp
    src/providers/MockProvider.cpp
    src/providers/CircuitBreaker.cpp
    src/gateway/MetricsEngine.cpp
)
target_link_libraries(gateway_lib PUBLIC
    OpenSSL::Crypto
    Threads::Threads
    hiredis::hiredis
)

# Define the runnable application compilation target
add_executable(notification_engine
    src/main.cpp
)
target_link_libraries(notification_engine PRIVATE
    gateway_lib
)

# --- Unit Tests (Google Test) ---
include(CTest)
include(FetchContent)

find_package(GTest CONFIG QUIET)
if(NOT GTest_FOUND)
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    FetchContent_Declare(
        googletest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG v1.14.0
    )
    FetchContent_MakeAvailable(googletest)
endif()

add_executable(engine_tests
    tests/test_work_queue.cpp
    tests/test_metrics.cpp
    tests/test_idempotency.cpp
    tests/test_dlq_crypto.cpp
    tests/test_dlq_record.cpp
    tests/test_dlq_config.cpp
    tests/test_dlq_write_path.cpp
    tests/test_dlq_persistence.cpp
    tests/test_sprint3.cpp
    tests/test_sprint4.cpp
    tests/test_redis_consumer_group.cpp
)
target_link_libraries(engine_tests PRIVATE
    gateway_lib
    GTest::gtest_main
)
include(GoogleTest)
gtest_discover_tests(engine_tests)

# --- Baseline Benchmarks (Google Benchmark) ---
find_package(benchmark CONFIG QUIET)
if(NOT benchmark_FOUND)
    set(BENCHMARK_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
    set(BENCHMARK_ENABLE_GTEST_TESTS OFF CACHE BOOL "" FORCE)
    set(BENCHMARK_ENABLE_WERROR OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        googlebenchmark
        GIT_REPOSITORY https://github.com/google/benchmark.git
        GIT_TAG v1.8.4
    )
    FetchContent_MakeAvailable(googlebenchmark)
endif()


add_executable(engine_bench
    bench/bench_work_queue.cpp
    bench/bench_rate_limiter.cpp
    bench/bench_idempotency.cpp
    bench/bench_routing.cpp
    bench/bench_worker.cpp
    bench/bench_pipeline_e2e.cpp
)
target_link_libraries(engine_bench PRIVATE
    gateway_lib
    benchmark::benchmark_main
)

# --- Standalone Load & Tail-Latency Benchmark ---
add_executable(engine_loadtest
    bench/load_test.cpp
)
target_link_libraries(engine_loadtest PRIVATE
    gateway_lib
)