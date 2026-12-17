# ==============================================================================
# Stage 1: Builder (Ubuntu 24.04 + CMake/Ninja + Release build)
# ==============================================================================
FROM ubuntu:24.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    cmake \
    libhiredis-dev \
    libssl-dev \
    ninja-build \
    git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt ./
COPY src/ ./src/
COPY tests/ ./tests/
COPY bench/ ./bench/

RUN cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
    && cmake --build build --target notification_engine engine_loadtest --parallel

# ==============================================================================
# Stage 2: Runtime (Minimal Ubuntu 24.04 with runtime shared libraries only)
# ==============================================================================
FROM ubuntu:24.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    libhiredis1.1.0 \
    libssl3t64 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /src/build/notification_engine /app/notification_engine
COPY --from=builder /src/build/engine_loadtest /app/engine_loadtest

EXPOSE 9090

CMD ["/app/engine_loadtest", "--scenario", "all", "--duration", "300", "--metrics-port", "9090"]
