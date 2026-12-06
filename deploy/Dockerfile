# syntax=docker/dockerfile:1
#
# qstate lab image: `qstate-node` (coordinator / node / lab roles), the `qstate` CLI and the
# `qstate-eval` harness (started by POST /api/v1/sim/run and /api/v1/bench/run), with the NIST ACVP
# vectors and the ready-made scenarios. Reports go to /var/lib/qstate/reports (QSTATE_REPORTS_DIR).
# Experimental research software. Not audited. Not production-certified.
#
# Build context is the repository root (see deploy/docker-compose.yml):
#   docker build -f deploy/Dockerfile --build-arg CARGO_BUILD_JOBS=4 -t qstate-lab:local .
# Pin the toolchain with --build-arg RUST_VERSION=1.100 (default: the latest stable 1.x image).

ARG RUST_VERSION=1

FROM rust:${RUST_VERSION}-bookworm AS builder
ARG CARGO_BUILD_JOBS=4
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS} \
    CARGO_TARGET_DIR=/build/target \
    CARGO_TERM_COLOR=never \
    CARGO_INCREMENTAL=0
WORKDIR /src
COPY . .
# Cache mounts keep the registry and target directory between builds; the binaries are copied out
# of the cached target directory in the same step.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --locked -p qstate-node -p qstate-cli -p qstate-eval \
 && install -D -m 0755 /build/target/release/qstate-node /out/qstate-node \
 && install -D -m 0755 /build/target/release/qstate /out/qstate \
 && install -D -m 0755 /build/target/release/qstate-eval /out/qstate-eval

FROM debian:bookworm-slim
# No packages are needed at run time: health checks use `qstate-node probe`.
RUN useradd --system --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin qstate
COPY --from=builder /out/ /usr/local/bin/
# Public NIST ACVP vectors (primitive-conformance check) and the ready-made scenarios.
COPY --from=builder /src/tests/vectors /usr/local/share/qstate/vectors
COPY --from=builder /src/scenarios /usr/local/share/qstate/scenarios
RUN mkdir -p /var/lib/qstate/reports && chown -R qstate:qstate /var/lib/qstate
WORKDIR /var/lib/qstate
USER qstate:qstate
ENV QSTATE_PUBLIC_ADDR=0.0.0.0:8080 \
    QSTATE_INTERNAL_ADDR=0.0.0.0:9000 \
    QSTATE_LISTEN_ADDR=0.0.0.0:9000 \
    QSTATE_REPORTS_DIR=/var/lib/qstate/reports \
    QSTATE_EVAL_BIN=/usr/local/bin/qstate-eval \
    QSTATE_ACVP_DIR=/usr/local/share/qstate/vectors
# 8080: public API (coordinator). 9000: internal API (coordinator and nodes; never publish it).
EXPOSE 8080 9000
ENTRYPOINT ["qstate-node"]
CMD ["coordinator"]
