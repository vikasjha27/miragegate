# syntax=docker/dockerfile:1
# MirageGate core engine — multi-stage build, zero CGO (AGENTS.md §1).
#
# The build stage runs NATIVELY on the builder's architecture ($BUILDPLATFORM)
# and cross-compiles for $TARGETARCH, so linux/arm64 release images build
# without QEMU emulation. The distroless runtime stage is multi-arch.

# ── build stage ──────────────────────────────────────────────────────────
FROM --platform=$BUILDPLATFORM golang:1.23-alpine AS build

ARG TARGETARCH
WORKDIR /src

# Dependency layer first for cache efficiency.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
# CGO_ENABLED=0 is mandatory: static binary for the distroless stage.
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/server

# ── runtime stage (distroless, nonroot, multi-arch) ─────────────────────
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/server /server

USER nonroot:nonroot
EXPOSE 8080

ENV CORE_PORT=8080 \
    SQLITE_PATH=/data/miragegate.db \
    LOG_DIR=/logs \
    EXPORT_DIR=/exports \
    LOG_FORMAT=auto \
    INGEST_FROM_START=true

ENTRYPOINT ["/server"]