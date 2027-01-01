# Pinned to the multi-arch OCI index digest of golang:1.27.5-alpine (tag last
# updated 2026-12-17). Bump the tag and digest together.
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder

WORKDIR /build

# go.sum is committed (empty: the module has no external requirements) so the
# build never has to hit the checksum database. -mod=readonly keeps the build
# from silently rewriting go.mod/go.sum.
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -ldflags="-s -w" -o gateway

# Writable directory for the persisted grants file (PERSIST_FILE). The runtime
# user is unprivileged and cannot write to /.
RUN mkdir -p /build/data && chown 65532:65532 /build/data

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /build/web/src web/src/
COPY --from=builder /build/gateway /gateway
COPY --from=builder --chown=65532:65532 /build/data /data

# Low-memory Go runtime tuning for smallest steady-state usage on Railway.
# GOMEMLIMIT caps Go heap to control RSS; madvdontneed helps return memory to OS.
ENV GOGC=25 \
    GOMEMLIMIT=15MiB \
    GOMAXPROCS=1 \
    GODEBUG=madvdontneed=1 \
    PERSIST_FILE=/data/granted_ips.json

# Non-root: numeric UID/GID 65532 (the distroless "nonroot" id). A scratch image
# has no /etc/passwd, so the numeric form is required. The binary, templates
# and CA bundle are world-readable; only /data is writable.
USER 65532:65532

# scratch has no shell or curl, so the binary probes its own /health endpoint.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 CMD ["/gateway", "-healthcheck"]

ENTRYPOINT ["/gateway"]
