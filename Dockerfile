# syntax=docker/dockerfile:1
# netventory-agent – multi-stage build: static Go binary → distroless.
# Base images are pinned by digest; Renovate keeps them current.
# The build stage runs natively on the build host ($BUILDPLATFORM) and Go
# cross-compiles, so multi-arch builds (amd64, arm64) need no QEMU emulation.

FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS go
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
COPY tools ./tools
ARG VERSION=dev
ARG TARGETOS=linux TARGETARCH
RUN go vet ./... \
 && go test ./... \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=${VERSION}" -o /out/netventory-agent ./cmd/netventory-agent

# Runtime: no shell, no package manager, non-root (65532), CA certificates only.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG VERSION=dev
LABEL org.opencontainers.image.title="netventory-agent" \
      org.opencontainers.image.description="Data collection agent for Netventory (network scan, SNMP)" \
      org.opencontainers.image.vendor="Horizon Labs" \
      org.opencontainers.image.url="https://hlabs.biz" \
      org.opencontainers.image.source="https://github.com/Horizon-Labs-hlabs/netventory-agent" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=go /out/netventory-agent /netventory-agent
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 CMD ["/netventory-agent", "healthcheck"]
ENTRYPOINT ["/netventory-agent"]
CMD ["run"]
