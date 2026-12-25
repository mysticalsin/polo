# syntax=docker/dockerfile:1.7
# Layer-cache-optimized, multi-arch (TARGETARCH), distroless static non-root build for polo-gateway.

FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src

# 1. Dependency download layer (cached unless go.mod or go.sum changes)
COPY go.mod go.sum ./
RUN --mount=type=cache,id=polo-gateway-gomod,target=/go/pkg/mod,sharing=locked \
    go mod download && go mod verify

# 2. Explicit runtime source copy (excludes bench/, *_test.go, README.md)
COPY cmd ./cmd
COPY internal ./internal

# 3. Static binary compilation leveraging BuildKit go-build cache
RUN --mount=type=cache,id=polo-gateway-gomod,target=/go/pkg/mod,sharing=locked \
    --mount=type=cache,id=polo-gateway-gobuild,target=/root/.cache/go-build,sharing=locked \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/polo-gateway ./cmd/polo-gateway

# 4. Distroless static non-root runtime (zero shell, zero apk, native --healthcheck probe)
FROM gcr.io/distroless/static-debian12:nonroot AS runtime

COPY --from=builder /out/polo-gateway /usr/local/bin/polo-gateway

USER nonroot:nonroot
EXPOSE 4000 4001

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=5 \
    CMD ["/usr/local/bin/polo-gateway", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/polo-gateway"]
