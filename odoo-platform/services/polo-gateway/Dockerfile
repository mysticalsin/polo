# syntax=docker/dockerfile:1.7
FROM golang:1.24-alpine AS builder

WORKDIR /src
RUN apk add --no-cache ca-certificates git

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/polo-gateway ./cmd/polo-gateway

# Minimal non-root runtime with ca-certificates & wget for container healthchecks
FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S polo && adduser -S -G polo -u 10001 polo

COPY --from=builder /out/polo-gateway /usr/local/bin/polo-gateway

USER polo:polo
EXPOSE 4000 4001

HEALTHCHECK --interval=10s --timeout=5s --retries=5 \
  CMD wget -qO- http://127.0.0.1:4000/livez >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/polo-gateway"]
