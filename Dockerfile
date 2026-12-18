# syntax=docker/dockerfile:1

# --- build stage: compile a static deftlywatch-server binary ----------------
FROM golang:1.27-alpine AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=docker
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/deftlywatch-server ./cmd/lookout-server

# --- runtime stage: minimal image with just the binary ----------------------
FROM alpine:3.20
LABEL org.opencontainers.image.title="DeftlyWatch"
LABEL org.opencontainers.image.vendor="Deftly Solutions"
LABEL org.opencontainers.image.authors="Shivam Jaiswal"
LABEL org.opencontainers.image.licenses="Apache-2.0"

RUN apk add --no-cache ca-certificates wget && adduser -D -u 10001 deftlywatch
WORKDIR /data
COPY --from=build /out/deftlywatch-server /usr/local/bin/deftlywatch-server

VOLUME ["/data"]
USER deftlywatch
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null 2>&1 || exit 1

ENTRYPOINT ["deftlywatch-server"]
