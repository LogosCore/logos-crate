# syntax=docker/dockerfile:1.7
FROM golang:1.25-bookworm AS builder
WORKDIR /src
ENV GOPRIVATE=github.com/logoscore/*
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -ldflags "-X main.version=${VERSION}" -o /out/crate ./cmd/crate

FROM debian:bookworm-slim AS runtime
# Enable Debian non-free for the rar CLI alongside open-source container tools
# (7zip, xorriso, dosfstools, mtools, qemu-utils).
RUN sed -i 's/Components: main$/Components: main non-free/' /etc/apt/sources.list.d/debian.sources && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      7zip \
      rar \
      xorriso \
      dosfstools \
      mtools \
      qemu-utils && \
    rm -rf /var/lib/apt/lists/* && \
    useradd -r -u 65532 -s /usr/sbin/nologin crate
USER crate
ENTRYPOINT ["/app/crate"]

FROM runtime AS final
COPY --from=builder /out/crate /app/crate
