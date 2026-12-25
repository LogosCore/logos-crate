# syntax=docker/dockerfile:1.7
ARG BUILDPLATFORM=linux/amd64
FROM --platform=$BUILDPLATFORM golang:1.25-bookworm AS builder
WORKDIR /src
ENV GOPRIVATE=github.com/logoscore/*
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -ldflags "-X main.version=${VERSION}" -o /out/crate ./cmd/crate

FROM debian:bookworm-slim AS runtime
ENV LANG=C.UTF-8 \
    LC_CTYPE=C.UTF-8 \
    MTOOLS_SKIP_CHECK=1
# Enable Debian non-free for the rar CLI (available on amd64/i386) alongside
# open-source container tools (7zip, xorriso, dosfstools, mtools, qemu-utils).
RUN sed -i 's/Components: main$/Components: main non-free/' /etc/apt/sources.list.d/debian.sources && \
    apt-get update && \
    ARCH="$(dpkg --print-architecture)" && \
    RAR_PKG="" && \
    if [ "$ARCH" = "amd64" ] || [ "$ARCH" = "i386" ]; then RAR_PKG="rar"; fi && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      7zip \
      xorriso \
      dosfstools \
      mtools \
      qemu-utils \
      $RAR_PKG && \
    rm -rf /var/lib/apt/lists/* && \
    useradd -r -u 65532 -s /usr/sbin/nologin crate
USER crate
ENTRYPOINT ["/app/crate"]

FROM runtime AS final
COPY --from=builder /out/crate /app/crate
