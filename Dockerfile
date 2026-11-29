# syntax=docker/dockerfile:1

# hev-socks5-server pinned to a main commit that contains the UDP
# association fixes (121f813 and later); switch to a tag once released.
ARG HEV_REPO=https://github.com/heiher/hev-socks5-server.git
ARG HEV_COMMIT=78c89caf6e3df12169469d1c97fdbcf83f9c9056

FROM alpine:3.24 AS hev
ARG HEV_REPO
ARG HEV_COMMIT
RUN apk add --no-cache build-base git linux-headers
RUN git clone --filter=blob:none "$HEV_REPO" /src \
 && git -C /src checkout "$HEV_COMMIT" \
 && git -C /src submodule update --init --recursive --depth 1
RUN make -C /src -j"$(nproc)" ENABLE_STATIC=1 \
 && strip /src/bin/hev-socks5-server

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/warpsocks ./cmd/warpsocks

# Binaries only, for release archives: docker buildx build --target export -o dist .
FROM scratch AS export
COPY --from=hev /src/bin/hev-socks5-server /
COPY --from=hev /src/LICENSE /LICENSE.hev-socks5-server
COPY --from=build /out/warpsocks /

FROM gcr.io/distroless/static-debian13
COPY --from=hev /src/bin/hev-socks5-server /usr/local/bin/hev-socks5-server
COPY --from=hev /src/LICENSE /usr/share/doc/hev-socks5-server/LICENSE
COPY --from=build /out/warpsocks /usr/local/bin/warpsocks
VOLUME ["/data"]
# The watchdog already probes every 30 s; this end-to-end check only reports.
HEALTHCHECK --interval=60s --timeout=30s --start-period=60s --start-interval=5s --retries=3 \
  CMD ["/usr/local/bin/warpsocks", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/warpsocks"]
CMD ["run"]
