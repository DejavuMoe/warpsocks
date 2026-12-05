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

# warpsocks itself: C11, linked statically against musl and OpenSSL. Like the
# hev stage it builds natively for each target platform (release.yml uses
# native amd64 and arm64 runners, no emulation).
FROM alpine:3.24 AS build
RUN apk add --no-cache build-base linux-headers openssl-dev openssl-libs-static
WORKDIR /src
COPY Makefile ./
COPY include ./include
COPY src ./src
# Declared only now: a new VERSION (every tag or commit) then rebuilds just
# the make step, never the apk layer above it.
ARG VERSION=dev
RUN make -j"$(nproc)" static VERSION="$VERSION" BUILD_DIR=/out \
 && cp /out/warpsocks-static /out/warpsocks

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
