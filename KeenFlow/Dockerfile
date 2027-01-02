# syntax=docker/dockerfile:1
ARG TOOLCHAIN=arm
FROM rust:1.85.1-slim-bookworm@sha256:9f841bbe9e7d8e37ceb96ed907265a3a0df7f44e3737d0b100e7907a679acb36 AS tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl zstd qemu-user && rm -rf /var/lib/apt/lists/*

FROM tools AS arm
RUN rustup target add aarch64-unknown-linux-musl

# No rustup std artifacts for either 32-bit MIPS target. Build std with
# a fixed nightly and link statically against the matching soft-float musl.
FROM tools AS mips
ENV RUSTUP_TOOLCHAIN=nightly-2025-03-18
RUN rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --component rust-src --no-self-update
ARG ARCH
RUN set -eu; case "$ARCH" in \
    mips) board=ath79/generic; size=44826064; sha=ef3087ea607f52f5127c9d0bd74581f78ba26093f29b6330951117676eb66207 ;; \
    mipsel) board=ramips/mt7621; size=44583957; sha=4db9eab44279ef9c7111ebf5050041846488395f458b9ca9ab18ad1989ab08dd ;; \
    *) exit 2 ;; esac; \
    name="openwrt-toolchain-24.10.0-${board%/*}-${board#*/}_gcc-13.3.0_musl.Linux-x86_64.tar.zst"; \
    export url="https://downloads.openwrt.org/releases/24.10.0/targets/$board/$name" size; \
    seq -w 0 $(((size - 1) / 2097152)) | xargs -P 4 -n 1 sh -ec '\
        n=${1#0}; from=$((n * 2097152)); to=$((from + 2097151)); \
        if [ "$to" -ge "$size" ]; then to=$((size - 1)); fi; \
        curl --http1.1 --retry 3 --retry-all-errors --connect-timeout 15 --max-time 90 \
            -fsSL --range "$from-$to" "$url" -o "/tmp/part-$1"; \
        test "$(stat -c %s "/tmp/part-$1")" -eq $((to - from + 1))' part; \
    cat /tmp/part-?? > /tmp/sdk.zst; \
    echo "$sha  /tmp/sdk.zst" | sha256sum -c -; \
    mkdir /sdk; tar --zstd -xf /tmp/sdk.zst -C /sdk --strip-components=1; \
    rm /tmp/sdk.zst /tmp/part-??

FROM ${TOOLCHAIN} AS compile
ARG ARCH
WORKDIR /work
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
COPY tests/ tests/
COPY build.sh ./
RUN sh build.sh "$ARCH"

FROM scratch AS export
COPY --from=compile /work/keenflow-watch /keenflow-watch
