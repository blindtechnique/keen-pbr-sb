#!/bin/sh
# Only the standalone watcher ships. Neither the replay CLI nor data files
# belong in the package. Run inside the throwaway Linux builder.
set -eu
arch=${1:?missing architecture}
target="$arch-unknown-linux-musl"
case "$arch" in
    aarch64)
        cargo test --offline --locked --jobs 2
        export RUSTFLAGS="-C linker=rust-lld"
        set -- --offline
        ;;
    mips|mipsel)
        set -- /sdk/toolchain-*/bin/"$arch"-openwrt-linux-musl-gcc
        test "$#" -eq 1 && test -x "$1" || { echo "Missing $arch linker" >&2; exit 1; }
        export STAGING_DIR=/sdk
        # Rust's musl target asks for -lunwind. This GCC SDK ships the
        # matching Itanium unwind ABI in its own static libgcc_eh archive.
        unwind=$("$1" -print-file-name=libgcc_eh.a)
        test -f "$unwind"
        mkdir -p /work/unwind
        ln -s "$unwind" /work/unwind/libunwind.a
        export RUSTFLAGS="-C linker=$1 -C target-feature=+crt-static -C link-self-contained=no -C relocation-model=static -C panic=abort -L native=/work/unwind -C link-arg=-lgcc"
        set -- -Z build-std=std,panic_abort
        ;;
    *) exit 2 ;;
esac
cargo build --locked --release --jobs 2 --bin keenflow-watch --target "$target" "$@"
cp "target/$target/release/keenflow-watch" ./keenflow-watch
# One second, no data, no privileges or device interface required.
qemu-"$arch" ./keenflow-watch 192.0.2.1 1 > smoke.log
grep -q '^START [0-9][0-9]* 1$' smoke.log
grep -q '^H ' smoke.log
if qemu-"$arch" ./keenflow-watch 192.0.2.1 1 --experimental-retry; then
    echo "Expected rejection of non-private client" >&2
    exit 1
fi
