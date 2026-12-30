.PHONY: fmt fix captures record-flows bench fuzz fuzz-corpus compile-musl compile-musl-pcap

# CI formats with the same nightly; a newer rustfmt formats some code
# differently.
RUSTFMT_TOOLCHAIN ?= nightly-2026-06-15

fmt:
	cargo +$(RUSTFMT_TOOLCHAIN) fmt
	bun fmt ./tests/**/*.json

fix:
	__CARGO_FIX_YOLO=1 cargo +nightly fix

# Python before 3.13 writes some IPv6 addresses differently.
captures:
	uv run --project tests python tests/conformance/generate.py
	uv run --project tests python tests/edge_cases/generate.py
	bun fmt './tests/**/*.json'

record-flows:
	cargo build -p rustflow_cli
	uv run --project tests python tests/conformance/check.py --record --bin target/debug/rustflow

bench:
	cargo bench -p rustflow_core --features pcap --bench process -- $(BENCH_ARGS)

fuzz-corpus:
	cargo run -p rustflow_core --features pcap --example fuzz_corpus

TARGET ?= netflow
fuzz:
	cargo +nightly fuzz run $(TARGET) -- $(FUZZ_ARGS)

# On a host of another architecture, `cc` cannot link for x86_64; the
# linker that comes with Rust can.
ifneq ($(shell uname -m),x86_64)
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER ?= rust-lld
endif

compile-musl:
	cargo build --release --target x86_64-unknown-linux-musl

LIBPCAP_VERSION ?= 1.10.5
LIBPCAP_PREFIX ?= $(abspath target/libpcap-musl)
LIBPCAP_CFLAGS ?= -O2 -idirafter /usr/include -idirafter /usr/include/x86_64-linux-gnu

$(LIBPCAP_PREFIX)/lib/libpcap.a:
	mkdir -p target
	curl -fsSL https://www.tcpdump.org/release/libpcap-$(LIBPCAP_VERSION).tar.gz | tar xz -C target
	cd target/libpcap-$(LIBPCAP_VERSION) && \
		CC=musl-gcc CFLAGS="$(LIBPCAP_CFLAGS)" ./configure --prefix=$(LIBPCAP_PREFIX) --disable-shared \
			--disable-dbus --without-libnl --disable-bluetooth --disable-usb --disable-rdma && \
		$(MAKE) && $(MAKE) install

compile-musl-pcap: $(LIBPCAP_PREFIX)/lib/libpcap.a
	LIBPCAP_STATIC=1 LIBPCAP_LIBDIR=$(LIBPCAP_PREFIX)/lib LIBPCAP_VER=$(LIBPCAP_VERSION) \
		cargo build --release --target x86_64-unknown-linux-musl --features pcap
