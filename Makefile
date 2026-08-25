.PHONY: ffi cli test e2e clean

ffi:
	cargo build --release --manifest-path ffi/Cargo.toml

cli: ffi
	cd cli && zig build

test:
	cd cli && zig build test

# Requires the simulator: `nix run .#bitbox` (in another terminal).
e2e: cli
	./cli/zig-out/bin/bhwi-zig --simulator seed
	./cli/zig-out/bin/bhwi-zig --simulator fingerprint
	./cli/zig-out/bin/bhwi-zig --simulator xpub "m/84'/0'/0'"
	./cli/zig-out/bin/bhwi-zig --simulator version

# Requires speculos: `nix run .#ledger` (in another terminal).
e2e-ledger: cli
	./cli/zig-out/bin/bhwi-zig --speculos fingerprint
	./cli/zig-out/bin/bhwi-zig --speculos xpub "m/44'/1'/0'"
	./cli/zig-out/bin/bhwi-zig --speculos version

clean:
	rm -rf ffi/target cli/zig-out cli/.zig-cache
