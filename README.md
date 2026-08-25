# bhwi-zig-example

A proof that [bhwi](https://github.com/wizardsardine/bhwi)'s sans-io design actually delivers on its promise:
a **Zig** CLI talks to a BitBox02 while owning **all** of the IO, and reuses only
the pure protocol logic from Rust through a small C FFI.

**The claim is demonstrated.** This CLI runs end-to-end against the official
BitBox02 firmware simulator: it pairs (noise XX handshake, pairing code shown,
config persisted so re-pairing is silent), seeds the device, and returns the
master fingerprint `4c00739d` and an xpub at `m/84'/0'/0'` that match, byte for
byte, the values derived host-side from the simulator's known seed — with every
wire byte moved by Zig and every protocol byte produced by Rust.

```
        Zig (owns all IO)                 │        Rust (pure, no IO)
                                          │
  main.zig ── driving loop (driver.zig)   │   bhwi-ffi ── 24 C functions
      │                                   │       │
  hww.zig ──── HWW ack/retry protocol     │   BitBoxInterpreter
      │                                   │   (start / exchange* / end)
  u2f.zig ──── U2F-HID 64-byte framing    │       │
      │                                   │   NoiseState (XX handshake,
  hidraw.zig / transport.zig              │   pairing, encryption) + protobuf
  (USB hidraw ─ or ─ TCP simulator)       │
                                          │
            (payload bytes, encrypted) ⇄ reply bytes
```

The only thing crossing the boundary is bytes: the interpreter says "send this
payload", the Zig side moves it over whatever wire it wants (raw `/dev/hidrawN`
reports, or TCP to the firmware simulator — same frames), and feeds the reply
back. The noise handshake, pairing-code computation, protobuf encoding and the
multi-round command state machines all run unchanged in Rust; the U2F framing,
the HWW retry protocol, timeouts, device discovery and pairing persistence are
all Zig. No async runtime anywhere — the interpreter is synchronous and IO-free.

## Layout

- `ffi/` — Rust crate wrapping `bhwi::bitbox::BitBoxInterpreter` + `NoiseState`
  as a `staticlib`. `include/bhwi.h` is the normative C contract (ownership,
  error codes, the noise-outlives-interpreter rule).
- `cli/` — the Zig program. `src/ffi.zig` mirrors the header; everything else
  is IO owned by Zig.

## Build

```sh
nix develop            # zig, cargo/rustc, gcc
make cli               # cargo build --release (ffi) + zig build
make test              # U2F framing unit tests
```

## Run against the firmware simulator

`nix run .#bitbox` starts the pinned BitBox02 firmware simulator (listens on
`127.0.0.1:15423`, auto-confirms pairing). Then, in another terminal:

```sh
make e2e
# or by hand:
./cli/zig-out/bin/bhwi-zig --simulator seed          # idempotent; prints the pairing code on first pair
./cli/zig-out/bin/bhwi-zig --simulator fingerprint   # 4c00739d
./cli/zig-out/bin/bhwi-zig --simulator xpub "m/84'/0'/0'"
# xpub6BrUqPwnpwg7jpetDNH4r2y7Y2ffL1P6qkVAGE87Z3nL3frMLj2ZifEQCHbRPQzYG9Lkyb2syWJFBuoR7c63WdzGvEQRNSgvKDZRBXb1pBQ
./cli/zig-out/bin/bhwi-zig --simulator version       # v9.26.1 BitBox IHAR initialized=1
```

## Run against real hardware

```sh
./cli/zig-out/bin/bhwi-zig fingerprint          # auto-scans /sys/class/hidraw
./cli/zig-out/bin/bhwi-zig --hidraw /dev/hidraw3 fingerprint
```

On first pair the CLI prints the pairing code to confirm on the device screen,
then persists the noise config to `$XDG_CONFIG_HOME/bhwi-zig-example/noise.conf`
so later sessions skip the confirmation. Accessing `/dev/hidrawN` may need a
udev rule such as:

```
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="03eb", ATTRS{idProduct}=="2403", TAG+="uaccess"
```

## FFI contract in one paragraph

Single-threaded. The noise handle must outlive any interpreter created from it
and must not be touched while one is alive (except polling the pairing code).
`bhwi_interp_start` consumes the command, `bhwi_interp_end` consumes the
interpreter, both even on error. Buffers returned via out-pointers are freed
with `bhwi_bytes_free` / `bhwi_string_free`. Status codes: `0` ok, negatives
are host errors (`-5` not paired, `-6` pairing rejected), `100 + n` are BitBox02
device error codes (e.g. `105` invalid state, used to make `seed` idempotent).
If linking the staticlib fails in your environment, switch `cli/build.zig` to
link `ffi/target/release/libbhwi_ffi.so` instead (the cdylib is also built).
