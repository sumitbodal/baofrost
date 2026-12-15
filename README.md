# BaoFROST

2-of-3 **RFC 9591 FROST (`secp256k1`, SHA-256)** threshold co-signer running in Rust on **Xous OS** for the **Baochip-1x / Dabao** board.

The base Dabao board has no display, no user LEDs, and no user buttons outside `PROG`/`RESET`. BaoFROST uses the bare board over USB-C and turns header pin **`PB1`** into a capacitive touch approval gate via the BIO coprocessor.

## Architecture

```
Host (baofrost-host.exe + web_ui.py)
  |
  | USB CDC Serial (1,000,000 baud)
  | Encrypted with ephemeral secp256k1 ECDH + ChaCha20-Poly1305 (monotonic seq)
  v
[baofrost]  (apps-dabao detached app, own Sv39 MMU space)
  |  Blind ciphertext relay; never parses or decrypts RPC payloads
  |  Xous IPC (8 KiB MemoryRange lend)
  v
[baofrost-enclave]  (system service in xous.uf2, own Sv39 MMU space)
  |  - Terminates ECDH + ChaCha20-Poly1305 session
  |  - Runs FROST DKG (rounds 1-3) & signing (rounds 1-2)
  |  - Draws nonces from hardware TRNG (bao1x-hal-service)
  |  - Gates Round 2 on BIO capacitive touch at PB1 (bio-lib)
  |  - Enforces anti-rollback via ReRAM OneWayCounter (slot 128)
  |  - Wraps shares via keystore AES-256-KWP into ReRAM slots 384..480
  v
[keystore] (PID 3, Coreuser Fw0)     [baofrost-sandbox] (MMU fault demo process)
```

## Silicon & OS Features Used

| Feature | Role in BaoFROST |
|---|---|
| **Sv39 MMU** | Isolates `baofrost` (USB relay), `baofrost-enclave`, `keystore`, and `baofrost-sandbox`. Triggering the sandbox read against the enclave's key page traps and kills only the sandbox. |
| **BIO Coprocessor** | `bio_lib::captouch` on `PB1` (`BIO1`) requires a physical finger tap before Round-2 signature shares leave the enclave. |
| **Hardware TRNG** | Seeds ephemeral ECDH keys, DKG secret polynomials, and Round-1 signing nonces. |
| **ReRAM + AES-256-KWP** | `KeyPackage` + `PublicKeyPackage` are wrapped by `keystore` and stored in a 4-record CRC32 ring across third-party ReRAM slots `384..480`. |
| **OneWayCounter** | Hardware monotonic counter (`slot 128`, `APP_OWC_BEGIN`) advances on Round 1 and burns on Round 2, blocking stale commitments or power-pull replay. |

## Threat Model & Limits

* **Ephemeral USB transport:** The `secp256k1` ECDH + `ChaCha20-Poly1305` tunnel stops passive USB sniffing, replay, and a compromised USB relay (`baofrost`). Because the board does not carry a pre-shared host root key, the initial handshake is unauthenticated (TOFU).
* **Developer-mode keys:** On an unlocked dev Dabao (`boot1` dev key), `keystore` derives its root key in developer mode. Production custody requires `boot1` lockdown.
* **OWC wear ceiling:** Hardware One-Way Counters in ReRAM are rated for ~100k increments; the enclave enforces a `90,000` cap on `slot 128`.

## Build

Firmware is compiled in GitHub Actions ([`.github/workflows/build-dabao.yml`](.github/workflows/build-dabao.yml)) so you don't need to build `xous-core` locally:

1. [`scripts/apply_to_xous.py`](scripts/apply_to_xous.py) injects `baofrost`, `baofrost-proto`, `baofrost-enclave`, and `baofrost-sandbox` into `betrusted-io/xous-core` (`dev` branch).
2. `cargo xtask dabao baofrost --no-verify` builds `loader.uf2`, `xous.uf2`, and `apps.uf2` (checking `apps.img <= 0xDB000`).
3. Download the `baofrost-dabao-uf2` artifact into `dist/`.

To build the host co-signer locally (optional; already built in CI as `baofrost-host-windows`):

```powershell
cargo test --manifest-path baofrost-host/Cargo.toml
cargo build --release --manifest-path baofrost-host/Cargo.toml
```

## Flash & Run (Windows)

1. Hold **`PROG`** (closest to USB-C), tap **`RESET`**, release **`PROG`** so the `BAOCHIP` drive mounts.
2. Flash all three matched UF2 images:
   ```powershell
   python host/baoflash.py
   ```
3. Press **`PROG`** once to exit the bootloader and boot Xous.
4. Start the local coordinator & UI:
   ```powershell
   pip install pyserial
   python host/web_ui.py
   ```
5. Open `http://127.0.0.1:8765`, connect to the Dabao COM port, run **2-of-3 DKG**, sign a message (tap **`PB1`** when prompted), and run the 3 attack checks (single-share forge, consumed-epoch replay, and Sv39 MMU key-page read).
