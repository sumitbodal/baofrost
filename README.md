# BaoFROST — Open-Silicon 2-of-3 Threshold MPC Co-Signer

**BaoFROST** turns a bare **Baochip-1x / Dabao** board into a hardware-rooted **RFC 9591 FROST Threshold Co-Signer (`secp256k1` Schnorr)** running natively in **Rust on Xous OS** — requiring zero external displays, buttons, or extra components.

## Why BaoFROST Stands Out
- **No Single Point of Key Existence:** Runs true 3-round **Distributed Key Generation (DKG)** between Dabao (`Participant #1`) and Host Co-Signers (`#2, #3`). The full private key never exists in RAM or on disk anywhere.
- **Sv39 MMU Process Isolation (3+ Separate Address Spaces):**
  - `baofrost` (`apps-dabao`): Untrusted USB CDC JSON-RPC bridge.
  - `baofrost-enclave` (`bao_rram_pkgs`): Isolated FROST key enclave in its own virtual memory space.
  - `keystore` (`PID 3`): Encrypts shares with device-bound **AES-256-KWP** and manages ReRAM + hardware counters.
  - `baofrost-sandbox` (`bao_rram_pkgs`): Live MMU attack demo process that gets killed by the kernel on read attempt while the enclave stays healthy.
- **Hardware TRNG + Non-Volatile ReRAM Anti-Rollback:** Every Round-1 commitment draws hardware TRNG entropy and advances a monotonic **ReRAM OneWayCounter (slot `128`)**. Replaying an old commitment or pulling power mid-round is blocked by silicon state.
- **BIO Coprocessor Capacitive Touch Gate (`PB1`):** Uses a 700 MHz PicoRV32 BIO core (`bio_lib::captouch`) to turn bare header pin **`PB1`** into a physical finger-tap authorization gate for Round-2 signing.

---

## Quick Start (Zero Heavy Local Builds — Cloud Build)

### 1. Build Dabao UF2 Firmware in the Cloud (GitHub Actions)
Push this repository to GitHub (public repo required for hackathon submission). The included workflow [`.github/workflows/build-dabao.yml`](.github/workflows/build-dabao.yml) runs on `ubuntu-latest` in the cloud:
1. Checks out `betrusted-io/xous-core`
2. Injects `baofrost`, `baofrost-enclave`, `baofrost-sandbox`, and `baofrost-proto` via `scripts/apply_to_xous.py`
3. Builds `loader.uf2`, `xous.uf2`, `apps.uf2`, and Windows `baofrost-host.exe`
4. Uploads them as downloadable workflow artifacts (`baofrost-dabao-uf2` and `baofrost-host-windows`)

> **Alternative Cloud Build (Google Cloud Shell / Cloud VM):**
> Run `bash scripts/build_cloud.sh` on any Linux cloud VM (`e2-standard-4` or Google Cloud Shell) to produce `dist/{loader,xous,apps}.uf2`.

Download the 3 `.uf2` files (`loader.uf2`, `xous.uf2`, `apps.uf2`) into `dist/`.

### 2. Flash Your Physical Dabao Board (Windows)
1. Hold **PROG** (button closest to USB-C), tap **RESET**, release **PROG**.
2. Confirm the `BAOCHIP` USB drive appears, then run:
   ```powershell
   python host/baoflash.py
   ```
3. Press **PROG** (or **RESET**) to boot BaoFROST.

### 3. Launch the Live Demo Dashboard
Install `pyserial` once:
```powershell
pip install pyserial
```
Build or place `baofrost-host.exe` in `dist/` (already fast locally or downloaded from CI), then start the dashboard:
```powershell
python host/web_ui.py
```
Open **http://127.0.0.1:8765** in your browser.

---

## 2-Minute Demo Video Walkthrough
1. **Connect & Inspect Silicon State:** Click **Connect Dabao** -> shows enclave PID, isolated key page address (`0x...`), ReRAM `OneWayCounter` epoch, and live TRNG sample.
2. **Run 2-of-3 DKG:** Click **Run 2-of-3 DKG** -> executes RFC 9591 DKG Rounds 1–3, wraps Dabao's share via `keystore` AES-256-KWP into ReRAM slots `384..480`, and prints the shared `Group PubKey`.
3. **Threshold Sign with BIO Finger Tap:** Click **Sign & Aggregate (2-of-3)** -> Dabao commits Round 1 and waits; **touch pin `PB1` on the Dabao header with your finger** to authorize Round 2; host aggregates & verifies the final `secp256k1` Schnorr signature!
4. **Live Attack Demos:**
   - **Host-Only Forge** -> fails cryptographically (1-of-2 share cannot aggregate).
   - **Nonce Replay / Rollback** -> blocked by Dabao's hardware ReRAM `OneWayCounter`.
   - **Sv39 MMU Key Read** -> triggers `baofrost-sandbox` to dereference the enclave's key page; Xous kills only the sandbox while `baofrost-enclave` keeps signing!
