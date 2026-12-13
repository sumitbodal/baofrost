# BaoFROST Architecture

**BaoFROST** is a hardware-rooted **RFC 9591 FROST Threshold Co-Signer (`secp256k1` Schnorr)** built in pure Rust on **Xous OS** for the **Baochip-1x / Dabao** open-silicon board.

## Security & Hardware Architecture (3 Isolated Xous Processes)

```
  [Host Coordinator + Web Dashboard]  <-- USB CDC Serial (JSON-RPC) -->
                 |
    (1) [baofrost]  (apps-dabao detached app, own Sv39 MMU space)
         - Untrusted USB serial JSON-RPC parser + CLI
         - Cannot read enclave memory or ReRAM key slots
                 | Xous IPC (Message::LendMut)
    (2) [baofrost-enclave]  (bao_rram_pkgs service, own Sv39 MMU space)
         - Owns FROST KeyPackage, PublicKeyPackage, active SigningNonces
         - Hardware TRNG nonce generation (bao1x_hal_service::trng)
         - BIO Coprocessor capacitive touch user-presence gate on PB1
         - Monotonic anti-rollback epoch enforcement (blocks nonce reuse)
                 | Xous IPC (keystore-api)
    (3) [keystore]  (PID 3, Coreuser Fw0 trusted hardware owner)
         - AES-256-KWP encryption with device-bound master key
         - Persistent ReRAM storage in 3rd-party slots 384..=479
         - Hardware OneWayCounter slot 128 anti-rollback epoch

  [Attack Demo Process]
    (4) [baofrost-sandbox]  (bao_rram_pkgs service, own Sv39 MMU space)
         - On command, attempts to dereference the enclave's virtual key-page
         - Xous MMU traps & terminates only baofrost-sandbox; enclave keeps signing
```

## Protocol Flow (2-of-2 / 2-of-3 `frost-secp256k1`)

1. **DKG (`dkg_round1`, `dkg_round2`, `dkg_round3`)** or **Dealer Share Provision (`provision_share`)**:
   - Dabao participates as Participant #1 (`Identifier = 1`) using hardware TRNG entropy.
   - Resulting `KeyPackage` and `PublicKeyPackage` are wrapped via `keystore` AES-256-KWP and written to a CRC-protected ReRAM ring buffer (slots `384..=479`).
   - Hardware `OneWayCounter` slot `128` initializes the non-volatile epoch.
2. **Threshold Signing (`sign_round1`, `sign_round2`)**:
   - **Round 1 (`sign_round1`)**: Enclave increments hardware `OneWayCounter` slot `128` (`epoch += 1`), draws fresh `SigningNonces` from hardware TRNG, binds the commitment to `(epoch, msg_hash)`, and returns `SigningCommitments`.
   - **Round 2 (`sign_round2`)**:
     - Enclave verifies `epoch == current_owc_epoch` (rejecting stale/replayed/power-cycled Round-1 requests!).
     - Enclave optionally requires **physical BIO capacitive touch on `PB1`** (`bio_lib::captouch::Captouch`).
     - Enclave consumes the single-use `SigningNonces` and advances `OneWayCounter` *before* returning the `SignatureShare` — making nonce reuse across resets physically impossible.
3. **Host Aggregation & Verification**:
   - Host co-signer (Share #2, or Share #2 + #3) contributes its share, aggregates the final RFC 9591 `secp256k1` Schnorr signature, and verifies it against the group `VerifyingKey`.
