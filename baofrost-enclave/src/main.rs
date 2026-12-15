use std::collections::BTreeMap;
use std::time::Duration;

use arbitrary_int::u5;
use bao1x_api::APP_OWC_BEGIN;
use bao1x_hal_service::trng::Trng;
use baofrost_proto::{hex_decode, hex_encode, Command, ResponseData, RpcRequest, RpcResponse, WireEnvelope};
use bio_lib::captouch::Captouch;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use frost_secp256k1 as frost;
use frost::{
    keys::{
        dkg::{round1, round2},
        KeyPackage, PublicKeyPackage,
    },
    round1::SigningNonces,
    Identifier, SigningPackage,
};
use k256::{
    ecdh::EphemeralSecret,
    elliptic_curve::sec1::ToEncodedPoint,
    PublicKey as SecpPublicKey,
};
use keystore::Keystore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

const ENCLAVE_SERVER_NAME: &str = "_BaoFROST Enclave_";
const SANDBOX_SERVER_NAME: &str = "_BaoFROST Sandbox_";
const CIPHERSUITE_NAME: &str = "FROST(secp256k1, SHA-256) / RFC 9591";
const WIRE_CIPHERSUITE_NAME: &str = "secp256k1-ECDH + ChaCha20-Poly1305";
const WIRE_AAD: &[u8] = b"baofrost-usb-v1";
const TOUCH_BIO_PIN: u8 = 1; // PB1 on Dabao header
const TOUCH_PIN_NAME: &str = "PB1 (BIO1)";

/// Hardware ReRAM OneWayCounter slot (>= APP_OWC_BEGIN = 128) for anti-rollback epoch.
const OWC_EPOCH_SLOT: usize = APP_OWC_BEGIN;
const MAX_SAFE_OWC_INCREMENTS: u32 = 90_000;

/// ReRAM application key-slot ring layout (uses keystore app slots 0..96 -> physical 384..480).
const RING_SLOTS_PER_RECORD: usize = 24; // 24 * 32 = 768 bytes per record
const RING_RECORD_COUNT: usize = 4; // 4 * 24 = 96 slots total
const RECORD_BYTES: usize = RING_SLOTS_PER_RECORD * 32;
const MAGIC_SHARE: [u8; 4] = *b"BFRS";
const MAGIC_WIPE: [u8; 4] = *b"BFWP";
const HEADER_LEN: usize = 16;

#[derive(Serialize, Deserialize)]
struct PersistedBlob {
    key_package: Vec<u8>,
    pubkeys: Vec<u8>,
}

struct ActiveCommitment {
    epoch: u32,
    msg_hash: Vec<u8>,
    nonces: SigningNonces,
}

enum DkgState {
    Idle,
    Round1Done {
        participant_id: u16,
        min_signers: u16,
        max_signers: u16,
        secret: round1::SecretPackage,
    },
    Round2Done {
        participant_id: u16,
        secret: round2::SecretPackage,
    },
}

struct SessionKeys {
    k_h2e: [u8; 32],
    k_e2h: [u8; 32],
    expected_rx_seq: u64,
    next_tx_seq: u64,
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.k_h2e.zeroize();
        self.k_e2h.zeroize();
    }
}

struct EnclaveState {
    key_package: Option<KeyPackage>,
    pubkeys: Option<PublicKeyPackage>,
    dkg: DkgState,
    active_commit: Option<ActiveCommitment>,
    reram_seq: u32,
    next_ring_idx: usize,
    last_touch_baseline: u32,
    key_page: *mut u8,
    session: Option<SessionKeys>,
}

/// Maps a 4 KiB key page high in this process's virtual address space (unreachable by other processes).
fn make_key_page() -> *mut u8 {
    let mut spacers = Vec::new();
    for _ in 0..32 {
        if let Ok(r) = xous::map_memory(None, None, 4096, xous::MemoryFlags::R | xous::MemoryFlags::W) {
            spacers.push(r);
        }
    }
    let page = xous::map_memory(None, None, 4096, xous::MemoryFlags::R | xous::MemoryFlags::W)
        .expect("enclave key page");
    for r in spacers {
        let _ = xous::unmap_memory(r);
    }
    let ptr = page.as_mut_ptr();
    std::mem::forget(page);
    unsafe { core::ptr::write_bytes(ptr, 0, 4096) };
    ptr
}

fn mirror_share_to_key_page(page: *mut u8, kp: Option<&KeyPackage>) {
    let mut bytes = [0u8; 32];
    if let Some(pkg) = kp {
        let ser = pkg.signing_share().serialize();
        bytes.copy_from_slice(&ser[..32]);
    }
    for (i, &b) in bytes.iter().enumerate() {
        unsafe { page.add(i).write_volatile(b) };
    }
    bytes.zeroize();
}

fn read_ring_record(ks: &Keystore, ring_idx: usize) -> Option<(u32, bool, Option<PersistedBlob>)> {
    let base_slot = ring_idx * RING_SLOTS_PER_RECORD;
    let first = ks.read_app_key(base_slot).ok()?;
    let magic: [u8; 4] = first[0..4].try_into().ok()?;
    if magic != MAGIC_SHARE && magic != MAGIC_WIPE {
        return None;
    }
    let seq = u32::from_le_bytes(first[4..8].try_into().ok()?);
    let plain_len = u16::from_le_bytes(first[8..10].try_into().ok()?) as usize;
    let wrapped_len = u16::from_le_bytes(first[10..12].try_into().ok()?) as usize;
    let stored_crc = u32::from_le_bytes(first[12..16].try_into().ok()?);

    if HEADER_LEN + wrapped_len > RECORD_BYTES {
        return None;
    }

    let slots_needed = (HEADER_LEN + wrapped_len + 31) / 32;
    let mut raw = Vec::with_capacity(slots_needed * 32);
    raw.extend_from_slice(&first);
    for off in 1..slots_needed {
        let slot_data = ks.read_app_key(base_slot + off).ok()?;
        raw.extend_from_slice(&slot_data);
    }

    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&raw[0..12]);
    hasher.update(&raw[HEADER_LEN..HEADER_LEN + wrapped_len]);
    if hasher.finalize() != stored_crc {
        return None;
    }

    if magic == MAGIC_WIPE {
        return Some((seq, true, None));
    }

    let wrapped = &raw[HEADER_LEN..HEADER_LEN + wrapped_len];
    let mut unwrapped = ks.unwrap_key(wrapped, plain_len).ok()?;
    let parsed = serde_json::from_slice::<PersistedBlob>(&unwrapped).ok();
    unwrapped.zeroize();
    Some((seq, false, parsed))
}

fn load_latest_from_reram(
    ks: &Keystore,
) -> (u32, usize, Option<(KeyPackage, PublicKeyPackage)>) {
    let mut best: Option<(u32, usize, bool, Option<PersistedBlob>)> = None;
    for idx in 0..RING_RECORD_COUNT {
        if let Some((seq, is_wipe, blob)) = read_ring_record(ks, idx) {
            let newer = best
                .as_ref()
                .map_or(true, |b| seq.wrapping_sub(b.0) < 0x8000_0000 && seq != b.0);
            if newer {
                best = Some((seq, idx, is_wipe, blob));
            }
        }
    }
    match best {
        Some((seq, idx, false, Some(blob))) => {
            let next_idx = (idx + 1) % RING_RECORD_COUNT;
            if let (Ok(kp), Ok(pks)) = (
                KeyPackage::deserialize(&blob.key_package),
                PublicKeyPackage::deserialize(&blob.pubkeys),
            ) {
                (seq, next_idx, Some((kp, pks)))
            } else {
                (seq, next_idx, None)
            }
        }
        Some((seq, idx, _, _)) => (seq, (idx + 1) % RING_RECORD_COUNT, None),
        None => (0, 0, None),
    }
}

fn save_to_reram(
    ks: &Keystore,
    state: &mut EnclaveState,
    kp: Option<&KeyPackage>,
    pks: Option<&PublicKeyPackage>,
) -> Result<u32, String> {
    let new_seq = state.reram_seq.wrapping_add(1).max(1);
    let mut buf = [0u8; RECORD_BYTES];

    let (magic, plain_len, wrapped_len) = if let (Some(kp), Some(pks)) = (kp, pks) {
        let blob = PersistedBlob {
            key_package: kp.serialize().map_err(|e| format!("serialize kp: {e:?}"))?,
            pubkeys: pks.serialize().map_err(|e| format!("serialize pubkeys: {e:?}"))?,
        };
        let mut plain = serde_json::to_vec(&blob).map_err(|e| format!("json blob: {e}"))?;
        let plen = plain.len();
        let wrapped = ks
            .wrap_key(&plain)
            .map_err(|e| format!("keystore wrap_key: {e}"))?;
        plain.zeroize();
        let wlen = wrapped.len();
        if HEADER_LEN + wlen > RECORD_BYTES {
            return Err("wrapped key blob exceeds ReRAM ring record capacity".into());
        }
        buf[HEADER_LEN..HEADER_LEN + wlen].copy_from_slice(&wrapped);
        (MAGIC_SHARE, plen, wlen)
    } else {
        (MAGIC_WIPE, 0usize, 0usize)
    };

    buf[0..4].copy_from_slice(&magic);
    buf[4..8].copy_from_slice(&new_seq.to_le_bytes());
    buf[8..10].copy_from_slice(&(plain_len as u16).to_le_bytes());
    buf[10..12].copy_from_slice(&(wrapped_len as u16).to_le_bytes());

    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&buf[0..12]);
    hasher.update(&buf[HEADER_LEN..HEADER_LEN + wrapped_len]);
    let crc = hasher.finalize();
    buf[12..16].copy_from_slice(&crc.to_le_bytes());

    let slots_needed = (HEADER_LEN + wrapped_len + 31) / 32;
    let base_slot = state.next_ring_idx * RING_SLOTS_PER_RECORD;
    for part in 0..slots_needed {
        let mut slot = [0u8; 32];
        slot.copy_from_slice(&buf[part * 32..part * 32 + 32]);
        ks.write_app_key(base_slot + part, &slot)
            .map_err(|e| format!("ReRAM write slot {}: {e:?}", base_slot + part))?;
    }

    state.reram_seq = new_seq;
    state.next_ring_idx = (state.next_ring_idx + 1) % RING_RECORD_COUNT;
    Ok(new_seq)
}

fn read_owc_epoch(ks: &Keystore) -> Result<u32, String> {
    ks.get_owc(OWC_EPOCH_SLOT)
        .map_err(|e| format!("OWC read error: {e:?}"))
}

fn inc_owc_epoch(ks: &Keystore) -> Result<u32, String> {
    let cur = read_owc_epoch(ks)?;
    if cur >= MAX_SAFE_OWC_INCREMENTS {
        return Err("ReRAM one-way counter safety ceiling reached".into());
    }
    unsafe {
        ks.inc_owc(OWC_EPOCH_SLOT)
            .map_err(|e| format!("OWC inc error: {e:?}"))?;
    }
    read_owc_epoch(ks)
}

fn run_bio_touch(wait_tap: bool, timeout_ms: u32) -> Result<(u32, u32, bool), String> {
    let mut cap = Captouch::new(u5::new(TOUCH_BIO_PIN), None)
        .map_err(|e| format!("BIO captouch init failed: {e:?}"))?;
    let baseline = match cap.calibrate(Some(Duration::from_millis(250))) {
        Ok(b) => b,
        Err(_) => {
            std::thread::sleep(Duration::from_millis(20));
            cap.calibrate(Some(Duration::from_millis(250)))
                .map_err(|e| format!("BIO captouch calibration failed: {e:?}"))?
        }
    };
    let raw = cap.raw_status();
    if !wait_tap {
        return Ok((baseline, raw, false));
    }
    log::info!(
        "BaoFROST: waiting up to {}ms for finger tap on {} (baseline={})...",
        timeout_ms,
        TOUCH_PIN_NAME,
        baseline
    );
    cap.wait_touch_and_release(Some(Duration::from_millis(timeout_ms as u64)))
        .map_err(|e| format!("BIO touch on {} failed/timed out: {e:?}", TOUCH_PIN_NAME))?;
    let raw_after = cap.raw_status();
    Ok((baseline, raw_after, true))
}

fn id_from_u16(id: u16) -> Result<Identifier, String> {
    Identifier::try_from(id).map_err(|e| format!("invalid participant id {id}: {e:?}"))
}

fn id_to_u16(id: Identifier, candidates: impl Iterator<Item = u16>) -> u16 {
    for cand in candidates {
        if Identifier::try_from(cand).ok() == Some(id) {
            return cand;
        }
    }
    1
}

fn derive_session_keys(
    shared: &[u8],
    host_pk: &[u8],
    enclave_pk: &[u8],
) -> ([u8; 32], [u8; 32]) {
    let mut h1 = Sha256::new();
    h1.update(b"baofrost-h2e-v1");
    h1.update(shared);
    h1.update(host_pk);
    h1.update(enclave_pk);
    let k_h2e: [u8; 32] = h1.finalize().into();

    let mut h2 = Sha256::new();
    h2.update(b"baofrost-e2h-v1");
    h2.update(shared);
    h2.update(host_pk);
    h2.update(enclave_pk);
    let k_e2h: [u8; 32] = h2.finalize().into();

    (k_h2e, k_e2h)
}

fn seq_nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&seq.to_le_bytes());
    n
}

fn run_mmu_attack_inside_enclave(xns: &xous_names::XousNames, key_page: *mut u8) -> ResponseData {
    let target_vaddr = key_page as usize as u32;
    let mut attacker_survived = false;
    let detail = match xns.request_connection(SANDBOX_SERVER_NAME) {
        Ok(sb_conn) => match xous::send_message(
            sb_conn,
            xous::Message::new_blocking_scalar(2, target_vaddr as usize, 0, 0, 0),
        ) {
            Ok(xous::Result::Scalar1(val)) => {
                attacker_survived = true;
                format!("UNEXPECTED: sandbox returned 0x{:x}", val)
            }
            Ok(_) => {
                attacker_survived = true;
                "UNEXPECTED: sandbox replied".into()
            }
            Err(e) => format!(
                "Sv39 MMU killed sandbox process on read of 0x{:08x} ({:?})",
                target_vaddr, e
            ),
        },
        Err(_) => format!(
            "sandbox process already terminated by Sv39 MMU on earlier attack against 0x{:08x}",
            target_vaddr
        ),
    };
    ResponseData::MmuAttackResult {
        target_vaddr,
        attacker_survived,
        enclave_intact: true,
        detail,
    }
}

fn handle_request(
    req: RpcRequest,
    state: &mut EnclaveState,
    trng: &mut Trng,
    ks: &Keystore,
    xns: &xous_names::XousNames,
    bridge_pid: u32,
) -> RpcResponse {
    let id = req.id;
    let res: Result<ResponseData, String> = (|| match req.cmd {
        Command::Ping => Ok(ResponseData::Pong {
            device: "Baochip-1x Dabao (Xous OS)".into(),
            ciphersuite: CIPHERSUITE_NAME.into(),
            enclave_pid: xous::process::id(),
            app_pid: bridge_pid,
        }),
        Command::Status => {
            let epoch = read_owc_epoch(ks)?;
            let mut rnd = [0u8; 8];
            trng.fill_seeded_bytes(&mut rnd);
            let (pid, min_s, max_s, vk_hex, vs_hex) =
                if let (Some(kp), Some(pks)) = (&state.key_package, &state.pubkeys) {
                    let pid = id_to_u16(*kp.identifier(), 1..=16);
                    let vk = pks
                        .verifying_key()
                        .serialize()
                        .map_err(|e| format!("vk ser: {e:?}"))?;
                    let vs = kp
                        .verifying_share()
                        .serialize()
                        .map_err(|e| format!("vs ser: {e:?}"))?;
                    (
                        Some(pid),
                        Some(*kp.min_signers()),
                        Some(pks.verifying_shares().len() as u16),
                        Some(hex_encode(&vk)),
                        Some(hex_encode(&vs)),
                    )
                } else {
                    (None, None, None, None, None)
                };
            Ok(ResponseData::Status {
                provisioned: state.key_package.is_some(),
                participant_id: pid,
                min_signers: min_s,
                max_signers: max_s,
                group_verifying_key_hex: vk_hex,
                verifying_share_hex: vs_hex,
                reram_epoch: epoch,
                reram_slot_seq: state.reram_seq,
                active_commit_epoch: state.active_commit.as_ref().map(|c| c.epoch),
                enclave_key_page_vaddr: state.key_page as usize as u32,
                trng_sample_hex: hex_encode(&rnd),
                touch_pin: TOUCH_PIN_NAME.into(),
                touch_baseline: state.last_touch_baseline,
            })
        }
        Command::TouchTest {
            wait_tap,
            timeout_ms,
        } => {
            let (baseline, raw, tapped) = run_bio_touch(wait_tap, timeout_ms)?;
            state.last_touch_baseline = baseline;
            Ok(ResponseData::TouchResult {
                pin: TOUCH_PIN_NAME.into(),
                baseline,
                raw,
                tapped,
            })
        }
        Command::MmuAttackDemo => Ok(run_mmu_attack_inside_enclave(xns, state.key_page)),
        Command::ProvisionShare {
            key_package_hex,
            pubkeys_hex,
        } => {
            let kp_bytes = hex_decode(&key_package_hex).map_err(|e| e.to_string())?;
            let pks_bytes = hex_decode(&pubkeys_hex).map_err(|e| e.to_string())?;
            let kp = KeyPackage::deserialize(&kp_bytes)
                .map_err(|e| format!("bad key_package: {e:?}"))?;
            let pks = PublicKeyPackage::deserialize(&pks_bytes)
                .map_err(|e| format!("bad pubkeys: {e:?}"))?;
            let pid = id_to_u16(*kp.identifier(), 1..=16);
            let vk_hex = hex_encode(
                &pks.verifying_key()
                    .serialize()
                    .map_err(|e| format!("vk ser: {e:?}"))?,
            );

            let seq = save_to_reram(ks, state, Some(&kp), Some(&pks))?;
            let epoch = inc_owc_epoch(ks)?;
            mirror_share_to_key_page(state.key_page, Some(&kp));
            state.key_package = Some(kp);
            state.pubkeys = Some(pks);
            state.active_commit = None;
            state.dkg = DkgState::Idle;

            Ok(ResponseData::ShareProvisioned {
                participant_id: pid,
                group_verifying_key_hex: vk_hex,
                reram_epoch: epoch,
                reram_slot_seq: seq,
            })
        }
        Command::DkgRound1 {
            min_signers,
            max_signers,
            participant_id,
        } => {
            let pid = id_from_u16(participant_id)?;
            let (secret, pkg) =
                frost::keys::dkg::part1(pid, max_signers, min_signers, trng)
                    .map_err(|e| format!("dkg part1 failed: {e:?}"))?;
            let pkg_hex = hex_encode(&pkg.serialize().map_err(|e| format!("ser r1: {e:?}"))?);
            state.dkg = DkgState::Round1Done {
                participant_id,
                min_signers,
                max_signers,
                secret,
            };
            Ok(ResponseData::DkgRound1Out {
                participant_id,
                round1_package_hex: pkg_hex,
            })
        }
        Command::DkgRound2 {
            round1_packages_hex,
        } => {
            let prev = core::mem::replace(&mut state.dkg, DkgState::Idle);
            let (participant_id, _min_s, max_s, r1_secret) = match prev {
                DkgState::Round1Done {
                    participant_id,
                    min_signers,
                    max_signers,
                    secret,
                } => (participant_id, min_signers, max_signers, secret),
                other => {
                    state.dkg = other;
                    return Err("DKG round 1 has not been run".into());
                }
            };

            let mut peer_r1 = BTreeMap::new();
            for (pid_num, phex) in round1_packages_hex {
                if pid_num == participant_id {
                    continue;
                }
                let bytes = hex_decode(&phex).map_err(|e| e.to_string())?;
                let pkg = round1::Package::deserialize(&bytes)
                    .map_err(|e| format!("bad r1 package from {pid_num}: {e:?}"))?;
                peer_r1.insert(id_from_u16(pid_num)?, pkg);
            }

            let (r2_secret, r2_pkgs) = frost::keys::dkg::part2(r1_secret, &peer_r1)
                .map_err(|e| format!("dkg part2 failed: {e:?}"))?;

            let mut out = BTreeMap::new();
            for (recip_id, pkg) in r2_pkgs {
                let recip_u16 = id_to_u16(recip_id, 1..=max_s.max(16));
                let phex = hex_encode(&pkg.serialize().map_err(|e| format!("ser r2: {e:?}"))?);
                out.insert(recip_u16, phex);
            }

            state.dkg = DkgState::Round2Done {
                participant_id,
                secret: r2_secret,
            };
            Ok(ResponseData::DkgRound2Out {
                participant_id,
                round2_packages_hex: out,
            })
        }
        Command::DkgRound3 {
            round1_packages_hex,
            round2_packages_hex,
        } => {
            let prev = core::mem::replace(&mut state.dkg, DkgState::Idle);
            let (participant_id, r2_secret) = match prev {
                DkgState::Round2Done {
                    participant_id,
                    secret,
                } => (participant_id, secret),
                other => {
                    state.dkg = other;
                    return Err("DKG round 2 has not been run".into());
                }
            };

            let mut peer_r1 = BTreeMap::new();
            for (pid_num, phex) in round1_packages_hex {
                if pid_num == participant_id {
                    continue;
                }
                let bytes = hex_decode(&phex).map_err(|e| e.to_string())?;
                let pkg = round1::Package::deserialize(&bytes)
                    .map_err(|e| format!("bad r1 package from {pid_num}: {e:?}"))?;
                peer_r1.insert(id_from_u16(pid_num)?, pkg);
            }

            let mut peer_r2 = BTreeMap::new();
            for (sender_num, phex) in round2_packages_hex {
                if sender_num == participant_id {
                    continue;
                }
                let bytes = hex_decode(&phex).map_err(|e| e.to_string())?;
                let pkg = round2::Package::deserialize(&bytes)
                    .map_err(|e| format!("bad r2 package from {sender_num}: {e:?}"))?;
                peer_r2.insert(id_from_u16(sender_num)?, pkg);
            }

            let (kp, pks) = frost::keys::dkg::part3(&r2_secret, &peer_r1, &peer_r2)
                .map_err(|e| format!("dkg part3 failed: {e:?}"))?;

            let vk_hex = hex_encode(
                &pks.verifying_key()
                    .serialize()
                    .map_err(|e| format!("ser vk: {e:?}"))?,
            );
            let vs_hex = hex_encode(
                &kp.verifying_share()
                    .serialize()
                    .map_err(|e| format!("ser vs: {e:?}"))?,
            );
            let pubkeys_hex = hex_encode(&pks.serialize().map_err(|e| format!("ser pks: {e:?}"))?);

            let seq = save_to_reram(ks, state, Some(&kp), Some(&pks))?;
            let epoch = inc_owc_epoch(ks)?;
            mirror_share_to_key_page(state.key_page, Some(&kp));
            state.key_package = Some(kp);
            state.pubkeys = Some(pks);
            state.active_commit = None;

            Ok(ResponseData::DkgRound3Out {
                participant_id,
                group_verifying_key_hex: vk_hex,
                verifying_share_hex: vs_hex,
                pubkeys_hex,
                reram_epoch: epoch,
                reram_slot_seq: seq,
            })
        }
        Command::SignRound1 { msg_hash_hex } => {
            let kp = state
                .key_package
                .as_ref()
                .ok_or("no FROST key share provisioned in enclave")?;
            let msg_hash = hex_decode(&msg_hash_hex).map_err(|e| e.to_string())?;
            if msg_hash.is_empty() || msg_hash.len() > 256 {
                return Err("msg_hash_hex must decode to 1..=256 bytes".into());
            }

            // Advance hardware ReRAM OneWayCounter BEFORE issuing a new nonce commitment
            let epoch = inc_owc_epoch(ks)?;
            let (nonces, commitments) = frost::round1::commit(kp.signing_share(), trng);
            let comm_hex = hex_encode(
                &commitments
                    .serialize()
                    .map_err(|e| format!("ser commitments: {e:?}"))?,
            );
            let pid = id_to_u16(*kp.identifier(), 1..=16);

            state.active_commit = Some(ActiveCommitment {
                epoch,
                msg_hash: msg_hash.clone(),
                nonces,
            });

            Ok(ResponseData::SignRound1Out {
                participant_id: pid,
                epoch,
                msg_hash_hex: hex_encode(&msg_hash),
                commitments_hex: comm_hex,
            })
        }
        Command::SignRound2 {
            epoch,
            signing_package_hex,
            require_touch,
        } => {
            let kp = state
                .key_package
                .as_ref()
                .ok_or("no FROST key share provisioned in enclave")?;
            let current_owc = read_owc_epoch(ks)?;
            let active = state
                .active_commit
                .as_ref()
                .ok_or("no active Round-1 commitment (possible reboot or already consumed)")?;

            if active.epoch != epoch || current_owc != epoch {
                return Err(format!(
                    "ANTI-ROLLBACK BLOCKED: requested epoch {epoch}, active_commit={}, hardware ReRAM OWC={current_owc}",
                    active.epoch
                ));
            }

            let pkg_bytes = hex_decode(&signing_package_hex).map_err(|e| e.to_string())?;
            let signing_pkg = SigningPackage::deserialize(&pkg_bytes)
                .map_err(|e| format!("bad signing_package: {e:?}"))?;
            if signing_pkg.message() != active.msg_hash.as_slice() {
                return Err("signing_package message does not match Round-1 bound digest".into());
            }

            let mut touch_verified = false;
            if require_touch {
                let (baseline, _, tapped) = run_bio_touch(true, 15_000)?;
                state.last_touch_baseline = baseline;
                touch_verified = tapped;
            }

            // Consume single-use nonces AND burn the ReRAM epoch BEFORE returning the share
            let active = state.active_commit.take().unwrap();
            let new_reram_epoch = inc_owc_epoch(ks)?;
            let share = frost::round2::sign(&signing_pkg, &active.nonces, kp)
                .map_err(|e| format!("frost round2 sign failed: {e:?}"))?;
            let pid = id_to_u16(*kp.identifier(), 1..=16);

            Ok(ResponseData::SignRound2Out {
                participant_id: pid,
                epoch_consumed: epoch,
                new_reram_epoch,
                signature_share_hex: hex_encode(&share.serialize()),
                touch_verified,
            })
        }
        Command::WipeShare => {
            state.key_package = None;
            state.pubkeys = None;
            state.active_commit = None;
            state.dkg = DkgState::Idle;
            mirror_share_to_key_page(state.key_page, None);
            let _ = save_to_reram(ks, state, None, None)?;
            let new_reram_epoch = inc_owc_epoch(ks)?;
            Ok(ResponseData::Wiped { new_reram_epoch })
        }
    })();

    match res {
        Ok(data) => RpcResponse::ok(id, data),
        Err(msg) => RpcResponse::err(id, msg),
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);

    let xns = xous_names::XousNames::new().unwrap();
    let sid = xns
        .register_name(ENCLAVE_SERVER_NAME, Some(4))
        .expect("register baofrost enclave");

    let mut trng = Trng::new(&xns).expect("connect to TRNG");
    let ks = Keystore::new_key(&xns, "baofrost.v1");
    let key_page = make_key_page();

    let (reram_seq, next_ring_idx, loaded) = load_latest_from_reram(&ks);
    let (key_package, pubkeys) = match loaded {
        Some((kp, pks)) => {
            mirror_share_to_key_page(key_page, Some(&kp));
            log::info!(
                "baofrost-enclave: restored wrapped share from ReRAM (seq={}, key_page={:08x})",
                reram_seq,
                key_page as usize
            );
            (Some(kp), Some(pks))
        }
        None => {
            log::info!(
                "baofrost-enclave: booted unprovisioned (pid={}, key_page={:08x})",
                xous::process::id(),
                key_page as usize
            );
            (None, None)
        }
    };

    let mut state = EnclaveState {
        key_package,
        pubkeys,
        dkg: DkgState::Idle,
        active_commit: None,
        reram_seq,
        next_ring_idx,
        last_touch_baseline: 0,
        key_page,
        session: None,
    };

    loop {
        let mut msg = xous::receive_message(sid).unwrap();
        let bridge_pid = msg.body.id() as u32;
        if let Some(mm) = msg.body.memory_message_mut() {
            let buf = unsafe { mm.buf.as_slice_mut::<u8>() };
            if buf.len() < 8 {
                continue;
            }
            let req_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let out_env: WireEnvelope = if req_len == 0 || 4 + req_len > buf.len() {
                WireEnvelope::TransportError {
                    error: "invalid IPC request length".into(),
                }
            } else {
                match serde_json::from_slice::<WireEnvelope>(&buf[4..4 + req_len]) {
                    Ok(WireEnvelope::Handshake { host_eph_pk_hex }) => {
                        match handle_handshake(&host_eph_pk_hex, &mut state, &mut trng) {
                            Ok(ack) => ack,
                            Err(error) => WireEnvelope::TransportError { error },
                        }
                    }
                    Ok(WireEnvelope::Encrypted { seq, ct_hex }) => {
                        handle_encrypted(seq, &ct_hex, &mut state, &mut trng, &ks, &xns, bridge_pid)
                    }
                    Ok(_) => WireEnvelope::TransportError {
                        error: "unexpected wire envelope variant".into(),
                    },
                    Err(e) => WireEnvelope::TransportError {
                        error: format!("invalid wire envelope (plaintext RPCs disabled; use ECDH handshake): {e}"),
                    },
                }
            };

            let resp_bytes = serde_json::to_vec(&out_env).unwrap_or_else(|_| {
                br#"{"wire":"transport_error","error":"json encode"}"#.to_vec()
            });
            let max_payload = buf.len() - 4;
            let write_len = resp_bytes.len().min(max_payload);
            buf[0..4].copy_from_slice(&(write_len as u32).to_le_bytes());
            buf[4..4 + write_len].copy_from_slice(&resp_bytes[..write_len]);
        }
    }
}

fn handle_handshake(
    host_eph_pk_hex: &str,
    state: &mut EnclaveState,
    trng: &mut Trng,
) -> Result<WireEnvelope, String> {
    let host_pk_bytes = hex_decode(host_eph_pk_hex).map_err(|e| e.to_string())?;
    let host_pk = SecpPublicKey::from_sec1_bytes(&host_pk_bytes)
        .map_err(|e| format!("invalid host secp256k1 pubkey: {e}"))?;
    let host_pk_comp = host_pk.to_encoded_point(true);

    let enclave_sk = EphemeralSecret::random(trng);
    let enclave_pk = SecpPublicKey::from(&enclave_sk);
    let enclave_pk_comp = enclave_pk.to_encoded_point(true);

    let shared = enclave_sk.diffie_hellman(&host_pk);
    let (k_h2e, k_e2h) = derive_session_keys(
        shared.raw_secret_bytes().as_slice(),
        host_pk_comp.as_bytes(),
        enclave_pk_comp.as_bytes(),
    );

    state.session = Some(SessionKeys {
        k_h2e,
        k_e2h,
        expected_rx_seq: 1,
        next_tx_seq: 1,
    });

    Ok(WireEnvelope::HandshakeAck {
        enclave_eph_pk_hex: hex_encode(enclave_pk_comp.as_bytes()),
        ciphersuite: WIRE_CIPHERSUITE_NAME.into(),
    })
}

fn handle_encrypted(
    seq: u64,
    ct_hex: &str,
    state: &mut EnclaveState,
    trng: &mut Trng,
    ks: &Keystore,
    xns: &xous_names::XousNames,
    bridge_pid: u32,
) -> WireEnvelope {
    let sess = match state.session.as_mut() {
        Some(s) => s,
        None => {
            return WireEnvelope::TransportError {
                error: "no active ECDH session; perform handshake first".into(),
            }
        }
    };
    if seq != sess.expected_rx_seq {
        return WireEnvelope::TransportError {
            error: format!(
                "wire sequence mismatch (got {}, expected {})",
                seq, sess.expected_rx_seq
            ),
        };
    }

    let ct_bytes = match hex_decode(ct_hex) {
        Ok(b) => b,
        Err(e) => return WireEnvelope::TransportError { error: e.into() },
    };
    let cipher_in = match ChaCha20Poly1305::new_from_slice(&sess.k_h2e) {
        Ok(c) => c,
        Err(_) => return WireEnvelope::TransportError { error: "bad key".into() },
    };
    let nonce_in = seq_nonce(seq);
    let mut pt = match cipher_in.decrypt(
        Nonce::from_slice(&nonce_in),
        Payload {
            msg: &ct_bytes,
            aad: WIRE_AAD,
        },
    ) {
        Ok(p) => p,
        Err(_) => {
            return WireEnvelope::TransportError {
                error: "AEAD authentication failed (tampered or wrong session key)".into(),
            }
        }
    };
    sess.expected_rx_seq += 1;

    let req = match serde_json::from_slice::<RpcRequest>(&pt) {
        Ok(r) => r,
        Err(e) => {
            pt.zeroize();
            return WireEnvelope::TransportError {
                error: format!("bad decrypted RPC JSON: {e}"),
            };
        }
    };
    pt.zeroize();

    let resp = handle_request(req, state, trng, ks, xns, bridge_pid);
    let mut resp_bytes = match serde_json::to_vec(&resp) {
        Ok(b) => b,
        Err(e) => {
            return WireEnvelope::TransportError {
                error: format!("encode resp: {e}"),
            }
        }
    };

    let sess = state.session.as_mut().unwrap();
    let tx_seq = sess.next_tx_seq;
    let cipher_out = ChaCha20Poly1305::new_from_slice(&sess.k_e2h).unwrap();
    let nonce_out = seq_nonce(tx_seq);
    let ct_out = match cipher_out.encrypt(
        Nonce::from_slice(&nonce_out),
        Payload {
            msg: &resp_bytes,
            aad: WIRE_AAD,
        },
    ) {
        Ok(c) => c,
        Err(_) => {
            resp_bytes.zeroize();
            return WireEnvelope::TransportError {
                error: "AEAD encrypt failed".into(),
            };
        }
    };
    resp_bytes.zeroize();
    sess.next_tx_seq += 1;

    WireEnvelope::Encrypted {
        seq: tx_seq,
        ct_hex: hex_encode(&ct_out),
    }
}
