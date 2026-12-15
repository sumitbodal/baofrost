use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;

use baofrost_proto::{hex_decode, hex_encode, WireEnvelope};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use frost_secp256k1 as frost;
use frost::{
    keys::{
        dkg::{round1, round2},
        IdentifierList, KeyPackage, PublicKeyPackage,
    },
    round1::{SigningCommitments, SigningNonces},
    round2::SignatureShare,
    Identifier, Signature, SigningPackage, VerifyingKey,
};
use k256::{
    elliptic_curve::sec1::ToEncodedPoint,
    PublicKey as SecpPublicKey, SecretKey as SecpSecretKey,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const WIRE_AAD: &[u8] = b"baofrost-usb-v1";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct HostState {
    min_signers: u16,
    max_signers: u16,
    /// Host co-signer shares (participant_id -> hex serialized KeyPackage)
    key_packages_hex: BTreeMap<u16, String>,
    pubkeys_hex: Option<String>,
    group_verifying_key_hex: Option<String>,
    /// Transient DKG state per host participant
    #[serde(default)]
    dkg_r1_secret_hex: BTreeMap<u16, String>,
    #[serde(default)]
    dkg_r1_public_hex: BTreeMap<u16, String>,
    #[serde(default)]
    dkg_r2_secret_hex: BTreeMap<u16, String>,
    /// Transient signing state per host participant
    #[serde(default)]
    sign_nonces_hex: BTreeMap<u16, String>,
    #[serde(default)]
    sign_commitments_hex: BTreeMap<u16, String>,
    /// Ephemeral ECDH + ChaCha20-Poly1305 USB wire session
    #[serde(default)]
    wire_eph_sk_hex: Option<String>,
    #[serde(default)]
    wire_eph_pk_hex: Option<String>,
    #[serde(default)]
    wire_k_h2e_hex: Option<String>,
    #[serde(default)]
    wire_k_e2h_hex: Option<String>,
    #[serde(default)]
    wire_tx_seq: u64,
    #[serde(default)]
    wire_rx_seq: u64,
}

fn load_state(path: &PathBuf) -> Result<HostState, String> {
    if !path.exists() {
        return Ok(HostState::default());
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read state: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("parse state: {e}"))
}

fn save_state(path: &PathBuf, state: &HostState) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
    }
    let raw = serde_json::to_string_pretty(state).map_err(|e| format!("serialize state: {e}"))?;
    fs::write(path, raw).map_err(|e| format!("write state: {e}"))
}

fn id_from_u16(id: u16) -> Result<Identifier, String> {
    Identifier::try_from(id).map_err(|e| format!("invalid participant id {id}: {e:?}"))
}

fn parse_commitments(hex_str: &str) -> Result<SigningCommitments, String> {
    let bytes = hex_decode(hex_str).map_err(|e| e.to_string())?;
    SigningCommitments::deserialize(&bytes).map_err(|e| format!("bad commitments: {e:?}"))
}

fn parse_sig_share(hex_str: &str) -> Result<SignatureShare, String> {
    let bytes = hex_decode(hex_str).map_err(|e| e.to_string())?;
    SignatureShare::deserialize(&bytes).map_err(|e| format!("bad sig share: {e:?}"))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "Usage: baofrost-host [--state <path>] <command> [args...]\n\
             Commands:\n  \
             dealer-keygen <min> <max>\n  \
             dkg-host-r1 <min> <max> <host_ids_csv>\n  \
             dkg-host-r2 <all_r1_json>\n  \
             dkg-host-r3 <all_r1_json> <r2_for_hosts_json>\n  \
             host-sign-r1 <host_ids_csv>\n  \
             build-signing-package <msg_hash_hex> <commitments_json>\n  \
             host-sign-r2 <signing_package_hex> <host_ids_csv>\n  \
             aggregate <signing_package_hex> <shares_json> [pubkeys_hex]\n  \
             verify <msg_hash_hex> <signature_hex> <group_pubkey_hex>\n  \
             hash-message <utf8_text>"
        );
        std::process::exit(2);
    }

    let mut idx = 1;
    let mut state_path = PathBuf::from("baofrost_host_state.json");
    if args.get(idx).map(|s| s.as_str()) == Some("--state") {
        idx += 1;
        state_path = PathBuf::from(args.get(idx).expect("missing state path"));
        idx += 1;
    }

    let cmd = args.get(idx).expect("missing command").as_str();
    let rest = &args[idx + 1..];

    let out = match cmd {
        "hash-message" => {
            let msg = rest.join(" ");
            let mut h = Sha256::new();
            h.update(msg.as_bytes());
            let digest = h.finalize();
            Ok(serde_json::json!({
                "ok": true,
                "message": msg,
                "msg_hash_hex": hex_encode(&digest),
            }))
        }
        "dealer-keygen" => handle_dealer_keygen(&state_path, rest),
        "dkg-host-r1" => handle_dkg_r1(&state_path, rest),
        "dkg-host-r2" => handle_dkg_r2(&state_path, rest),
        "dkg-host-r3" => handle_dkg_r3(&state_path, rest),
        "host-sign-r1" => handle_host_sign_r1(&state_path, rest),
        "build-signing-package" => handle_build_signing_package(rest),
        "host-sign-r2" => handle_host_sign_r2(&state_path, rest),
        "aggregate" => handle_aggregate(&state_path, rest),
        "verify" => handle_verify(rest),
        "session-init" => handle_session_init(&state_path),
        "session-finish" => handle_session_finish(&state_path, rest),
        "seal" => handle_seal(&state_path, rest),
        "open" => handle_open(&state_path, rest),
        _ => Err(format!("unknown command: {cmd}")),
    };

    match out {
        Ok(val) => println!("{}", serde_json::to_string(&val).unwrap()),
        Err(err) => {
            println!("{}", serde_json::json!({ "ok": false, "error": err }));
            std::process::exit(1);
        }
    }
}

fn handle_dealer_keygen(state_path: &PathBuf, rest: &[String]) -> Result<serde_json::Value, String> {
    let min: u16 = rest.first().and_then(|s| s.parse().ok()).unwrap_or(2);
    let max: u16 = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(3);
    let mut rng = OsRng;
    let (shares, pubkeys) =
        frost::keys::generate_with_dealer(max, min, IdentifierList::Default, &mut rng)
            .map_err(|e| format!("dealer keygen failed: {e:?}"))?;

    let pubkeys_bytes = pubkeys.serialize().map_err(|e| format!("serialize pubkeys: {e:?}"))?;
    let pubkeys_hex = hex_encode(&pubkeys_bytes);
    let vk_bytes = pubkeys
        .verifying_key()
        .serialize()
        .map_err(|e| format!("serialize vk: {e:?}"))?;
    let vk_hex = hex_encode(&vk_bytes);

    let mut state = HostState {
        min_signers: min,
        max_signers: max,
        pubkeys_hex: Some(pubkeys_hex.clone()),
        group_verifying_key_hex: Some(vk_hex.clone()),
        ..Default::default()
    };

    let mut dabao_key_package_hex = String::new();
    let dabao_id = id_from_u16(1)?;
    let mut host_ids = Vec::new();

    for (idx_num, (id, secret_share)) in (1u16..).zip(shares.into_iter()) {
        let kp = KeyPackage::try_from(secret_share)
            .map_err(|e| format!("invalid secret share: {e:?}"))?;
        let kp_hex = hex_encode(&kp.serialize().map_err(|e| format!("ser kp: {e:?}"))?);
        if id == dabao_id {
            dabao_key_package_hex = kp_hex;
        } else {
            // Derive numeric id matching IdentifierList::Default (1..=max)
            let mut found_num = idx_num;
            for cand in 2..=max {
                if id_from_u16(cand)? == id {
                    found_num = cand;
                    break;
                }
            }
            state.key_packages_hex.insert(found_num, kp_hex);
            host_ids.push(found_num);
        }
    }

    save_state(state_path, &state)?;
    Ok(serde_json::json!({
        "ok": true,
        "min_signers": min,
        "max_signers": max,
        "dabao_participant_id": 1,
        "dabao_key_package_hex": dabao_key_package_hex,
        "pubkeys_hex": pubkeys_hex,
        "group_verifying_key_hex": vk_hex,
        "host_participant_ids": host_ids,
    }))
}

fn parse_id_csv(csv: &str) -> Result<Vec<u16>, String> {
    csv.split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().parse::<u16>().map_err(|e| format!("bad id {s}: {e}")))
        .collect()
}

fn handle_dkg_r1(state_path: &PathBuf, rest: &[String]) -> Result<serde_json::Value, String> {
    let min: u16 = rest.first().and_then(|s| s.parse().ok()).unwrap_or(2);
    let max: u16 = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(3);
    let host_ids = parse_id_csv(rest.get(2).map(|s| s.as_str()).unwrap_or("2,3"))?;

    let mut state = HostState {
        min_signers: min,
        max_signers: max,
        ..Default::default()
    };

    let mut rng = OsRng;
    let mut out_packages = BTreeMap::new();
    for hid in host_ids {
        let id = id_from_u16(hid)?;
        let (sec, pkg) = frost::keys::dkg::part1(id, max, min, &mut rng)
            .map_err(|e| format!("dkg part1 for {hid}: {e:?}"))?;
        let sec_hex = hex_encode(&sec.serialize().map_err(|e| format!("ser r1 sec: {e:?}"))?);
        let pkg_hex = hex_encode(&pkg.serialize().map_err(|e| format!("ser r1 pkg: {e:?}"))?);
        state.dkg_r1_secret_hex.insert(hid, sec_hex);
        state.dkg_r1_public_hex.insert(hid, pkg_hex.clone());
        out_packages.insert(hid, pkg_hex);
    }

    save_state(state_path, &state)?;
    Ok(serde_json::json!({
        "ok": true,
        "min_signers": min,
        "max_signers": max,
        "round1_packages_hex": out_packages,
    }))
}

fn handle_dkg_r2(state_path: &PathBuf, rest: &[String]) -> Result<serde_json::Value, String> {
    let all_r1_json = rest.first().ok_or("missing all_r1_json")?;
    let all_r1_hex: BTreeMap<u16, String> =
        serde_json::from_str(all_r1_json).map_err(|e| format!("parse r1 json: {e}"))?;

    let mut state = load_state(state_path)?;
    let host_ids: Vec<u16> = state.dkg_r1_secret_hex.keys().copied().collect();
    if host_ids.is_empty() {
        return Err("no host DKG round1 state".into());
    }

    let mut decoded_r1 = BTreeMap::new();
    for (pid, phex) in &all_r1_hex {
        let bytes = hex_decode(phex).map_err(|e| e.to_string())?;
        let pkg = round1::Package::deserialize(&bytes)
            .map_err(|e| format!("bad r1 pkg from {pid}: {e:?}"))?;
        decoded_r1.insert(*pid, pkg);
    }

    let mut r2_out: BTreeMap<u16, BTreeMap<u16, String>> = BTreeMap::new();
    for hid in host_ids {
        let sec_hex = state.dkg_r1_secret_hex.get(&hid).ok_or("missing r1 secret")?;
        let sec_bytes = hex_decode(sec_hex).map_err(|e| e.to_string())?;
        let sec = round1::SecretPackage::deserialize(&sec_bytes)
            .map_err(|e| format!("bad r1 secret: {e:?}"))?;

        let mut peer_r1 = BTreeMap::new();
        for (&pid, pkg) in &decoded_r1 {
            if pid != hid {
                peer_r1.insert(id_from_u16(pid)?, pkg.clone());
            }
        }
        let (r2_sec, r2_pkgs) = frost::keys::dkg::part2(sec, &peer_r1)
            .map_err(|e| format!("dkg part2 for {hid}: {e:?}"))?;

        state.dkg_r2_secret_hex.insert(
            hid,
            hex_encode(&r2_sec.serialize().map_err(|e| format!("ser r2 sec: {e:?}"))?),
        );

        let mut per_recipient = BTreeMap::new();
        for (&recipient_id, pkg) in &r2_pkgs {
            let mut recip_u16 = 0u16;
            for &cand in all_r1_hex.keys() {
                if id_from_u16(cand)? == recipient_id {
                    recip_u16 = cand;
                    break;
                }
            }
            let phex = hex_encode(&pkg.serialize().map_err(|e| format!("ser r2 pkg: {e:?}"))?);
            per_recipient.insert(recip_u16, phex);
        }
        r2_out.insert(hid, per_recipient);
    }

    save_state(state_path, &state)?;
    Ok(serde_json::json!({
        "ok": true,
        "round2_packages_by_sender": r2_out,
    }))
}

fn handle_dkg_r3(state_path: &PathBuf, rest: &[String]) -> Result<serde_json::Value, String> {
    let all_r1_json = rest.first().ok_or("missing all_r1_json")?;
    let r2_for_hosts_json = rest.get(1).ok_or("missing r2_for_hosts_json")?;

    let all_r1_hex: BTreeMap<u16, String> =
        serde_json::from_str(all_r1_json).map_err(|e| format!("parse r1 json: {e}"))?;
    // Map: recipient_host_id -> { sender_id -> r2_package_hex }
    let r2_for_hosts: BTreeMap<u16, BTreeMap<u16, String>> =
        serde_json::from_str(r2_for_hosts_json).map_err(|e| format!("parse r2 json: {e}"))?;

    let mut state = load_state(state_path)?;
    let host_ids: Vec<u16> = state.dkg_r2_secret_hex.keys().copied().collect();

    let mut decoded_r1 = BTreeMap::new();
    for (pid, phex) in &all_r1_hex {
        let bytes = hex_decode(phex).map_err(|e| e.to_string())?;
        let pkg = round1::Package::deserialize(&bytes)
            .map_err(|e| format!("bad r1 pkg from {pid}: {e:?}"))?;
        decoded_r1.insert(*pid, pkg);
    }

    let mut last_pubkeys: Option<PublicKeyPackage> = None;
    let mut verifying_shares = BTreeMap::new();

    for hid in host_ids {
        let sec_hex = state.dkg_r2_secret_hex.get(&hid).ok_or("missing r2 secret")?;
        let sec_bytes = hex_decode(sec_hex).map_err(|e| e.to_string())?;
        let r2_sec = round2::SecretPackage::deserialize(&sec_bytes)
            .map_err(|e| format!("bad r2 secret: {e:?}"))?;

        let mut peer_r1 = BTreeMap::new();
        for (&pid, pkg) in &decoded_r1 {
            if pid != hid {
                peer_r1.insert(id_from_u16(pid)?, pkg.clone());
            }
        }

        let r2_map_hex = r2_for_hosts
            .get(&hid)
            .ok_or_else(|| format!("missing r2 packages for host {hid}"))?;
        let mut peer_r2 = BTreeMap::new();
        for (&sender_id, phex) in r2_map_hex {
            let bytes = hex_decode(phex).map_err(|e| e.to_string())?;
            let pkg = round2::Package::deserialize(&bytes)
                .map_err(|e| format!("bad r2 pkg from {sender_id}: {e:?}"))?;
            peer_r2.insert(id_from_u16(sender_id)?, pkg);
        }

        let (kp, pubkeys) = frost::keys::dkg::part3(&r2_sec, &peer_r1, &peer_r2)
            .map_err(|e| format!("dkg part3 for {hid}: {e:?}"))?;
        state.key_packages_hex.insert(
            hid,
            hex_encode(&kp.serialize().map_err(|e| format!("ser kp: {e:?}"))?),
        );
        verifying_shares.insert(
            hid,
            hex_encode(&kp.verifying_share().serialize().map_err(|e| format!("ser vs: {e:?}"))?),
        );
        last_pubkeys = Some(pubkeys);
    }

    let pubkeys = last_pubkeys.ok_or("no host participants finalized")?;
    let pubkeys_hex = hex_encode(&pubkeys.serialize().map_err(|e| format!("ser pubkeys: {e:?}"))?);
    let vk_hex = hex_encode(
        &pubkeys
            .verifying_key()
            .serialize()
            .map_err(|e| format!("ser vk: {e:?}"))?,
    );
    state.pubkeys_hex = Some(pubkeys_hex.clone());
    state.group_verifying_key_hex = Some(vk_hex.clone());
    state.dkg_r1_secret_hex.clear();
    state.dkg_r1_public_hex.clear();
    state.dkg_r2_secret_hex.clear();

    save_state(state_path, &state)?;
    Ok(serde_json::json!({
        "ok": true,
        "group_verifying_key_hex": vk_hex,
        "pubkeys_hex": pubkeys_hex,
        "host_verifying_shares_hex": verifying_shares,
    }))
}

fn handle_host_sign_r1(state_path: &PathBuf, rest: &[String]) -> Result<serde_json::Value, String> {
    let host_ids = parse_id_csv(rest.first().map(|s| s.as_str()).unwrap_or("2"))?;
    let mut state = load_state(state_path)?;
    let mut rng = OsRng;
    let mut out_commitments = BTreeMap::new();

    for hid in host_ids {
        let kp_hex = state
            .key_packages_hex
            .get(&hid)
            .ok_or_else(|| format!("host participant {hid} not provisioned"))?;
        let kp_bytes = hex_decode(kp_hex).map_err(|e| e.to_string())?;
        let kp = KeyPackage::deserialize(&kp_bytes).map_err(|e| format!("bad kp: {e:?}"))?;

        let (nonces, commitments) = frost::round1::commit(kp.signing_share(), &mut rng);
        state.sign_nonces_hex.insert(
            hid,
            hex_encode(&nonces.serialize().map_err(|e| format!("ser nonces: {e:?}"))?),
        );
        let comm_hex = hex_encode(
            &commitments
                .serialize()
                .map_err(|e| format!("ser comm: {e:?}"))?,
        );
        state.sign_commitments_hex.insert(hid, comm_hex.clone());
        out_commitments.insert(hid, comm_hex);
    }

    save_state(state_path, &state)?;
    Ok(serde_json::json!({
        "ok": true,
        "commitments_hex": out_commitments,
    }))
}

fn handle_build_signing_package(rest: &[String]) -> Result<serde_json::Value, String> {
    let msg_hash_hex = rest.first().ok_or("missing msg_hash_hex")?;
    let comms_json = rest.get(1).ok_or("missing commitments_json")?;
    let msg_bytes = hex_decode(msg_hash_hex).map_err(|e| e.to_string())?;
    let comms_map_hex: BTreeMap<u16, String> =
        serde_json::from_str(comms_json).map_err(|e| format!("parse commitments json: {e}"))?;

    let mut commitments_map = BTreeMap::new();
    for (pid, chex) in comms_map_hex {
        commitments_map.insert(id_from_u16(pid)?, parse_commitments(&chex)?);
    }

    let pkg = SigningPackage::new(commitments_map, &msg_bytes);
    let pkg_hex = hex_encode(&pkg.serialize().map_err(|e| format!("ser signing pkg: {e:?}"))?);
    Ok(serde_json::json!({
        "ok": true,
        "signing_package_hex": pkg_hex,
    }))
}

fn handle_host_sign_r2(state_path: &PathBuf, rest: &[String]) -> Result<serde_json::Value, String> {
    let pkg_hex = rest.first().ok_or("missing signing_package_hex")?;
    let host_ids = parse_id_csv(rest.get(1).map(|s| s.as_str()).unwrap_or("2"))?;
    let pkg_bytes = hex_decode(pkg_hex).map_err(|e| e.to_string())?;
    let pkg = SigningPackage::deserialize(&pkg_bytes)
        .map_err(|e| format!("bad signing package: {e:?}"))?;

    let mut state = load_state(state_path)?;
    let mut shares = BTreeMap::new();

    for hid in host_ids {
        let kp_hex = state
            .key_packages_hex
            .get(&hid)
            .ok_or_else(|| format!("host participant {hid} not provisioned"))?;
        let kp = KeyPackage::deserialize(&hex_decode(kp_hex).map_err(|e| e.to_string())?)
            .map_err(|e| format!("bad kp: {e:?}"))?;

        let nonces_hex = state
            .sign_nonces_hex
            .remove(&hid)
            .ok_or_else(|| format!("missing round1 nonce for host {hid}"))?;
        let nonces = SigningNonces::deserialize(&hex_decode(&nonces_hex).map_err(|e| e.to_string())?)
            .map_err(|e| format!("bad nonces: {e:?}"))?;

        let share = frost::round2::sign(&pkg, &nonces, &kp)
            .map_err(|e| format!("host {hid} sign failed: {e:?}"))?;
        shares.insert(hid, hex_encode(&share.serialize()));
    }

    save_state(state_path, &state)?;
    Ok(serde_json::json!({
        "ok": true,
        "signature_shares_hex": shares,
    }))
}

fn handle_aggregate(state_path: &PathBuf, rest: &[String]) -> Result<serde_json::Value, String> {
    let pkg_hex = rest.first().ok_or("missing signing_package_hex")?;
    let shares_json = rest.get(1).ok_or("missing shares_json")?;
    let pkg = SigningPackage::deserialize(&hex_decode(pkg_hex).map_err(|e| e.to_string())?)
        .map_err(|e| format!("bad signing package: {e:?}"))?;

    let shares_map_hex: BTreeMap<u16, String> =
        serde_json::from_str(shares_json).map_err(|e| format!("parse shares json: {e}"))?;
    let mut shares = BTreeMap::new();
    for (pid, shex) in shares_map_hex {
        shares.insert(id_from_u16(pid)?, parse_sig_share(&shex)?);
    }

    let pubkeys_hex = if let Some(h) = rest.get(2) {
        h.clone()
    } else {
        let state = load_state(state_path)?;
        state.pubkeys_hex.ok_or("no pubkeys_hex in state")?
    };
    let pubkeys =
        PublicKeyPackage::deserialize(&hex_decode(&pubkeys_hex).map_err(|e| e.to_string())?)
            .map_err(|e| format!("bad pubkeys: {e:?}"))?;

    let group_sig = frost::aggregate(&pkg, &shares, &pubkeys)
        .map_err(|e| format!("aggregate failed: {e:?}"))?;
    let sig_bytes = group_sig
        .serialize()
        .map_err(|e| format!("serialize sig: {e:?}"))?;
    let vk = pubkeys.verifying_key();
    let vk_bytes = vk.serialize().map_err(|e| format!("serialize vk: {e:?}"))?;
    let verified = vk.verify(pkg.message(), &group_sig).is_ok();

    Ok(serde_json::json!({
        "ok": true,
        "signature_hex": hex_encode(&sig_bytes),
        "group_verifying_key_hex": hex_encode(&vk_bytes),
        "verified": verified,
    }))
}

fn handle_verify(rest: &[String]) -> Result<serde_json::Value, String> {
    let msg_hash_hex = rest.first().ok_or("missing msg_hash_hex")?;
    let sig_hex = rest.get(1).ok_or("missing signature_hex")?;
    let vk_hex = rest.get(2).ok_or("missing group_pubkey_hex")?;

    let msg_bytes = hex_decode(msg_hash_hex).map_err(|e| e.to_string())?;
    let sig_bytes = hex_decode(sig_hex).map_err(|e| e.to_string())?;
    let vk_bytes = hex_decode(vk_hex).map_err(|e| e.to_string())?;

    let sig = Signature::deserialize(&sig_bytes).map_err(|e| format!("bad signature: {e:?}"))?;
    let vk = VerifyingKey::deserialize(&vk_bytes).map_err(|e| format!("bad pubkey: {e:?}"))?;
    let valid = vk.verify(&msg_bytes, &sig).is_ok();

    Ok(serde_json::json!({
        "ok": true,
        "valid": valid,
    }))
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

fn handle_session_init(state_path: &PathBuf) -> Result<serde_json::Value, String> {
    let mut state = load_state(state_path)?;
    let sk = SecpSecretKey::random(&mut OsRng);
    let pk = sk.public_key();
    let pk_comp = pk.to_encoded_point(true);

    let sk_hex = hex_encode(&sk.to_bytes());
    let pk_hex = hex_encode(pk_comp.as_bytes());
    state.wire_eph_sk_hex = Some(sk_hex);
    state.wire_eph_pk_hex = Some(pk_hex.clone());
    state.wire_k_h2e_hex = None;
    state.wire_k_e2h_hex = None;
    state.wire_tx_seq = 0;
    state.wire_rx_seq = 0;
    save_state(state_path, &state)?;

    let env = WireEnvelope::Handshake {
        host_eph_pk_hex: pk_hex.clone(),
    };
    Ok(serde_json::json!({
        "ok": true,
        "host_eph_pk_hex": pk_hex,
        "handshake_json": serde_json::to_string(&env).unwrap(),
    }))
}

fn handle_session_finish(state_path: &PathBuf, rest: &[String]) -> Result<serde_json::Value, String> {
    let enclave_pk_hex = rest.first().ok_or("missing enclave_eph_pk_hex")?;
    let mut state = load_state(state_path)?;
    let sk_hex = state
        .wire_eph_sk_hex
        .take()
        .ok_or("no pending session-init state")?;
    let host_pk_hex = state
        .wire_eph_pk_hex
        .as_ref()
        .ok_or("missing host_eph_pk_hex")?;

    let sk_bytes = hex_decode(&sk_hex).map_err(|e| e.to_string())?;
    let sk = SecpSecretKey::from_slice(&sk_bytes).map_err(|e| format!("bad host sk: {e}"))?;
    let host_pk_bytes = hex_decode(host_pk_hex).map_err(|e| e.to_string())?;

    let enc_pk_bytes = hex_decode(enclave_pk_hex).map_err(|e| e.to_string())?;
    let enc_pk =
        SecpPublicKey::from_sec1_bytes(&enc_pk_bytes).map_err(|e| format!("bad enclave pk: {e}"))?;
    let enc_pk_comp = enc_pk.to_encoded_point(true);

    let shared = k256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), enc_pk.as_affine());
    let (k_h2e, k_e2h) = derive_session_keys(
        shared.raw_secret_bytes().as_slice(),
        &host_pk_bytes,
        enc_pk_comp.as_bytes(),
    );

    state.wire_k_h2e_hex = Some(hex_encode(&k_h2e));
    state.wire_k_e2h_hex = Some(hex_encode(&k_e2h));
    state.wire_tx_seq = 1;
    state.wire_rx_seq = 1;
    save_state(state_path, &state)?;

    Ok(serde_json::json!({
        "ok": true,
        "ciphersuite": "secp256k1-ECDH + ChaCha20-Poly1305",
    }))
}

fn handle_seal(state_path: &PathBuf, rest: &[String]) -> Result<serde_json::Value, String> {
    let plaintext = rest.first().ok_or("missing plaintext json")?;
    let mut state = load_state(state_path)?;
    let k_hex = state
        .wire_k_h2e_hex
        .as_ref()
        .ok_or("wire session not established")?;
    let k_bytes = hex_decode(k_hex).map_err(|e| e.to_string())?;
    let cipher = ChaCha20Poly1305::new_from_slice(&k_bytes).map_err(|_| "bad key")?;

    let seq = state.wire_tx_seq;
    let nonce = seq_nonce(seq);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_bytes(),
                aad: WIRE_AAD,
            },
        )
        .map_err(|_| "encrypt failed")?;

    state.wire_tx_seq += 1;
    save_state(state_path, &state)?;

    let env = WireEnvelope::Encrypted {
        seq,
        ct_hex: hex_encode(&ct),
    };
    Ok(serde_json::json!({
        "ok": true,
        "seq": seq,
        "envelope_json": serde_json::to_string(&env).unwrap(),
    }))
}

fn handle_open(state_path: &PathBuf, rest: &[String]) -> Result<serde_json::Value, String> {
    let env_json = rest.first().ok_or("missing envelope json")?;
    let env: WireEnvelope =
        serde_json::from_str(env_json).map_err(|e| format!("bad wire envelope: {e}"))?;

    match env {
        WireEnvelope::Encrypted { seq, ct_hex } => {
            let mut state = load_state(state_path)?;
            if seq != state.wire_rx_seq {
                return Err(format!(
                    "wire rx sequence mismatch (got {seq}, expected {})",
                    state.wire_rx_seq
                ));
            }
            let k_hex = state
                .wire_k_e2h_hex
                .as_ref()
                .ok_or("wire session not established")?;
            let k_bytes = hex_decode(k_hex).map_err(|e| e.to_string())?;
            let cipher = ChaCha20Poly1305::new_from_slice(&k_bytes).map_err(|_| "bad key")?;
            let ct = hex_decode(&ct_hex).map_err(|e| e.to_string())?;
            let nonce = seq_nonce(seq);
            let pt = cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &ct,
                        aad: WIRE_AAD,
                    },
                )
                .map_err(|_| "AEAD tag verification failed")?;

            state.wire_rx_seq += 1;
            save_state(state_path, &state)?;

            let payload: serde_json::Value =
                serde_json::from_slice(&pt).map_err(|e| format!("bad decrypted json: {e}"))?;
            Ok(serde_json::json!({
                "ok": true,
                "seq": seq,
                "payload": payload,
            }))
        }
        WireEnvelope::TransportError { error } => Err(format!("enclave transport error: {error}")),
        _ => Err("unexpected wire envelope type".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frost_2_of_3_dkg_and_sign_roundtrip() {
        let mut rng = OsRng;
        let ids: [u16; 3] = [1, 2, 3];
        let mut r1_sec = BTreeMap::new();
        let mut r1_pkg = BTreeMap::new();
        for &pid in &ids {
            let (s, p) = frost::keys::dkg::part1(id_from_u16(pid).unwrap(), 3, 2, &mut rng).unwrap();
            r1_sec.insert(pid, s);
            r1_pkg.insert(pid, p);
        }

        let mut r2_sec = BTreeMap::new();
        let mut r2_inbox: BTreeMap<u16, BTreeMap<Identifier, round2::Package>> = BTreeMap::new();
        for &sender in &ids {
            let mut peers = BTreeMap::new();
            for (&pid, p) in &r1_pkg {
                if pid != sender {
                    peers.insert(id_from_u16(pid).unwrap(), p.clone());
                }
            }
            let (s2, out) = frost::keys::dkg::part2(r1_sec.remove(&sender).unwrap(), &peers).unwrap();
            r2_sec.insert(sender, s2);
            for (recip_id, pkg) in out {
                for &cand in &ids {
                    if id_from_u16(cand).unwrap() == recip_id {
                        r2_inbox
                            .entry(cand)
                            .or_default()
                            .insert(id_from_u16(sender).unwrap(), pkg.clone());
                    }
                }
            }
        }

        let mut kps = BTreeMap::new();
        let mut pks = None;
        for &pid in &ids {
            let mut peer_r1 = BTreeMap::new();
            for (&other, p) in &r1_pkg {
                if other != pid {
                    peer_r1.insert(id_from_u16(other).unwrap(), p.clone());
                }
            }
            let (kp, pubpkg) =
                frost::keys::dkg::part3(&r2_sec[&pid], &peer_r1, &r2_inbox[&pid]).unwrap();
            kps.insert(pid, kp);
            pks = Some(pubpkg);
        }
        let pubkeys = pks.unwrap();

        // Sign with participant 1 (Dabao) + participant 2 (Host)
        let msg = b"BaoFROST test message digest 32b";
        let (n1, c1) = frost::round1::commit(kps[&1].signing_share(), &mut rng);
        let (n2, c2) = frost::round1::commit(kps[&2].signing_share(), &mut rng);

        let mut comms = BTreeMap::new();
        comms.insert(id_from_u16(1).unwrap(), c1);
        comms.insert(id_from_u16(2).unwrap(), c2);
        let sp = SigningPackage::new(comms, msg);

        let s1 = frost::round2::sign(&sp, &n1, &kps[&1]).unwrap();
        let s2 = frost::round2::sign(&sp, &n2, &kps[&2]).unwrap();
        let mut shares = BTreeMap::new();
        shares.insert(id_from_u16(1).unwrap(), s1);
        shares.insert(id_from_u16(2).unwrap(), s2);

        let sig = frost::aggregate(&sp, &shares, &pubkeys).unwrap();
        assert!(pubkeys.verifying_key().verify(msg, &sig).is_ok());
        assert!(pubkeys.verifying_key().verify(b"tampered", &sig).is_err());
    }

    #[test]
    fn single_share_cannot_forge_2_of_3() {
        let mut rng = OsRng;
        let (shares, pubkeys) =
            frost::keys::generate_with_dealer(3, 2, IdentifierList::Default, &mut rng).unwrap();
        let kp1 = KeyPackage::try_from(shares[&id_from_u16(1).unwrap()].clone()).unwrap();
        let kp2 = KeyPackage::try_from(shares[&id_from_u16(2).unwrap()].clone()).unwrap();
        let msg = b"unauthorized host spend";

        // Case 1: Host attempts Round 2 with only 1 commitment -> blocked by FROST min_signers check
        let (n2, c2) = frost::round1::commit(kp2.signing_share(), &mut rng);
        let mut comms_one = BTreeMap::new();
        comms_one.insert(id_from_u16(2).unwrap(), c2);
        let sp_one = SigningPackage::new(comms_one, msg);
        assert!(frost::round2::sign(&sp_one, &n2, &kp2).is_err());

        // Case 2: Even with 2 commitments present, aggregating with only Host's signature share fails
        let (_n1, c1) = frost::round1::commit(kp1.signing_share(), &mut rng);
        let (n2_b, c2_b) = frost::round1::commit(kp2.signing_share(), &mut rng);
        let mut comms_two = BTreeMap::new();
        comms_two.insert(id_from_u16(1).unwrap(), c1);
        comms_two.insert(id_from_u16(2).unwrap(), c2_b);
        let sp_two = SigningPackage::new(comms_two, msg);
        let s2 = frost::round2::sign(&sp_two, &n2_b, &kp2).unwrap();
        let mut sig_shares = BTreeMap::new();
        sig_shares.insert(id_from_u16(2).unwrap(), s2);
        assert!(frost::aggregate(&sp_two, &sig_shares, &pubkeys).is_err());
    }

    #[test]
    fn proto_json_roundtrip() {
        let req = baofrost_proto::RpcRequest {
            id: 42,
            cmd: baofrost_proto::Command::SignRound1 {
                msg_hash_hex: "aa".repeat(32),
            },
        };
        let encoded = serde_json::to_string(&req).unwrap();
        let decoded: baofrost_proto::RpcRequest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.id, 42);
    }

    #[test]
    fn ecdh_chacha20poly1305_tunnel_roundtrip() {
        let h_sk = SecpSecretKey::random(&mut OsRng);
        let h_pk = h_sk.public_key().to_encoded_point(true);
        let e_sk = SecpSecretKey::random(&mut OsRng);
        let e_pk = e_sk.public_key().to_encoded_point(true);

        let sh_h = k256::ecdh::diffie_hellman(
            h_sk.to_nonzero_scalar(),
            SecpPublicKey::from_sec1_bytes(e_pk.as_bytes()).unwrap().as_affine(),
        );
        let sh_e = k256::ecdh::diffie_hellman(
            e_sk.to_nonzero_scalar(),
            SecpPublicKey::from_sec1_bytes(h_pk.as_bytes()).unwrap().as_affine(),
        );
        let (h2e_1, e2h_1) = derive_session_keys(sh_h.raw_secret_bytes(), h_pk.as_bytes(), e_pk.as_bytes());
        let (h2e_2, e2h_2) = derive_session_keys(sh_e.raw_secret_bytes(), h_pk.as_bytes(), e_pk.as_bytes());
        assert_eq!(h2e_1, h2e_2);
        assert_eq!(e2h_1, e2h_2);

        let c_tx = ChaCha20Poly1305::new_from_slice(&h2e_1).unwrap();
        let c_rx = ChaCha20Poly1305::new_from_slice(&h2e_2).unwrap();
        let n = seq_nonce(1);
        let mut ct = c_tx
            .encrypt(Nonce::from_slice(&n), Payload { msg: b"secret-share", aad: WIRE_AAD })
            .unwrap();
        assert_eq!(
            c_rx.decrypt(Nonce::from_slice(&n), Payload { msg: &ct, aad: WIRE_AAD }).unwrap(),
            b"secret-share"
        );
        // Tampered ciphertext must fail AEAD verification
        ct[0] ^= 0xff;
        assert!(c_rx.decrypt(Nonce::from_slice(&n), Payload { msg: &ct, aad: WIRE_AAD }).is_err());
    }
}
