use keystore::Keystore;
use usb_bao1x::UsbHid;

const ENCLAVE_SERVER_NAME: &str = "_BaoFROST Enclave_";
const IPC_BUF_SIZE: usize = 8192; // 2 pages

fn send_usb_line(usb: &UsbHid, line: &str) {
    let mut bytes = Vec::with_capacity(line.len() + 1);
    bytes.extend_from_slice(line.as_bytes());
    if !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    for chunk in bytes.chunks(2048) {
        let _ = usb.serial_send(chunk);
    }
    let _ = usb.serial_flush();
}

/// Blindly relays raw JSON/ciphertext frames to `baofrost-enclave` without parsing or decrypting.
fn relay_to_enclave(
    enclave_conn: xous::CID,
    ipc_page: &mut xous::MemoryRange,
    raw_line: &str,
) -> String {
    let req_bytes = raw_line.as_bytes();
    if req_bytes.is_empty() || 4 + req_bytes.len() > IPC_BUF_SIZE {
        return r#"{"wire":"transport_error","error":"frame exceeds 8 KiB IPC buffer"}"#.into();
    }

    {
        let slice = unsafe { ipc_page.as_slice_mut::<u8>() };
        slice[0..4].copy_from_slice(&(req_bytes.len() as u32).to_le_bytes());
        slice[4..4 + req_bytes.len()].copy_from_slice(req_bytes);
    }

    let msg = xous::Message::new_lend_mut(xous::process::id() as usize, *ipc_page, None, None);
    if let Err(e) = xous::send_message(enclave_conn, msg) {
        return format!(r#"{{"wire":"transport_error","error":"enclave IPC error: {:?}"}}"#, e);
    }

    let slice = unsafe { ipc_page.as_slice::<u8>() };
    let resp_len = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
    if resp_len == 0 || 4 + resp_len > IPC_BUF_SIZE {
        return r#"{"wire":"transport_error","error":"invalid enclave IPC response length"}"#.into();
    }
    String::from_utf8_lossy(&slice[4..4 + resp_len]).into_owned()
}

fn handle_line(
    line: &str,
    usb: &UsbHid,
    xns: &xous_names::XousNames,
    ks: &Keystore,
    enclave_conn: xous::CID,
    ipc_page: &mut xous::MemoryRange,
) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }

    // Encrypted wire envelopes & ECDH handshakes pass blindly straight to baofrost-enclave.
    if trimmed.starts_with('{') {
        let resp_json = relay_to_enclave(enclave_conn, ipc_page, trimmed);
        send_usb_line(usb, &resp_json);
        return;
    }

    // Minimal maintenance CLI (plain text only)
    let mut parts = trimmed.split_whitespace();
    let verb = parts.next().unwrap_or("");
    let arg = parts.next().unwrap_or("");
    match verb {
        "help" => {
            send_usb_line(
                usb,
                "BaoFROST Blind USB Relay | Maintenance: help, bootwait [on|off], reboot | Protocol: ECDH + ChaCha20-Poly1305 JSON envelopes.",
            );
        }
        "bootwait" => match arg {
            "on" | "enable" => {
                let prev = ks.bootwait(Some(true)).unwrap_or(false);
                send_usb_line(usb, &format!("bootwait enabled (was {})", prev));
            }
            "off" | "disable" => {
                let prev = ks.bootwait(Some(false)).unwrap_or(false);
                send_usb_line(usb, &format!("bootwait disabled (was {})", prev));
            }
            _ => {
                let cur = ks.bootwait(None).unwrap_or(false);
                send_usb_line(usb, &format!("bootwait={}", cur));
            }
        },
        "reboot" => {
            send_usb_line(usb, "rebooting SoC...");
            if let Ok(sr) = xous_api_susres::Susres::new_without_hook(xns) {
                let _ = sr.reboot(true);
            }
        }
        _ => {
            send_usb_line(
                usb,
                "Plaintext RPCs disabled. Use ECDH + ChaCha20-Poly1305 dashboard or 'help'/'reboot'.",
            );
        }
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("baofrost blind USB relay starting, PID={}", xous::process::id());

    let tt = ticktimer::Ticktimer::new().unwrap();
    tt.sleep_ms(500).ok();

    let xns = xous_names::XousNames::new().unwrap();
    let enclave_conn = xns
        .request_connection_blocking(ENCLAVE_SERVER_NAME)
        .expect("connect to BaoFROST enclave");
    let ks = Keystore::new(&xns);
    let usb = UsbHid::new();

    let mut ipc_page = xous::map_memory(
        None,
        None,
        IPC_BUF_SIZE,
        xous::MemoryFlags::R | xous::MemoryFlags::W,
    )
    .expect("allocate IPC page");

    send_usb_line(
        &usb,
        r#"{"event":"ready","device":"BaoFROST","transport":"secp256k1-ECDH+ChaCha20-Poly1305"}"#,
    );

    loop {
        let chunk = usb.serial_wait_ascii(Some('\n'));
        for line in chunk.split('\n') {
            handle_line(line, &usb, &xns, &ks, enclave_conn, &mut ipc_page);
        }
    }
}
