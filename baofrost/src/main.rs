use baofrost_proto::{Command, ResponseData, RpcRequest, RpcResponse};
use keystore::Keystore;
use usb_bao1x::UsbHid;

const ENCLAVE_SERVER_NAME: &str = "_BaoFROST Enclave_";
const SANDBOX_SERVER_NAME: &str = "_BaoFROST Sandbox_";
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

fn call_enclave(
    enclave_conn: xous::CID,
    ipc_page: &mut xous::MemoryRange,
    req: &RpcRequest,
) -> RpcResponse {
    let req_bytes = match serde_json::to_vec(req) {
        Ok(b) => b,
        Err(e) => return RpcResponse::err(req.id, format!("encode req: {e}")),
    };
    if 4 + req_bytes.len() > IPC_BUF_SIZE {
        return RpcResponse::err(req.id, "request exceeds 8 KiB IPC buffer");
    }

    {
        let slice = unsafe { ipc_page.as_slice_mut::<u8>() };
        slice[0..4].copy_from_slice(&(req_bytes.len() as u32).to_le_bytes());
        slice[4..4 + req_bytes.len()].copy_from_slice(&req_bytes);
    }

    // Clone the MemoryRange descriptor by recreating from raw ptr/len is unsafe; pass a duplicate handle?
    // Instead, allocate per-call or keep raw ptr/len. Since xous::MemoryRange is Copy in xous 0.9.71, copy it!
    let msg = xous::Message::new_lend_mut(1, *ipc_page, None, None);
    if let Err(e) = xous::send_message(enclave_conn, msg) {
        return RpcResponse::err(req.id, format!("enclave IPC error: {e:?}"));
    }

    let slice = unsafe { ipc_page.as_slice::<u8>() };
    let resp_len = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
    if resp_len == 0 || 4 + resp_len > IPC_BUF_SIZE {
        return RpcResponse::err(req.id, "invalid enclave IPC response length");
    }
    match serde_json::from_slice::<RpcResponse>(&slice[4..4 + resp_len]) {
        Ok(mut r) => {
            if let Some(ResponseData::Pong { app_pid, .. }) = r.result.as_mut() {
                *app_pid = xous::process::id();
            }
            r
        }
        Err(e) => RpcResponse::err(req.id, format!("decode enclave resp: {e}")),
    }
}

fn run_mmu_attack_demo(
    req_id: u64,
    xns: &xous_names::XousNames,
    enclave_conn: xous::CID,
    ipc_page: &mut xous::MemoryRange,
) -> RpcResponse {
    // 1. Ask enclave for the virtual address of its isolated key page
    let status_resp = call_enclave(
        enclave_conn,
        ipc_page,
        &RpcRequest {
            id: req_id,
            cmd: Command::MmuAttackDemo,
        },
    );
    let target_vaddr = match status_resp.result {
        Some(ResponseData::MmuAttackResult { target_vaddr, .. }) => target_vaddr,
        _ => return RpcResponse::err(req_id, "failed to get enclave key page address"),
    };

    // 2. Connect to sandbox (if still alive; if it already died on a prior MMU fault, report cleanly)
    let mut attacker_survived = false;
    let detail = match xns.request_connection(SANDBOX_SERVER_NAME) {
        Ok(sb_conn) => {
            match xous::send_message(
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
            }
        }
        Err(_) => format!(
            "sandbox process already terminated by Sv39 MMU on earlier attack against 0x{:08x}",
            target_vaddr
        ),
    };

    // 3. Verify enclave is completely healthy and still responds
    let ping = call_enclave(
        enclave_conn,
        ipc_page,
        &RpcRequest {
            id: req_id,
            cmd: Command::Ping,
        },
    );
    let enclave_intact = ping.ok;

    RpcResponse::ok(
        req_id,
        ResponseData::MmuAttackResult {
            target_vaddr,
            attacker_survived,
            enclave_intact,
            detail,
        },
    )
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

    if trimmed.starts_with('{') {
        let resp = match serde_json::from_str::<RpcRequest>(trimmed) {
            Ok(req) => match req.cmd {
                Command::MmuAttackDemo => {
                    run_mmu_attack_demo(req.id, xns, enclave_conn, ipc_page)
                }
                _ => call_enclave(enclave_conn, ipc_page, &req),
            },
            Err(e) => RpcResponse::err(0, format!("invalid JSON request: {e}")),
        };
        let json = serde_json::to_string(&resp)
            .unwrap_or_else(|_| r#"{"id":0,"ok":false,"error":"serialize error"}"#.into());
        send_usb_line(usb, &json);
        return;
    }

    // Human-readable serial CLI fallback (useful in serial monitors & flash scripts)
    let mut parts = trimmed.split_whitespace();
    let verb = parts.next().unwrap_or("");
    let arg = parts.next().unwrap_or("");
    match verb {
        "help" => {
            send_usb_line(
                usb,
                "BaoFROST USB Console | Commands: help, ping, status, touch, mmu, bootwait [on|off], reboot | Or send JSON-RPC lines.",
            );
        }
        "ping" => {
            let r = call_enclave(
                enclave_conn,
                ipc_page,
                &RpcRequest {
                    id: 1,
                    cmd: Command::Ping,
                },
            );
            send_usb_line(usb, &serde_json::to_string(&r).unwrap());
        }
        "status" => {
            let r = call_enclave(
                enclave_conn,
                ipc_page,
                &RpcRequest {
                    id: 1,
                    cmd: Command::Status,
                },
            );
            send_usb_line(usb, &serde_json::to_string(&r).unwrap());
        }
        "touch" => {
            let r = call_enclave(
                enclave_conn,
                ipc_page,
                &RpcRequest {
                    id: 1,
                    cmd: Command::TouchTest {
                        wait_tap: true,
                        timeout_ms: 10_000,
                    },
                },
            );
            send_usb_line(usb, &serde_json::to_string(&r).unwrap());
        }
        "mmu" => {
            let r = run_mmu_attack_demo(1, xns, enclave_conn, ipc_page);
            send_usb_line(usb, &serde_json::to_string(&r).unwrap());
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
                &format!("unknown command '{}'. Type 'help' or send JSON-RPC.", verb),
            );
        }
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("baofrost USB bridge starting, PID={}", xous::process::id());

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
        r#"{"event":"ready","device":"BaoFROST","ciphersuite":"FROST-secp256k1"}"#,
    );

    loop {
        let chunk = usb.serial_wait_ascii(Some('\n'));
        for line in chunk.split('\n') {
            handle_line(line, &usb, &xns, &ks, enclave_conn, &mut ipc_page);
        }
    }
}
