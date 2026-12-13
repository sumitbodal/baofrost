fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let xns = xous_names::XousNames::new().unwrap();
    let sid = xns
        .register_name("_BaoFROST Sandbox_", Some(4))
        .expect("register baofrost sandbox");
    log::info!("baofrost-sandbox up, pid {}", xous::process::id());

    loop {
        let msg = xous::receive_message(sid).unwrap();
        if let Some(sc) = msg.body.scalar_message() {
            match sc.id {
                // Ping
                1 => {
                    xous::return_scalar(msg.sender, 1).ok();
                }
                // Attack: attempt to read a virtual address mapped only inside baofrost-enclave
                2 => {
                    let target_vaddr = sc.arg1;
                    log::warn!(
                        "baofrost-sandbox (pid {}): attempting unauthorized volatile read at 0x{:08x}",
                        xous::process::id(),
                        target_vaddr
                    );
                    // Sv39 MMU will raise a load page fault here and the Xous kernel will
                    // terminate ONLY this sandbox process, leaving baofrost-enclave intact.
                    let leaked = unsafe { core::ptr::read_volatile(target_vaddr as *const u8) };
                    // Unreachable under MMU protection:
                    log::error!("SECURITY FAILURE: sandbox survived and read 0x{:02x}", leaked);
                    xous::return_scalar(msg.sender, 0x1000 | leaked as usize).ok();
                }
                _ => {
                    if msg.body.is_blocking() {
                        xous::return_scalar(msg.sender, 0).ok();
                    }
                }
            }
        }
    }
}
