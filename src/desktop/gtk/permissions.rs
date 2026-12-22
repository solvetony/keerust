use super::*;
pub(super) fn permissions(hide_ssh: bool) -> Result<()> {
    loop {
        let session = if clipboard::shared() {
            "Connected"
        } else {
            "Not connected"
        };
        let saved = if clipboard::saved() {
            "Restore token saved"
        } else {
            "No saved approval"
        };
        let usb = if clipboard::automatic() && yubikey::monitor() {
            "Request access when connected"
        } else {
            "On demand"
        };
        let indicator = clipboard::indicator().label();
        let receiver = if hide_ssh {
            "Hidden"
        } else {
            super::super::intent_handoff::receiver_status().unwrap_or("Unavailable")
        };
        let protection = if super::super::protection::warning().is_some() {
            "Targeted"
        } else {
            "Full process"
        };
        let page = rsx! {
            h1{"Desktop permissions"}
            p{"Memory locking · {protection}"}
            p{"{indicator}"}
            p{"SSH receiver · {receiver}"}
            p{"Clipboard and Auto-Type · {session}
        {saved}"}
            p{"YubiKey · {usb}\nUSB access stays active across database locks. Unplug the key, reset permissions or quit to release it."}
            p{"Select Remember in the desktop prompt to reuse access. Reset closes the shared session, forgets saved approvals in KeeRust and switches to on-demand access."}
            button{"Close"} button{"Reset"} button{"Request access"} button{"Refresh"} button{"Release USB"} button{"Memory details"}
        };
        let (dialog, _, _) = render(page.map_err(|_| anyhow::anyhow!("Permissions layout"))?, "")?;
        // SAFETY: The modal loop borrows the live dialog.
        let choice = unsafe {
            #[cfg(test)]
            g_timeout_add(30, accept_dialog, dialog.0);
            run_dialog(dialog.0, false)
        };
        drop(dialog);
        let result = match choice {
            2 => clipboard::reset(),
            3 => clipboard::enable(),
            4 => continue,
            5 => {
                yubikey::release_access();
                info(
                    "USB access",
                    "Released. Detect the YubiKey again when needed.",
                )?;
                return Ok(());
            }
            6 => {
                if let Some(status) = super::super::protection::warning() {
                    memory_warning(status)?;
                } else {
                    info("Memory protection", "Full process locking is active.")?;
                }
                continue;
            }
            _ => return Ok(()),
        };
        if let Err(e) = result {
            info("Permissions", &e.to_string())?;
        }
    }
}
