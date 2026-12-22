use crate::desktop::gpg::{self, Material, Profile};
use crate::desktop::gtk::*;
use anyhow::Context;

pub(super) fn run(settings: &Settings) -> Result<Option<Material>> {
    // SAFETY: The dialog owns the controls on the GTK thread. GTK copies all input strings.
    let (uid, pass, profile) = unsafe {
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, c"Generate OpenPGP key".as_ptr());
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 16);
        gtk_box_set_spacing(area, 8);

        let uid = gtk_entry_new();
        gtk_entry_set_placeholder_text(uid, c"Alice <alice@example.org>".as_ptr());
        let combo = gtk_combo_box_text_new();
        let password = guarded_entry();
        gtk_entry_set_visibility(password, 0);
        let row = gtk_box_new(0, 8);
        let regenerate = gtk_button_new_with_label(c"Regenerate".as_ptr());
        let show = gtk_check_button_new_with_label(c"Show password".as_ptr());
        connect(regenerate, c"clicked", dialog.0, 2);
        g_signal_connect_data(show, c"toggled".as_ptr(), show_password, password, None, 0);
        gtk_box_pack_start(row, password, 1, 1, 0);
        gtk_box_pack_start(row, regenerate, 0, 0, 0);
        for (caption, field, target) in [
            (c"_Name and email", uid, uid),
            (c"_Key type", combo, combo),
            (c"_Password", row, password),
        ] {
            let label = gtk_label_new_with_mnemonic(caption.as_ptr());
            gtk_label_set_mnemonic_widget(label, target);
            gtk_label_set_xalign(label, 0.0);
            gtk_box_pack_start(area, label, 0, 1, 0);
            gtk_box_pack_start(area, field, 0, 1, 0);
        }
        gtk_box_pack_start(area, show, 0, 1, 0);
        let hint = gtk_label_new(c"The default hybrid key requires software that supports ML-DSA87 signatures and ML-KEM1024 encryption. Choose RSA 4096 for broader compatibility without post-quantum protection. Keys have no expiration date.".as_ptr());
        wrap_label(hint);
        gtk_label_set_xalign(hint, 0.0);
        gtk_box_pack_start(area, hint, 0, 1, 0);
        for profile in gpg::PROFILES {
            gtk_combo_box_text_append_text(combo, CString::new(profile.label())?.as_ptr());
        }
        gtk_combo_box_set_active(combo, 0);
        gtk_dialog_add_button(dialog.0, c"Cancel".as_ptr(), -6);
        gtk_dialog_add_button(dialog.0, c"Generate".as_ptr(), 1);

        let fill = || -> Result<()> {
            let generated = super::super::generated_password(settings)?;
            let mut text = Zeroizing::new(Vec::with_capacity(generated.len() + 1));
            text.extend_from_slice(generated.as_bytes());
            text.push(0);
            gtk_entry_set_text(password, CStr::from_bytes_with_nul(&text)?.as_ptr());
            Ok(())
        };
        fill()?;
        gtk_widget_show_all(dialog.0);
        gtk_widget_grab_focus(uid);
        loop {
            match run_dialog(dialog.0, false) {
                2 => {
                    fill()?;
                    continue;
                }
                1 => {}
                _ => return Ok(None),
            }
            let name = CStr::from_ptr(gtk_entry_get_text(uid)).to_str()?.trim();
            let pass = CStr::from_ptr(gtk_entry_get_text(password)).to_str()?;
            if name.is_empty() || pass.is_empty() {
                gtk_widget_grab_focus(if name.is_empty() { uid } else { password });
                info("Generate OpenPGP key", "Enter a user ID and a password.")?;
                continue;
            }
            let index = usize::try_from(gtk_combo_box_get_active(combo))?;
            let profile = *gpg::PROFILES.get(index).context("Select a key type")?;
            break (name.to_owned(), Zeroizing::new(pass.to_owned()), profile);
        }
    };
    generate(uid, pass, profile)
}

fn generate(uid: String, pass: Zeroizing<String>, profile: Profile) -> Result<Option<Material>> {
    struct Poll {
        dialog: Widget,
        bar: Widget,
        worker: std::thread::JoinHandle<Result<Material>>,
    }
    unsafe extern "C" {
        fn gtk_progress_bar_pulse(bar: Widget);
    }
    unsafe extern "C" fn tick(data: Widget) -> i32 {
        // SAFETY: The GTK thread removes the timer before moving Poll or dropping the dialog.
        unsafe {
            let poll = &*data.cast::<Poll>();
            gtk_progress_bar_pulse(poll.bar);
            if poll.worker.is_finished() {
                gtk_dialog_response(poll.dialog, 1);
            }
        }
        1
    }

    // SAFETY: Only the modal loop accesses the widgets. The worker receives owned Rust data.
    let (worker, cancelled) = unsafe {
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, c"Generate OpenPGP key".as_ptr());
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 16);
        let bar = gtk_progress_bar_new();
        gtk_widget_set_size_request(bar, 360, -1);
        gtk_progress_bar_set_show_text(bar, 1);
        gtk_progress_bar_set_text(bar, c"Generating key...".as_ptr());
        gtk_box_pack_start(area, bar, 0, 1, 0);
        gtk_dialog_add_button(dialog.0, c"Cancel".as_ptr(), -6);
        let worker =
            std::thread::Builder::new().spawn(move || gpg::generate(&uid, pass, profile))?;
        let poll = Poll {
            dialog: dialog.0,
            bar,
            worker,
        };
        gtk_widget_show_all(dialog.0);
        let timer = g_timeout_add(80, tick, (&raw const poll).cast_mut().cast());
        let mut cancelled = false;
        while run_dialog(dialog.0, false) != 1 {
            cancelled = true;
            if LOCK_PENDING.get() {
                dialog.hide();
                break;
            }
            // Generation cannot be interrupted. Keep processing idle checks until it finishes.
            gtk_dialog_set_response_sensitive(dialog.0, -6, 0);
            gtk_progress_bar_set_text(bar, c"Waiting to discard the key...".as_ptr());
        }
        g_source_remove(timer);
        (poll.worker, cancelled)
    };
    let result = worker.join();
    if cancelled {
        return Ok(None);
    }
    result
        .map_err(|_| anyhow::anyhow!("Key generation worker panicked"))?
        .map(Some)
}
