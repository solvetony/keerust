use super::*;
pub fn credentials(path: &Path, new: bool) -> Result<Option<Credentials>> {
    master_dialog(path, new, None, |key, _| Ok(Some(key)))
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn authorize(
    db: &Database,
    action: &CStr,
    index: Option<usize>,
) -> Result<Option<Credentials>> {
    let entry = index
        .and_then(|i| db.rows.iter().find(|row| row.0 == i))
        .map(|row| row.2.as_str());
    master_dialog(&db.path, false, Some((action, entry)), |key, _| {
        Ok(Some(key))
    })
}

pub(in crate::desktop) struct UnlockProgress {
    pub(super) loading: Widget,
    pub(super) dialog: Widget,
    area: Widget,
    pub(super) bar: Widget,
}

impl UnlockProgress {
    pub(in crate::desktop) fn show(&self, percent: u8) {
        let text = CString::new(format!("Loading entries   {percent}%")).unwrap_or_default();
        // SAFETY: The loading window retains the progress bar until verification finishes.
        unsafe {
            gtk_progress_bar_set_fraction(self.bar, f64::from(percent) / 100.0);
            gtk_progress_bar_set_text(self.bar, text.as_ptr());
            gtk_widget_show(self.bar);
        }
    }

    pub(in crate::desktop) fn wait_until(
        &self,
        mut ready: impl FnMut() -> Result<bool>,
    ) -> Result<bool> {
        struct Poll<'a> {
            progress: &'a UnlockProgress,
            current: Widget,
            ready: &'a mut dyn FnMut() -> Result<bool>,
            result: Result<bool>,
        }
        unsafe extern "C" fn tick(data: Widget) -> i32 {
            // SAFETY: The dialog loop removes this timer before dropping its stack state.
            unsafe {
                let poll = &mut *data.cast::<Poll<'_>>();
                match (poll.ready)() {
                    Ok(false) => {
                        if poll.current == poll.progress.dialog
                            && gtk_widget_get_visible(poll.progress.bar) != 0
                        {
                            gtk_dialog_response(poll.current, -26);
                        }
                    }
                    result => {
                        poll.result = result;
                        gtk_dialog_response(poll.current, -25);
                    }
                }
            }
            1
        }
        let mut poll = Poll {
            progress: self,
            current: self.dialog,
            ready: &mut ready,
            result: Ok(false),
        };
        // SAFETY: The dialog owns both areas and the timer borrows the stack only inside the loop.
        unsafe {
            gtk_widget_set_sensitive(self.area, 0);
            gtk_dialog_set_response_sensitive(self.dialog, 1, 0);
            let source = g_timeout_add(40, tick, (&raw mut poll).cast());
            let mut response = run_dialog(self.dialog, false);
            if response == -26 {
                gtk_widget_hide(self.dialog);
                poll.current = self.loading;
                gtk_widget_show_all(self.loading);
                response = run_dialog(self.loading, false);
                gtk_widget_hide(self.loading);
            }
            g_source_remove(source);
            gtk_widget_set_sensitive(self.area, 1);
            gtk_dialog_set_response_sensitive(self.dialog, 1, 1);
            if response != -25 {
                return Ok(false);
            }
        }
        poll.result
    }
}

pub(in crate::desktop) fn master_dialog<T>(
    path: &Path,
    new: bool,
    access: Option<(&CStr, Option<&str>)>,
    mut attempt: impl FnMut(Credentials, &UnlockProgress) -> Result<Option<T>>,
) -> Result<Option<T>> {
    let mut keyfile = None;
    let mut rqkey = None;
    let mut pending = None;
    let (mut slots, _) = yubikey::choices("")?;
    // SAFETY: All GTK controls are owned by this dialog. Temporary strings are copied by GTK.
    unsafe {
        let dialog = Dialog(gtk_dialog_new());
        let title = if let Some((action, _)) = access {
            action
        } else if new {
            c"Set master key"
        } else {
            c"Open database"
        };
        gtk_window_set_title(dialog.0, title.as_ptr());
        gtk_window_set_default_size(dialog.0, 510, 260);
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 16);
        gtk_box_set_spacing(area, 10);
        let pack = |w| gtk_box_pack_start(area, w, 0, 1, 0);
        let row = || {
            let b = gtk_box_new(0, 8);
            pack(b);
            b
        };
        let label = |s: &str| -> Result<Widget> {
            let w = gtk_label_new(CString::new(s)?.as_ptr());
            wrap_label(w);
            gtk_label_set_xalign(w, 0.);
            Ok(w)
        };
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if let Some((action, entry)) = access {
            pack(label(action.to_str()?)?);
            pack(label(
                "Unlock factors stay cached while this database is open. Lock the database to discard them.",
            )?);
            if let Some(entry) = entry {
                let field = label(&format!("Entry: {}", entry.replace(['\n', '\r'], " ")))?;
                gtk_label_set_ellipsize(field, 3);
                pack(field);
            }
        }
        pack(label(&format!("Database: {name}"))?);
        let adjacent = vault::rqkey_path(path);
        let key_name = adjacent.file_name().unwrap_or_default().to_string_lossy();
        let mut indexed = false;
        let creating = new && !path.exists();
        if creating {
            pack(label("RQDBX 1.0 · Maximum hybrid · Argon2id 512 MiB")?);
            pack(label(&format!(
                "Required key: {key_name}\nKeeRust will create it in the same folder as the database."
            ))?);
        } else if let Ok((format, size)) = vault::file_description(path) {
            indexed = format == vault::FILE_TYPES[0];
            pack(label(&format!(
                "{format} · {:.2} MB",
                size as f64 / 1_000_000.
            ))?);
        }
        let button = |b, name: &CStr, id| {
            let w = gtk_button_new_with_label(name.as_ptr());
            gtk_box_pack_start(b, w, 0, 0, 0);
            connect(w, c"clicked", dialog.0, id);
        };
        let rqkey_label = if indexed && !new {
            let keys = row();
            let text = if adjacent.is_file() {
                format!("Required key: {key_name} (same folder)")
            } else {
                format!("Missing key: {key_name}. Choose its location.")
            };
            let selected = label(&text)?;
            gtk_label_set_ellipsize(selected, 2);
            gtk_box_pack_start(keys, selected, 1, 1, 0);
            button(keys, c"Choose RQKEY…", 5);
            Some(selected)
        } else {
            None
        };
        let pass = gtk_check_button_new_with_label(c"Password".as_ptr());
        gtk_toggle_button_set_active(pass, 1);
        pack(pass);
        let show = gtk_check_button_new_with_label(c"Show password".as_ptr());
        g_signal_connect_data(
            show,
            c"destroy".as_ptr(),
            cancel_reveal,
            null_mut(),
            None,
            0,
        );
        let password = |caption: &str| -> Result<Widget> {
            let b = row();
            gtk_box_pack_start(b, label(caption)?, 0, 0, 0);
            let w = guarded_entry();
            gtk_entry_set_visibility(w, 0);
            gtk_entry_set_max_length(w, 512);
            gtk_entry_set_activates_default(w, 1);
            gtk_box_pack_start(b, w, 1, 1, 0);
            g_signal_connect_data(show, c"toggled".as_ptr(), show_password, w, None, 0);
            Ok(w)
        };
        let first = password("Enter password:")?;
        let keyboard_status = label("")?;
        gtk_widget_set_halign(keyboard_status, 2);
        gtk_style_context_add_class(
            gtk_widget_get_style_context(keyboard_status),
            c"dim-label".as_ptr(),
        );
        pack(keyboard_status);
        let _keyboard = keyboard::Status::attach(keyboard_status);
        let repeat = if new {
            Some(password("Repeat password:")?)
        } else {
            None
        };
        pack(show);
        let file = gtk_check_button_new_with_label(c"KeeRust key file".as_ptr());
        pack(file);
        let files = row();
        let selected = label("No KeeRust key file selected")?;
        gtk_box_pack_start(files, selected, 1, 1, 0);
        button(files, c"Browse…", 2);
        if new {
            button(files, c"Create…", 3);
        }
        let challenge = gtk_check_button_new_with_label(c"Challenge Response (YubiKey)".as_ptr());
        pack(challenge);
        let tokens = row();
        let combo = gtk_combo_box_text_new();
        gtk_box_pack_start(tokens, combo, 1, 1, 0);
        button(tokens, c"Detect YubiKey", 4);
        let status = label("")?;
        pack(status);
        let retry = label("")?;
        pack(retry);
        let error = label("")?;
        let provider = gtk_css_provider_new();
        gtk_css_provider_load_from_data(
            provider,
            c"label { font-family: monospace; color: #fff; background-color: #4a4a4a; padding: 10px; border-radius: 6px; }".as_ptr(),
            -1,
            null_mut(),
        );
        gtk_style_context_add_provider(gtk_widget_get_style_context(error), provider, 600);
        g_object_unref(provider);
        unsafe extern "C" {
            fn gtk_expander_new(label: Text) -> Widget;
            fn gtk_expander_set_expanded(expander: Widget, expanded: i32);
            fn gtk_expander_set_resize_toplevel(expander: Widget, resize: i32);
        }
        let details = gtk_expander_new(c"Technical details".as_ptr());
        gtk_expander_set_resize_toplevel(details, 1);
        gtk_container_add(details, error);
        gtk_widget_set_no_show_all(details, 1);
        pack(details);
        let bar = gtk_progress_bar_new();
        gtk_progress_bar_set_show_text(bar, 1);
        let loading = Dialog(gtk_dialog_new());
        gtk_window_set_title(loading.0, c"Opening database".as_ptr());
        gtk_window_set_default_size(loading.0, 360, -1);
        let body = gtk_dialog_get_content_area(loading.0);
        gtk_container_set_border_width(body, 20);
        gtk_box_pack_start(body, bar, 1, 1, 0);
        let progress = UnlockProgress {
            loading: loading.0,
            dialog: dialog.0,
            area,
            bar,
        };
        populate_slots(combo, &slots, 0)?;
        link_slot(combo, challenge);
        gtk_dialog_add_button(dialog.0, c"Cancel".as_ptr(), -6);
        gtk_dialog_add_button(
            dialog.0,
            access
                .map_or(
                    if creating {
                        c"Create database"
                    } else if new {
                        c"Save"
                    } else {
                        c"Unlock"
                    },
                    |(action, _)| action,
                )
                .as_ptr(),
            1,
        );
        gtk_dialog_set_default_response(dialog.0, 1);
        gtk_widget_show_all(dialog.0);
        gtk_widget_grab_focus(first);
        #[cfg(test)]
        let retry_test = name == "KeeRust unlock retry test";
        #[cfg(test)]
        if retry_test {
            assert!(rqkey_label.is_some() && adjacent.is_file());
            gtk_entry_set_text(first, c"wrong".as_ptr());
            keyfile = Some("synthetic.key".into());
            gtk_toggle_button_set_active(file, 1);
            gtk_combo_box_set_active(combo, 1);
            gtk_toggle_button_set_active(challenge, 1);
        }
        loop {
            #[cfg(test)]
            if retry_test {
                g_timeout_add(20, accept_dialog, dialog.0);
            }
            match run_dialog(dialog.0, false) {
                5 => {
                    if let Some(selected) = rqkey_label
                        && let Some(candidate) = super::file(false, c"Choose RQKEY file", c"")?
                    {
                        if candidate == path || !candidate.is_file() {
                            info(
                                "Required key",
                                "Choose the matching .rqkey file, not the database.",
                            )?;
                            continue;
                        }
                        let text = CString::new(format!("Required key: {}", candidate.display()))?;
                        gtk_label_set_text(selected, text.as_ptr());
                        rqkey = Some(candidate);
                    }
                }
                id @ (2 | 3) => {
                    if let Some(candidate) = choose(id == 3, true)? {
                        if candidate == path {
                            info("KeeRust key file", "Choose a file other than the database.")?;
                            continue;
                        }
                        if (creating || indexed)
                            && candidate == *rqkey.as_ref().unwrap_or(&adjacent)
                        {
                            info(
                                "KeeRust key file",
                                "The required .rqkey and the KeeRust key file must be separate files.",
                            )?;
                            continue;
                        }
                        if id == 3
                            && let Err(e) = super::super::create_keyfile(&candidate)
                        {
                            info("Create KeeRust key file", &e.to_string())?;
                            continue;
                        }
                        gtk_label_set_text(
                            selected,
                            CString::new(candidate.file_name().unwrap_or_default().as_bytes())?
                                .as_ptr(),
                        );
                        keyfile = Some(candidate);
                        gtk_toggle_button_set_active(file, 1);
                    }
                }
                4 => {
                    let order = yubikey::scan_order(
                        gtk_toggle_button_get_active(challenge) != 0,
                        gtk_combo_box_get_active(combo),
                    );
                    drop(pending.take());
                    let (report, message, connection) = scan_yubikey(order)
                        .unwrap_or_else(|e| (String::new(), e.to_string(), None));
                    pending = connection;
                    if LOCK_PENDING.get() {
                        return Ok(None);
                    }
                    gtk_label_set_text(status, CString::new(message)?.as_ptr());
                    if !report.is_empty() {
                        let (items, active) = yubikey::choices(&report)?;
                        slots = items;
                        populate_slots(combo, &slots, active)?;
                        gtk_toggle_button_set_active(challenge, 1);
                    }
                    gtk_widget_show_all(dialog.0);
                }
                1 => {
                    let active = |w| gtk_toggle_button_get_active(w) != 0;
                    if rqkey_label.is_some() {
                        let required = rqkey.as_ref().unwrap_or(&adjacent);
                        if !required.is_file() {
                            info(
                                "Required key not found",
                                &format!(
                                    "Use Choose RQKEY to locate {key_name} or its backup. Your other credentials cannot replace it."
                                ),
                            )?;
                            continue;
                        }
                        if active(file) && keyfile.as_ref() == Some(required) {
                            info(
                                "KeeRust key file",
                                "Choose a different KeeRust key file or uncheck it if you did not use one.",
                            )?;
                            continue;
                        }
                    }
                    let text = |w| CStr::from_ptr(gtk_entry_get_text(w)).to_bytes();
                    if active(pass) && repeat.is_some_and(|w| text(w) != text(first)) {
                        info("Master key", "The passwords do not match.")?;
                        continue;
                    }
                    if active(file) && keyfile.is_none() {
                        info("Master key", "Choose a KeeRust key file.")?;
                        continue;
                    }
                    let slot = if active(challenge) {
                        if gtk_combo_box_get_active(combo) < 0 {
                            info("Master key", "Select a YubiKey slot or use Detect YubiKey.")?;
                            continue;
                        }
                        Some(
                            slots
                                .get(gtk_combo_box_get_active(combo) as usize)
                                .ok_or_else(|| anyhow::anyhow!("select a YubiKey slot"))?
                                .0,
                        )
                    } else {
                        None
                    };
                    if !active(pass) && !active(file) && slot.is_none() {
                        info("Master key", "Select at least one factor.")?;
                        continue;
                    }
                    if new && active(pass) && text(first).is_empty() {
                        info("Master key", "Enter a password or uncheck Password.")?;
                        continue;
                    }
                    let password = if active(pass) {
                        let pass = text(first);
                        let mut locked = vault::Locked::new()?;
                        ensure!(pass.len() <= locked.len(), "Password too long");
                        locked[..pass.len()].copy_from_slice(pass);
                        Some((locked, pass.len()))
                    } else {
                        None
                    };
                    gtk_entry_set_text(first, c"".as_ptr());
                    if let Some(w) = repeat {
                        gtk_entry_set_text(w, c"".as_ptr());
                    }
                    let factors = Credentials {
                        password,
                        pending: match (slot, pending.take()) {
                            (Some(_), None) => yubikey::manual()?,
                            (Some(_), worker) => worker,
                            _ => None,
                        },
                        keyfile: if active(file) { keyfile.clone() } else { None },
                        rqkey: rqkey.clone(),
                        slot,
                    };
                    gtk_label_set_text(retry, c"".as_ptr());
                    gtk_expander_set_expanded(details, 0);
                    gtk_widget_hide(details);
                    match attempt(factors, &progress) {
                        Ok(value) => return Ok(value),
                        Err(e) => {
                            gtk_widget_hide(bar);
                            gtk_widget_show(dialog.0);
                            let heading = if new {
                                c"Cannot create database.\n<b>You can try again.</b>"
                            } else {
                                c"Cannot open database.\n<b>You can try again.</b>"
                            };
                            gtk_label_set_markup(retry, heading.as_ptr());
                            let message = CString::new(e.to_string())?;
                            gtk_label_set_text(error, message.as_ptr());
                            gtk_widget_show(error);
                            gtk_widget_show(details);
                            gtk_toggle_button_set_active(show, 0);
                            gtk_widget_grab_focus(first);
                            #[cfg(test)]
                            if retry_test {
                                // Let GTK allocate the dialog after each size change.
                                let height = || {
                                    g_timeout_add(100, accept_dialog, dialog.0);
                                    run_dialog(dialog.0, false);
                                    gtk_widget_get_allocated_height(dialog.0)
                                };
                                let collapsed = height();
                                gtk_expander_set_expanded(details, 1);
                                assert!(height() > collapsed);
                                gtk_expander_set_expanded(details, 0);
                                assert_eq!(height(), collapsed);
                            }
                        }
                    }
                }
                _ => return Ok(None),
            }
        }
    }
}
