mod generate;
use super::super::gpg::{self, Policy};
use super::*;
use anyhow::Context;
use std::{
    io::{self, Read, Seek, Write},
    os::unix::fs::OpenOptionsExt,
    sync::atomic::{AtomicBool, Ordering},
};

fn add_key(
    db: &mut Database,
    parent: Widget,
    input: Option<&[u8]>,
    settings: &Settings,
) -> Result<bool> {
    let material = match input {
        Some(data) => gpg::import(data, || {
            secret("Enter the key password to save with this vault entry")
        })?,
        None => generate::run(settings)?,
    };
    let Some(material) = material else {
        return Ok(false);
    };
    if !confirm(
        &format!(
            "Save to GPG Keys? Check the fingerprint first.\n{}",
            material.key.title
        ),
        "Save key",
    )? {
        return Ok(false);
    }
    gpg::save(db, &material, |ready, message| {
        wait_for_vault(parent, ready, message)
    })
}

fn wait_for_vault(
    parent: Widget,
    ready: &mut dyn FnMut() -> Result<bool>,
    message: &str,
) -> Result<bool> {
    wait_for_operation(parent, c"OpenPGP vault operation", ready, message)
}

pub(super) fn wait_for_operation(
    parent: Widget,
    title: &CStr,
    ready: &mut dyn FnMut() -> Result<bool>,
    message: &str,
) -> Result<bool> {
    struct Poll<'a> {
        dialog: Widget,
        bar: Widget,
        ready: &'a mut dyn FnMut() -> Result<bool>,
        result: Result<bool>,
    }
    unsafe extern "C" {
        fn gtk_progress_bar_pulse(bar: Widget);
    }
    unsafe extern "C" fn tick(data: Widget) -> i32 {
        // SAFETY: The modal loop removes the timer before Poll leaves scope.
        unsafe {
            let poll = &mut *data.cast::<Poll<'_>>();
            gtk_progress_bar_pulse(poll.bar);
            match (poll.ready)() {
                Ok(false) => {}
                result => {
                    poll.result = result;
                    gtk_dialog_response(poll.dialog, 1);
                }
            }
        }
        1
    }
    // SAFETY: The dialog owns its widgets, and the timer only borrows Poll during run_dialog.
    unsafe {
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, title.as_ptr());
        gtk_window_set_transient_for(dialog.0, parent);
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 16);
        let label = gtk_label_new(CString::new(message)?.as_ptr());
        wrap_label(label);
        gtk_label_set_xalign(label, 0.0);
        gtk_box_pack_start(area, label, 0, 1, 0);
        let bar = gtk_progress_bar_new();
        gtk_widget_set_size_request(bar, 360, -1);
        gtk_box_pack_start(area, bar, 0, 1, 8);
        gtk_widget_show_all(dialog.0);
        let mut poll = Poll {
            dialog: dialog.0,
            bar,
            ready,
            result: Ok(false),
        };
        let source = g_timeout_add(80, tick, (&raw mut poll).cast());
        let response = loop {
            match run_dialog(dialog.0, false) {
                response @ (1 | -21) => break response, // Saved/failed, or idle lock requested.
                _ => gtk_label_set_text(label, c"Wait for the operation to finish.".as_ptr()),
            }
        };
        g_source_remove(source);
        if response == 1 {
            poll.result
        } else {
            Ok(false)
        }
    }
}

fn export_signature(folder: &Path, name: &OsStr, signature: &[u8]) -> Result<PathBuf> {
    let mut filename = name.to_os_string();
    filename.push(".asc");
    let path = folder.join(filename);
    let mut output = tempfile::NamedTempFile::new_in(folder)?;
    output.write_all(signature)?;
    output.as_file().sync_all()?;
    output.persist_noclobber(&path).with_context(|| {
        format!(
            "Cannot save {} without replacing an existing file",
            path.display()
        )
    })?;
    Ok(path)
}

fn verify_command(name: &OsStr) -> String {
    let name = name
        .to_str()
        .filter(|name| !name.chars().any(char::is_control))
        .unwrap_or("original-file");
    let quoted = name.replace('\'', "'\"'\"'");
    format!("gpg --verify './{quoted}.asc' './{quoted}'")
}

struct Input<'a> {
    file: std::fs::File,
    cancelled: &'a AtomicBool,
}

impl Read for Input<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::other("File operation cancelled"));
        }
        self.file.read(buffer)
    }
}

impl Seek for Input<'_> {
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.file.seek(pos)
    }
}

fn open_regular(source: &Path) -> Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(source)
        .with_context(|| {
            format!(
                "Cannot open {}. Check that the file exists and is readable.",
                source.display()
            )
        })?;
    ensure!(file.metadata()?.is_file(), "Select a regular file");
    Ok(file)
}

// None routes binary input to detached signing, never through the GTK text buffer.
fn read_text_file(path: &Path, limit_mb: u16) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut file = open_regular(path)?;
    let size = file.metadata()?.len();
    let mut text = Zeroizing::new(Vec::new());
    // Detect common binary formats before applying the editor's size limit.
    (&mut file).take(8192).read_to_end(&mut text)?;
    if text.contains(&0) || std::str::from_utf8(&text).is_err_and(|e| e.error_len().is_some()) {
        return Ok(None);
    }
    gpg::check_size(size, limit_mb)?;
    let remaining = (size as usize + 1).saturating_sub(text.len());
    text.reserve(remaining);
    file.take(u64::from(limit_mb) * 1_000_000 + 1 - text.len() as u64)
        .read_to_end(&mut text)?;
    gpg::check_size(text.len() as u64, limit_mb)?;
    Ok((!text.contains(&0) && std::str::from_utf8(&text).is_ok()).then_some(text))
}

fn signature_pair(path: &Path) -> Result<(PathBuf, Vec<u8>)> {
    ensure!(
        path.extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("asc")),
        "Choose a .asc signature"
    );
    let source = path.with_extension("");
    ensure!(source.file_name().is_some(), "Invalid signed filename");
    let mut armor = Vec::new();
    open_regular(path)?
        .take((gpg::SIGNATURE_LIMIT + 1) as u64)
        .read_to_end(&mut armor)?;
    ensure!(
        armor.len() <= gpg::SIGNATURE_LIMIT,
        "Signature exceeds 6 MiB"
    );
    Ok((source, armor))
}

fn verification_source(
    expected: PathBuf,
    choose: impl FnOnce(&CStr) -> Result<Option<PathBuf>>,
) -> Result<Option<(PathBuf, std::fs::File)>> {
    match open_regular(&expected) {
        Ok(input) => return Ok(Some((expected, input))),
        Err(error)
            if !error.downcast_ref::<io::Error>().is_some_and(|e| {
                matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                )
            }) =>
        {
            return Err(error);
        }
        Err(_) => {}
    }
    // The document portal may grant access to the signature but not its sibling.
    let name = expected.file_name().context("Invalid signed filename")?;
    let title = CString::new(format!(
        "Select the original file to verify: {}",
        name.to_string_lossy()
    ))?;
    let Some(path) = choose(&title)? else {
        return Ok(None);
    };
    ensure!(
        path.file_name() == Some(name),
        "Expected the original file: {}",
        name.to_string_lossy()
    );
    let input = open_regular(&path)?;
    Ok(Some((path, input)))
}

fn process_file<T: Send>(
    parent: Widget,
    file: std::fs::File,
    message: &str,
    operation: impl FnOnce(Input<'_>) -> Result<T> + Send,
) -> Result<Option<T>> {
    let cancelled = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let input = Input {
            file,
            cancelled: &cancelled,
        };
        let worker = scope.spawn(move || operation(input));
        let ready = wait_for_vault(parent, &mut || Ok(worker.is_finished()), message);
        cancelled.store(true, Ordering::Relaxed);
        let result = worker
            .join()
            .map_err(|_| anyhow::anyhow!("File operation stopped"))?;
        if ready? && !idle_lock_pending() {
            result.map(Some)
        } else {
            Ok(None)
        }
    })
}

fn key_actions(
    parent: Widget,
    db: &mut Database,
    index: usize,
    key: &gpg::Key,
    id: i32,
    settings: &Settings,
) -> Result<&'static str> {
    let wait = |ready: &mut dyn FnMut() -> Result<bool>, message: &str| {
        wait_for_vault(parent, ready, message)
    };
    if id == 17 {
        // SAFETY: GTK owns the controls until the dialog exits. Copy only the accepted values.
        let payload = unsafe {
            let dialog = Dialog(gtk_dialog_new());
            gtk_window_set_title(dialog.0, c"Change OpenPGP key password".as_ptr());
            gtk_window_set_transient_for(dialog.0, parent);
            let area = gtk_dialog_get_content_area(dialog.0);
            gtk_container_set_border_width(area, 16);
            gtk_box_set_spacing(area, 6);
            let [old, new, confirmed] =
                [c"_Current password", c"_New password", c"C_onfirm password"].map(|caption| {
                    let entry = guarded_entry();
                    gtk_entry_set_visibility(entry, 0);
                    gtk_entry_set_max_length(entry, 512);
                    gtk_entry_set_activates_default(entry, 1);
                    let label = gtk_label_new_with_mnemonic(caption.as_ptr());
                    gtk_label_set_xalign(label, 0.0);
                    gtk_label_set_mnemonic_widget(label, entry);
                    gtk_box_pack_start(area, label, 0, 1, 0);
                    gtk_box_pack_start(area, entry, 0, 1, 0);
                    entry
                });
            gtk_entry_set_placeholder_text(old, c"Leave blank to use the saved password".as_ptr());
            let options = gtk_box_new(0, 8);
            let show = gtk_check_button_new_with_label(c"Show new password".as_ptr());
            for entry in [new, confirmed] {
                g_signal_connect_data(show, c"toggled".as_ptr(), show_password, entry, None, 0);
            }
            let generate = gtk_button_new_with_label(c"Generate password".as_ptr());
            connect(generate, c"clicked", dialog.0, 2);
            gtk_box_pack_start(options, generate, 0, 0, 0);
            gtk_box_pack_start(options, show, 0, 0, 0);
            gtk_box_pack_start(area, options, 0, 0, 0);
            let hint = gtk_label_new(c"Previously exported key files will not change.".as_ptr());
            gtk_label_set_xalign(hint, 0.0);
            gtk_box_pack_start(area, hint, 0, 1, 2);
            gtk_dialog_add_button(dialog.0, c"Cancel".as_ptr(), -6);
            gtk_dialog_add_button(dialog.0, c"Change password".as_ptr(), 1);
            gtk_dialog_set_default_response(dialog.0, 1);
            gtk_widget_show_all(dialog.0);
            gtk_widget_grab_focus(new);
            #[cfg(test)]
            {
                unsafe extern "C" fn click(button: Widget) -> i32 {
                    unsafe extern "C" {
                        fn gtk_button_clicked(button: Widget);
                    }
                    // SAFETY: The test holds the button's dialog through the modal loop.
                    unsafe { gtk_button_clicked(button) };
                    0
                }
                assert_eq!(gtk_entry_get_visibility(new), 0);
                assert_eq!(gtk_entry_get_visibility(confirmed), 0);
                g_timeout_add(20, click, generate);
            }
            loop {
                match run_dialog(dialog.0, false) {
                    2 => {
                        let generated = generated_password(settings)?;
                        let mut password = Zeroizing::new(Vec::with_capacity(generated.len() + 1));
                        password.extend_from_slice(generated.as_bytes());
                        password.push(0);
                        let password = CStr::from_bytes_with_nul(&password)?;
                        for entry in [new, confirmed] {
                            gtk_entry_set_text(entry, password.as_ptr());
                        }
                        #[cfg(test)]
                        {
                            let generated = CStr::from_ptr(gtk_entry_get_text(new));
                            assert_eq!(generated.to_bytes().len(), settings.length);
                            assert_eq!(generated, CStr::from_ptr(gtk_entry_get_text(confirmed)));
                            gtk_toggle_button_set_active(show, 1);
                            assert_eq!(gtk_entry_get_visibility(old), 0);
                            assert_ne!(gtk_entry_get_visibility(new), 0);
                            assert_ne!(gtk_entry_get_visibility(confirmed), 0);
                            gtk_toggle_button_set_active(show, 0);
                            assert_eq!(gtk_entry_get_visibility(new), 0);
                            assert_eq!(gtk_entry_get_visibility(confirmed), 0);
                            return Ok("");
                        }
                        #[cfg(not(test))]
                        continue;
                    }
                    1 => {}
                    _ => return Ok(""),
                }
                let new_value = CStr::from_ptr(gtk_entry_get_text(new)).to_str()?;
                let confirmation = CStr::from_ptr(gtk_entry_get_text(confirmed)).to_str()?;
                if new_value.is_empty() || new_value != confirmation {
                    gtk_label_set_text(
                        hint,
                        if new_value.is_empty() {
                            c"Enter a new key password."
                        } else {
                            c"The new passwords do not match."
                        }
                        .as_ptr(),
                    );
                    gtk_widget_grab_focus(if new_value.is_empty() { new } else { confirmed });
                    continue;
                }
                let old_value = CStr::from_ptr(gtk_entry_get_text(old)).to_str()?;
                break Zeroizing::new(format!("{}\0{old_value}\0{new_value}", key.fingerprint));
            }
        };
        return Ok(if gpg::update(db, "gpg-password", index, &payload, wait)? {
            "Key password changed in the vault. Previously exported files are unchanged."
        } else {
            ""
        });
    }
    let field = match id {
        18 => "Password",
        19 if key.private => gpg::PRIVATE,
        _ => gpg::PUBLIC,
    };
    if field == gpg::PRIVATE
        && !confirm(
            "Export a password-protected copy of this private key outside the vault?",
            "Export private key",
        )?
    {
        return Ok("");
    }
    let Some(bytes) = gpg::request(db, "gpg-read", index, field, wait, |_, raw| {
        super::super::decode_payload(raw)?;
        Ok(Zeroizing::new(raw.to_vec()))
    })?
    else {
        return Ok("");
    };
    if field == "Password" {
        ensure!(!bytes.is_empty(), "This key has no saved password");
        clipboard::guarded(bytes, settings)?;
        return Ok("Key password copied using the clipboard timeout.");
    }
    if field == gpg::PRIVATE {
        ensure!(
            gpg::protected(&gpg::private(&bytes, &key.fingerprint)?),
            "Set a key password before exporting the private key"
        );
    } else {
        gpg::certificate(&bytes, &key.fingerprint)?.verify_bindings()?;
    }
    let (caption, suggested) = if field == gpg::PRIVATE {
        (c"Export private key", c"private-key.asc")
    } else {
        (c"Export public key", c"public-key.asc")
    };
    let Some(path) = file(true, caption, suggested)? else {
        return Ok("");
    };
    let mut output =
        tempfile::NamedTempFile::new_in(path.parent().context("Invalid destination")?)?;
    output.write_all(&bytes)?;
    output.as_file().sync_all()?;
    output.persist_noclobber(path)?;
    Ok(if field == gpg::PRIVATE {
        "Private key exported."
    } else {
        "Public key exported."
    })
}

pub(in crate::desktop) fn run(
    db: &mut Database,
    settings: &Settings,
    initial: Option<usize>,
) -> Result<()> {
    // SAFETY: The modal GTK dialog owns all widgets. Only the current key rows are
    // accessed; their handles are discarded whenever the list is rebuilt.
    unsafe {
        unsafe extern "C" {
            fn gtk_bin_get_child(bin: Widget) -> Widget;
            fn gtk_scrolled_window_set_policy(window: Widget, horizontal: i32, vertical: i32);
        }
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, c"GPG Master".as_ptr());
        gtk_window_set_default_size(dialog.0, 940, 560);
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 12);
        let toolbar = gtk_box_new(0, 5);
        gtk_box_pack_start(area, toolbar, 0, 1, 6);
        let body = gtk_box_new(0, 12);
        gtk_box_pack_start(area, body, 1, 1, 6);
        let editor = gtk_text_view_new();
        let buffer = gtk_text_view_get_buffer(editor);
        gtk_text_view_set_left_margin(editor, 12);
        gtk_text_view_set_right_margin(editor, 12);
        gtk_text_view_set_top_margin(editor, 10);
        gtk_text_view_set_wrap_mode(editor, 3);
        gtk_text_view_set_accepts_tab(editor, 0);
        guard_clipboard(editor, Some((dialog.0, 15)));
        let scroll = gtk_scrolled_window_new(null_mut(), null_mut());
        gtk_container_add(scroll, editor);
        gtk_box_pack_start(body, scroll, 1, 1, 0);
        let sidebar = gtk_box_new(1, 8);
        gtk_box_pack_start(body, sidebar, 0, 1, 0);
        gtk_box_pack_start(sidebar, gtk_label_new(c"GPG Keys".as_ptr()), 0, 1, 0);
        let search = gtk_search_entry_new();
        gtk_entry_set_placeholder_text(search, c"Filter by name or fingerprint".as_ptr());
        connect(search, c"changed", dialog.0, 16);
        gtk_box_pack_start(sidebar, search, 0, 1, 0);
        let strict = {
            let toggle =
                gtk_check_button_new_with_label(c"Require post-quantum encryption".as_ptr());
            gtk_toggle_button_set_active(toggle, 1);
            gtk_widget_set_tooltip_text(
                toggle,
                c"Reject encryption unless every recipient supports a hybrid key.".as_ptr(),
            );
            gtk_box_pack_start(sidebar, toggle, 0, 1, 0);
            toggle
        };
        let list = gtk_box_new(1, 6);
        let sections = [
            c"<b>Post-quantum keys</b>",
            c"<b>Classic keys</b>",
            c"<b>Unclassified keys</b>",
        ]
        .map(|title| {
            let section = gtk_box_new(1, 3);
            let heading = gtk_label_new(null_mut());
            gtk_label_set_markup(heading, title.as_ptr());
            gtk_label_set_xalign(heading, 0.0);
            gtk_box_pack_start(section, heading, 0, 1, 3);
            gtk_box_pack_start(list, section, 0, 1, 0);
            section
        });
        let scroll = gtk_scrolled_window_new(null_mut(), null_mut());
        gtk_widget_set_size_request(scroll, 310, 160);
        gtk_scrolled_window_set_policy(scroll, 2, 1);
        gtk_container_add(scroll, list);
        gtk_box_pack_start(sidebar, scroll, 1, 1, 0);
        let controls = gtk_box_new(0, 4);
        gtk_box_pack_start(sidebar, controls, 0, 1, 0);
        let key_controls = gtk_box_new(1, 4);
        gtk_box_pack_start(sidebar, gtk_separator_new(0), 0, 1, 0);
        gtk_box_pack_start(sidebar, key_controls, 0, 1, 0);
        let key_hint = gtk_label_new(c"Check one key to manage it.".as_ptr());
        gtk_label_set_xalign(key_hint, 0.0);
        gtk_box_pack_start(key_controls, key_hint, 0, 1, 0);
        let accel = gtk_accel_group_new();
        gtk_window_add_accel_group(dialog.0, accel);
        g_object_unref(accel);
        let mut managed = Vec::new();
        for (id, label, icon, key, mods) in [
            (1, c"New", "DatabaseNew", b'n', 4),
            (2, c"Open", "DatabaseOpen", b'o', 4),
            (3, c"Copy all", "EntryCopyUsername", 0, 0),
            (4, c"Encrypt", "Lock", b'e', 4),
            (5, c"Decrypt", "GpgMaster", b'd', 4),
            (6, c"Sign text", "EntryEdit", b'i', 5),
            (7, c"Verify", "ChangeDatabaseSettings", b'v', 5),
            (8, c"Generate", "Generator", 0, 0),
            (9, c"Import", "ImportKeePass1", 0, 0),
            (10, c"Export public key", "ExportCsv", 0, 0),
            (11, c"Import from editor", "EntryNew", 0, 0),
            (12, c"Properties", "ChangeDatabaseSettings", 0, 0),
            (17, c"Change key password", "Generator", 0, 0),
            (18, c"Copy key password", "EntryCopyPassword", 0, 0),
            (19, c"Export selected key", "ExportCsv", 0, 0),
            (20, c"Delete Key", "EntryDelete", 0, 0),
            (21, c"Sign file...", "EntryEdit", 0, 0),
            (22, c"Verify file...", "ChangeDatabaseSettings", 0, 0),
        ] {
            let button = gtk_button_new_with_label(label.as_ptr());
            gtk_button_set_image(
                button,
                image(icons::action(icon).context("Missing icon")?, 16)?,
            );
            gtk_button_set_always_show_image(button, 1);
            connect(button, c"clicked", dialog.0, id);
            if key != 0 {
                gtk_widget_add_accelerator(button, c"clicked".as_ptr(), accel, key.into(), mods, 1);
            }
            let bar = match id {
                1..=7 => toolbar,
                8 | 9 => controls,
                10 | 12 | 17..=22 => key_controls,
                _ => sidebar,
            };
            if bar == key_controls || matches!(id, 5 | 6) {
                managed.push((id, button));
            }
            gtk_box_pack_start(bar, button, i32::from(bar == controls), 1, 0);
        }
        let status = gtk_label_new(c"Write or paste a message. Check recipients, including yourself if you want to decrypt later.".as_ptr());
        unsafe extern "C" fn edited(_: Widget, status: Widget) {
            // SAFETY: The dialog owns this label throughout editor changes.
            unsafe { gtk_label_set_text(status, c"Message edited".as_ptr()) };
        }
        g_signal_connect_data(buffer, c"changed".as_ptr(), edited, status, None, 0);
        wrap_label(status);
        gtk_label_set_xalign(status, 0.0);
        gtk_box_pack_start(area, status, 0, 1, 4);
        gtk_dialog_add_button(dialog.0, c"Close".as_ptr(), -6);
        gtk_widget_show_all(dialog.0);
        gtk_widget_grab_focus(editor);
        let mut rows = Vec::new();
        let mut reload = true;
        let mut wanted = initial;
        loop {
            if reload {
                let classes = gpg::classes(db, |ready, message| {
                    wait_for_vault(dialog.0, ready, message)
                })?;
                for (_, _, button, _) in rows.drain(..) {
                    gtk_widget_destroy(button);
                }
                for (index, key) in gpg::keys(db)? {
                    let label = format!(
                        "{}\n{}",
                        key.title
                            .rsplit_once(" | ")
                            .context("Missing fingerprint")?
                            .0,
                        &key.fingerprint[key.fingerprint.len() - 16..]
                    );
                    let button = gtk_check_button_new_with_label(CString::new(label)?.as_ptr());
                    let label = gtk_bin_get_child(button);
                    gtk_label_set_ellipsize(label, 3);
                    gtk_widget_set_tooltip_text(button, CString::new(key.title.as_str())?.as_ptr());
                    let section = match classes.get(&index) {
                        Some(true) => 0,
                        Some(false) => 1,
                        None => 2,
                    };
                    gtk_box_pack_start(sections[section], button, 0, 1, 0);
                    if wanted == Some(index) {
                        gtk_toggle_button_set_active(button, 1);
                    }
                    connect(button, c"toggled", dialog.0, 16);
                    rows.push((index, key, button, section));
                }
                reload = false;
            }
            let filter = CStr::from_ptr(gtk_entry_get_text(search))
                .to_str()?
                .to_lowercase();
            let mut shown = [false; 3];
            for (_, key, button, section) in &rows {
                if key.title.to_lowercase().contains(&filter)
                    || gtk_toggle_button_get_active(*button) != 0
                {
                    gtk_widget_show_all(*button);
                    shown[*section] = true;
                } else {
                    gtk_widget_hide(*button);
                }
            }
            for (section, shown) in sections.into_iter().zip(shown) {
                if shown {
                    gtk_widget_show(section);
                } else {
                    gtk_widget_hide(section);
                }
            }
            if let Some(index) = wanted.take()
                && let Some((_, _, button, _)) = rows.iter().find(|row| row.0 == index)
            {
                gtk_widget_grab_focus(*button);
            }
            let mut checked = rows
                .iter()
                .filter(|(_, _, b, _)| gtk_toggle_button_get_active(*b) != 0);
            let first = checked.next();
            let single = first.filter(|_| checked.next().is_none());
            gtk_label_set_text(
                key_hint,
                if single.is_some() {
                    c"Selected key"
                } else if first.is_some() {
                    c"Check only one key to manage it."
                } else {
                    c"Check one key to manage it."
                }
                .as_ptr(),
            );
            for &(id, button) in &managed {
                gtk_widget_set_sensitive(
                    button,
                    i32::from(single.is_some_and(|(_, key, _, _)| {
                        !matches!(id, 5 | 6 | 17 | 18 | 21) || key.private
                    })),
                );
            }
            #[cfg(test)]
            {
                unsafe extern "C" fn close(dialog: Widget) -> i32 {
                    // SAFETY: The test retains the dialog through the modal loop.
                    unsafe { gtk_dialog_response(dialog, -6) };
                    0
                }
                if let Some(index) = initial {
                    assert_eq!(single.map(|row| row.0), Some(index));
                    assert!(shown[1]);
                }
                g_timeout_add(20, close, dialog.0);
            }
            let id = run_dialog(dialog.0, false);
            if id <= 0 {
                break;
            }
            if id == 16 {
                continue;
            }
            let result = (|| -> Result<()> {
                if id == 3 || id == 15 {
                    return copy_text(editor, true, id == 3, settings);
                }
                let replace = |data: &[u8]| -> Result<()> {
                    ensure!(
                        !data.contains(&0) && std::str::from_utf8(data).is_ok(),
                        "Only UTF-8 text is supported"
                    );
                    gtk_text_buffer_set_text(
                        buffer,
                        data.as_ptr().cast(),
                        i32::try_from(data.len())?,
                    );
                    Ok(())
                };
                let report = |s: &str| -> Result<()> {
                    gtk_label_set_text(status, CString::new(s)?.as_ptr());
                    Ok(())
                };
                if matches!(id, 10 | 12 | 17..=20) {
                    let (index, key, _, _) = single.context("Select exactly one key")?;
                    if id == 20 {
                        if confirm(
                            &format!("Permanently delete this key from the vault?\n{}", key.title),
                            "Delete Key",
                        )? {
                            reload =
                                gpg::update(db, "gpg-delete", *index, "", |ready, message| {
                                    wait_for_vault(dialog.0, ready, message)
                                })?;
                            if reload {
                                report("Key deleted from the vault.")?;
                            }
                        }
                        return Ok(());
                    }
                    if id == 12 {
                        return view_text(
                            "Key properties",
                            &key.title.replace(" | ", "\n"),
                            settings,
                        );
                    }
                    ensure!(
                        !matches!(id, 17 | 18) || key.private,
                        "Choose a private key"
                    );
                    let message = key_actions(dialog.0, db, *index, key, id, settings)?;
                    return if message.is_empty() {
                        Ok(())
                    } else {
                        report(message)
                    };
                }
                if id == 22 {
                    let (index, key, _, _) = single.context("Select exactly one key")?;
                    let Some(path) = file(
                        false,
                        c"Choose a .asc signature beside the signed file",
                        c"",
                    )?
                    else {
                        return Ok(());
                    };
                    let (expected, armor) = signature_pair(&path)?;
                    let Some((source, input)) =
                        verification_source(expected, |title| file(false, title, c""))?
                    else {
                        return Ok(());
                    };
                    ensure!(db.current(), "Database changed. Reopen first.");
                    let material = db.invoke("attribute-copy", *index, gpg::PUBLIC)?;
                    let cert = gpg::certificate(&material, &key.fingerprint)?;
                    if let Some(message) =
                        process_file(dialog.0, input, "Verifying file...", |input| {
                            gpg::verify_detached(&cert, &armor, input)
                        })?
                    {
                        report(&message)?;
                        info(
                            "Verify file",
                            &format!("{message}\n\nFile: {}", source.display()),
                        )?;
                    }
                    return Ok(());
                }
                let files = if matches!(id, 2 | 21) {
                    let title = if id == 2 {
                        c"Open text or sign a binary file"
                    } else {
                        c"Choose a file to sign"
                    };
                    let Some(source) = file(false, title, c"")? else {
                        return Ok(());
                    };
                    if id == 2 {
                        if let Some(data) = read_text_file(&source, settings.gpg_limit_mb)? {
                            if !read_notes(editor, false)?.is_empty()
                                && !confirm("Discard the current message?", "Discard")?
                            {
                                return Ok(());
                            }
                            replace(&data)?;
                            return report("Opened text");
                        }
                        let (_, key, _, _) = single.context(
                            "This is a binary file. Check one private key and choose Sign file...",
                        )?;
                        ensure!(
                            key.private,
                            "To sign this binary file, check a private key and choose Sign file..."
                        );
                        if !confirm(
                            &format!(
                                "This file cannot be opened as text. Create a detached .asc signature for it?\n\nFile: {}\nKey: {}",
                                source.display(),
                                key.fingerprint
                            ),
                            "Sign file...",
                        )? {
                            return Ok(());
                        }
                    }
                    let Some(folder) =
                        choose_path(2, c"Choose a folder for the .asc signature", c"")?
                    else {
                        return Ok(());
                    };
                    Some((source, folder))
                } else {
                    None
                };
                let id = if files.is_some() { 21 } else { id };
                let text = if files.is_some() || matches!(id, 8 | 9) {
                    Zeroizing::default()
                } else {
                    read_notes(editor, false)?
                };
                if id == 1
                    && !text.is_empty()
                    && !confirm("Discard the current message?", "Discard")?
                {
                    return Ok(());
                }
                if id == 1 {
                    replace(b"")?;
                    return report("New message");
                }
                let mut file_data = Zeroizing::new(Vec::new());
                if id == 9 {
                    let Some(path) = file(false, c"Import OpenPGP key", c"")? else {
                        return Ok(());
                    };
                    open_regular(&path)?
                        .take((gpg::KEY_LIMIT + 1) as u64)
                        .read_to_end(&mut file_data)?;
                }
                if matches!(id, 8 | 9 | 11) {
                    reload = add_key(
                        db,
                        dialog.0,
                        match id {
                            8 => None,
                            9 => Some(&file_data),
                            _ => Some(&text),
                        },
                        settings,
                    )?;
                    if reload {
                        if id == 11 {
                            replace(b"")?;
                        }
                        report("Key saved to the vault in GPG Keys.")?;
                    }
                    return Ok(());
                }
                let selected: Vec<_> = rows
                    .iter()
                    .filter(|(_, _, b, _)| gtk_toggle_button_get_active(*b) != 0)
                    .collect();
                ensure!(!selected.is_empty(), "Check at least one key on the right");
                if matches!(id, 5 | 6 | 21) {
                    ensure!(selected.len() == 1, "Select exactly one key");
                }
                let first = &selected[0].1;
                ensure!(db.current(), "Database changed. Reopen first.");
                // Armor can expand a message beyond its original plaintext size.
                if matches!(id, 5 | 7) {
                    ensure!(
                        text.len() <= usize::from(settings.gpg_limit_mb) * 1_500_000,
                        "Armored message exceeds the GPG Master allowance. Adjust Settings > File Limits."
                    );
                } else {
                    gpg::check_size(text.len() as u64, settings.gpg_limit_mb)?;
                }
                if matches!(id, 5 | 6 | 21) {
                    ensure!(first.private, "Choose a private key");
                    let index = selected[0].0;
                    let key = gpg::private(
                        &db.invoke("attribute-copy", index, gpg::PRIVATE)?,
                        &first.fingerprint,
                    )?;
                    let saved = db.invoke("copy", index, "Password");
                    let pass = match saved {
                        Ok(bytes) => Zeroizing::new(std::str::from_utf8(&bytes)?.to_owned()),
                        Err(_) => {
                            let Some(pass) =
                                secret("No stored password. Enter the original GPG key password.")?
                            else {
                                return Ok(());
                            };
                            pass
                        }
                    };
                    if id == 5 {
                        replace(&gpg::decrypt(&key, &pass, &text, settings.gpg_limit_mb)?)?;
                        return report("Decrypted. Sender identity not verified.");
                    }
                    if let Some((source, folder)) = files {
                        let name = source.file_name().context("Select a file to sign")?;
                        let Some(signature) = process_file(
                            dialog.0,
                            open_regular(&source)?,
                            "Signing file...",
                            |input| gpg::sign_detached(&key, &pass, input),
                        )?
                        else {
                            return Ok(());
                        };
                        drop(pass);
                        drop(key);
                        let output = export_signature(&folder, name, &signature)?;
                        report("Detached signature exported. File and vault unchanged.")?;
                        return view_text(
                            "Verify detached signature",
                            &format!(
                                "Original file: {}\nSignature: {}\nSigning key fingerprint: {}\n\nImport the signer's public key into a compatible OpenPGP verifier and confirm this fingerprint. From a terminal with both files in the current directory, run:\n\n{}\n\nIf the files are in different folders, use their paths instead. Choose a classical signing key for GnuPG versions that do not support hybrid keys.",
                                source.display(),
                                output.display(),
                                first.fingerprint,
                                verify_command(name)
                            ),
                            settings,
                        );
                    }
                    replace(&gpg::sign(&key, &pass, &text)?)?;
                    return report("Signed message");
                }
                let mut certs = Vec::new();
                for (index, key, _, _) in selected {
                    let material = db.invoke("attribute-copy", *index, gpg::PUBLIC)?;
                    certs.push(gpg::public(&material, &key.fingerprint)?);
                }
                match id {
                    4 => {
                        if gtk_toggle_button_get_active(strict) != 0 {
                            replace(gpg::encrypt(&certs, &text, Policy::HybridOnly)?.as_bytes())?;
                            report("Hybrid encryption required and applied to every recipient.")
                        } else {
                            replace(gpg::encrypt(&certs, &text, Policy::Compatible)?.as_bytes())?;
                            report(
                                "Encrypted for the checked recipients. Post-quantum protection not enforced.",
                            )
                        }
                    }
                    7 => report(&gpg::verify(&certs, &text)?),
                    _ => Ok(()),
                }
            })();
            if let Err(e) = result {
                gtk_label_set_text(status, c"Action failed. Message unchanged.".as_ptr());
                info("GPG Master", &e.to_string())?;
            }
        }
        gtk_text_buffer_set_text(buffer, c"".as_ptr(), 0);
    }
    Ok(())
}

#[test]
fn verification_with_separate_portal_grants() -> Result<()> {
    let signature_dir = tempfile::tempdir()?;
    let data_dir = tempfile::tempdir()?;
    let expected = signature_dir.path().join("release.flatpak");
    let actual = data_dir.path().join("release.flatpak");
    std::fs::write(&actual, b"\0\xffbinary")?;
    assert!(verification_source(expected.clone(), |_| Ok(None))?.is_none());
    assert!(
        verification_source(expected.clone(), |_| Ok(Some(actual.with_extension("asc")))).is_err()
    );
    let (path, mut input) = verification_source(expected, |_| Ok(Some(actual.clone())))?.unwrap();
    assert_eq!(path, actual);
    let mut data = Vec::new();
    input.read_to_end(&mut data)?;
    assert_eq!(data, b"\0\xffbinary");
    assert!(verification_source(actual, |_| panic!("Sibling is already readable"))?.is_some());
    Ok(())
}

#[test]
fn binary_open_bypasses_editor() -> Result<()> {
    let file = tempfile::Builder::new().suffix(".flatpak").tempfile()?;
    std::fs::write(file.path(), b"flatpak\0\xff")?;
    file.as_file().set_len(50_000_000)?;
    assert!(read_text_file(file.path(), 1)?.is_none());
    let mut bytes = vec![b'a'; 8191];
    bytes.extend_from_slice(b"\xc3\xa9");
    std::fs::write(file.path(), &bytes)?;
    assert_eq!(
        *read_text_file(file.path(), 1)?.context("Split UTF-8 character")?,
        bytes
    );
    bytes.push(0xff);
    std::fs::write(file.path(), bytes)?;
    assert!(read_text_file(file.path(), 1)?.is_none());
    Ok(())
}

#[test]
fn gpg_text_file_limits() -> Result<()> {
    let mut file = tempfile::NamedTempFile::new()?;
    let block = "message\n".repeat(125_000);
    for _ in 0..50 {
        file.write_all(block.as_bytes())?;
    }
    let text =
        read_text_file(file.path(), Settings::default().gpg_limit_mb)?.context("Expected text")?;
    assert_eq!(text.len(), 50_000_000);
    assert!(
        text.chunks_exact(block.len())
            .all(|chunk| chunk == block.as_bytes())
    );
    drop(text);
    file.as_file().set_len(100_000_001)?;
    let error = read_text_file(file.path(), 100).unwrap_err();
    assert!(error.to_string().contains("100 MB"));
    gpg::check_size(100_000_000, 100)?;
    gpg::check_size(100_000_001, 101)?;
    Ok(())
}

#[test]
fn signature_export_and_verification_command() -> Result<()> {
    let folder = tempfile::tempdir()?;
    let name = OsStr::new("-KeeRust's build.flatpak");
    let output = export_signature(folder.path(), name, b"first")?;
    assert_eq!(output, folder.path().join("-KeeRust's build.flatpak.asc"));
    assert!(export_signature(folder.path(), name, b"second").is_err());
    let (source, armor) = signature_pair(&output)?;
    assert_eq!(armor, b"first");
    assert_eq!(source, folder.path().join(name));
    assert!(open_regular(&source).is_err());
    std::fs::write(&source, b"original")?;
    assert!(open_regular(&source).is_ok());
    assert!(signature_pair(&source).is_err());
    assert_eq!(
        verify_command(name),
        "gpg --verify './-KeeRust'\"'\"'s build.flatpak.asc' './-KeeRust'\"'\"'s build.flatpak'"
    );
    Ok(())
}

#[test]
#[ignore = "requires a GTK display"]
fn gpg_window() -> Result<()> {
    use super::super::{BASE64_STANDARD, SessionWorker};
    use base64::Engine;
    use std::{os::unix::net::UnixDatagram, process::Command, sync::mpsc, time::Duration};

    super::init()?;
    let (ui, worker) = UnixDatagram::pair()?;
    worker.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut db = super::super::decode(
        Path::new("test"),
        b"KDBX\nname\t\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\ngroup\tUm9vdA==\n",
    )?;
    *db.session.get_mut() = Some(SessionWorker {
        child: None,
        pending: Some(yubikey::Pending::new(
            Command::new("sleep").arg("30").spawn()?,
            ui,
            "",
        )),
        path: db.path.clone(),
        envelope: vault::Locked::new()?,
        env_len: 0,
    });
    let material = gpg::generate(
        "Test",
        Zeroizing::new("test password".into()),
        gpg::Profile::Curve25519,
    )?;
    let mut catalog = format!(
        "KDBX\nname\t\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\ngroup\tUm9vdA==\ngroup\t{}\n",
        BASE64_STANDARD.encode("Root/GPG Keys")
    );
    use std::fmt::Write as _;
    writeln!(
        catalog,
        "0\t0\t{}\t{}",
        BASE64_STANDARD.encode("Root/GPG Keys"),
        BASE64_STANDARD.encode(&material.key.title)
    )?;
    let (header_sent, header_received) = mpsc::channel();
    let (gtk_tick, worker_tick) = mpsc::channel();
    let helper = std::thread::spawn(move || -> Result<()> {
        let mut buf = [0; 65536];
        let n = worker.recv(&mut buf)?;
        assert_eq!(&buf[..n], b"gpg-add\x000\x00test");
        worker.recv(&mut buf)?;
        worker.send(&(catalog.len() as u32).to_le_bytes())?;
        header_sent.send(())?;
        worker_tick.recv_timeout(Duration::from_secs(3))?;
        // Withhold the response body until the save dialog's GTK timer has run.
        for chunk in catalog.as_bytes().chunks(64) {
            worker.send(chunk)?;
        }
        let n = worker.recv(&mut buf)?;
        assert_eq!(&buf[..n], b"gpg-classes\x000\x00test");
        worker.recv(&mut buf)?;
        worker.send(&4u32.to_le_bytes())?;
        worker.send(b"0\t0\n")?;
        Ok(())
    });
    let mut gtk_tick = Some(gtk_tick);
    // SAFETY: The test owns the parent for the entire modal wait.
    let parent = Dialog(unsafe { gtk_dialog_new() });
    let saved = gpg::save(&mut db, &material, |ready, message| {
        wait_for_vault(
            parent.0,
            &mut || {
                if gtk_tick.is_some() && header_received.try_recv().is_ok() {
                    ensure!(!ready()?, "Save reported completion before the reply body");
                    gtk_tick.take().unwrap().send(())?;
                }
                ready()
            },
            message,
        )
    })?;
    assert!(saved);
    assert!(gtk_tick.is_none());
    assert_eq!(gpg::keys(&db)?[0].1.fingerprint, material.key.fingerprint);
    run(&mut db, &Settings::default(), Some(0))?;
    key_actions(
        parent.0,
        &mut db,
        0,
        &material.key,
        17,
        &Settings::default(),
    )?;
    helper.join().unwrap()
}
