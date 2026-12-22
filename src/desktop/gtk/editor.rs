use super::*;
pub enum EntryAction<T> {
    Save(T),
    Advanced(i32),
}

pub(in crate::desktop) fn entry_with_actions<T>(
    initial: Option<[&str; 4]>,
    settings: &Settings,
    stored: Option<(&Database, usize, &Dialog)>,
    mut save: impl FnMut(&str) -> Result<Option<T>>,
) -> Result<Option<EntryAction<T>>> {
    // SAFETY: The dialog owns all fields until their UTF-8 values have been copied.
    unsafe {
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(
            dialog.0,
            if initial.is_some() {
                c"View/Edit entry"
            } else {
                c"Add new entry"
            }
            .as_ptr(),
        );
        gtk_window_set_default_size(dialog.0, 740, 640);
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 16);
        gtk_box_set_spacing(area, 9);
        if initial.is_some() {
            let nav = gtk_box_new(0, 6);
            for (i, (title, icon)) in [
                (c"Custom fields", 57),
                (c"Attachments", 48),
                (c"History", 39),
                (c"Icon", 55),
            ]
            .into_iter()
            .enumerate()
            {
                let b = gtk_button_new_with_label(title.as_ptr());
                let svg = icons::DATABASE[icon];
                gtk_button_set_image(b, image(svg, 16)?);
                gtk_button_set_always_show_image(b, 1);
                connect(b, c"clicked", dialog.0, 3 + i as i32);
                gtk_box_pack_start(nav, b, 1, 1, 0);
            }
            gtk_box_pack_start(area, nav, 0, 1, 0);
            gtk_box_pack_start(area, gtk_separator_new(0), 0, 1, 0);
        }
        let form = gtk_grid_new();
        gtk_grid_set_column_spacing(form, 12);
        gtk_grid_set_row_spacing(form, 8);
        gtk_box_pack_start(area, form, 0, 1, 0);
        let show = gtk_check_button_new_with_label(c"Show".as_ptr());
        g_signal_connect_data(
            show,
            c"destroy".as_ptr(),
            cancel_reveal,
            null_mut(),
            None,
            0,
        );
        gtk_widget_set_tooltip_text(show, c"Show the new password and its confirmation".as_ptr());
        let generate = gtk_button_new_with_label(c"Generate".as_ptr());
        gtk_widget_set_tooltip_text(
            generate,
            c"Fill both password fields using the generator settings".as_ptr(),
        );
        connect(generate, c"clicked", dialog.0, 2);
        let copy = |index: i32, tip: &CStr| {
            let button = gtk_button_new_with_label(c"Copy".as_ptr());
            gtk_widget_set_tooltip_text(button, tip.as_ptr());
            connect(button, c"clicked", dialog.0, 20 + index);
            button
        };
        let mut fields = Vec::with_capacity(6);
        for (row, name) in [c"_Title", c"_Username", c"_Password", c"_Confirm", c"UR_L"]
            .iter()
            .enumerate()
        {
            let grid_row = row as i32 + i32::from(row == 4 && initial.is_some());
            let label = gtk_label_new_with_mnemonic(name.as_ptr());
            gtk_label_set_xalign(label, 0.);
            gtk_grid_attach(form, label, 0, grid_row, 1, 1);
            let password = matches!(row, 2 | 3);
            let input = entry_input((!password).then_some((dialog.0, 10 + row as i32)));
            gtk_entry_set_max_length(input, 512);
            if let Some(values) = initial
                && let Some(i) = [Some(0), Some(1), None, None, Some(2)][fields.len()]
            {
                gtk_entry_set_max_length(input, 0);
                let mut value = Zeroizing::new(values[i].to_owned());
                value.push('\0');
                gtk_entry_set_text(input, value.as_ptr().cast());
                ensure!(
                    CStr::from_ptr(gtk_entry_get_text(input)).to_bytes() == values[i].as_bytes(),
                    "Field is too long for the entry editor"
                );
            }
            gtk_label_set_mnemonic_widget(label, input);
            gtk_widget_set_hexpand(input, 1);
            if !password {
                gtk_entry_set_placeholder_text(
                    input,
                    match row {
                        0 => c"Entry title",
                        1 => c"Username or email",
                        _ => c"https://example.org",
                    }
                    .as_ptr(),
                );
            }

            if password {
                gtk_entry_set_visibility(input, 0);
                g_signal_connect_data(show, c"toggled".as_ptr(), show_password, input, None, 0);
                gtk_grid_attach(
                    form,
                    if row == 2 { show } else { generate },
                    2,
                    row as i32,
                    1,
                    1,
                );
                let hint = match (row, initial.is_some()) {
                    (2, true) => c"Leave blank to keep the stored password",
                    (2, false) => c"Enter or generate a password",
                    _ => c"Repeat the new password",
                };
                gtk_entry_set_placeholder_text(input, hint.as_ptr());
            }
            if !password {
                let tip = match row {
                    0 => c"Copy the title",
                    1 => c"Copy the username",
                    _ => c"Copy the URL",
                };
                gtk_grid_attach(form, copy(row as i32, tip), 2, grid_row, 1, 1);
            }
            if stored.is_some() && matches!(row, 1 | 2 | 4) {
                let (caption, id) = match row {
                    1 => (c"Type saved username", 31),
                    2 => (c"Type saved password", 32),
                    _ => (c"Open URL", 34),
                };
                let button = gtk_button_new_with_label(caption.as_ptr());
                connect(button, c"clicked", dialog.0, id);
                gtk_grid_attach(form, button, 3, grid_row, 1, 1);
                if row == 2 {
                    let copy_saved = gtk_button_new_with_label(c"Copy saved password".as_ptr());
                    connect(copy_saved, c"clicked", dialog.0, 33);
                    gtk_grid_attach(form, copy_saved, 3, 3, 1, 1);
                }
            }
            gtk_grid_attach(form, input, 1, grid_row, 1, 1);
            fields.push(input);
        }
        let mut clear_password = null_mut();
        if initial.is_some() {
            clear_password = gtk_check_button_new_with_label(c"Clear stored password".as_ptr());
            gtk_grid_attach(form, clear_password, 1, 4, 2, 1);
        }
        let label = gtk_label_new_with_mnemonic(c"_Notes".as_ptr());
        gtk_label_set_xalign(label, 0.);
        let notes_row = if initial.is_some() { 6 } else { 5 };
        gtk_grid_attach(form, label, 0, notes_row, 1, 1);
        gtk_grid_attach(form, copy(5, c"Copy all notes"), 2, notes_row, 1, 1);
        let scroll = gtk_scrolled_window_new(null_mut(), null_mut());
        gtk_scrolled_window_set_shadow_type(scroll, 1);
        gtk_widget_set_size_request(scroll, -1, 150);
        gtk_box_pack_start(area, scroll, 1, 1, 0);
        let notes_view = gtk_text_view_new();
        gtk_label_set_mnemonic_widget(label, notes_view);
        gtk_widget_set_tooltip_text(
            notes_view,
            c"Select text and press Ctrl+C to copy. Tab moves to the next control.".as_ptr(),
        );
        guard_clipboard(notes_view, Some((dialog.0, 15)));
        gtk_text_view_set_wrap_mode(notes_view, 3);
        gtk_text_view_set_accepts_tab(notes_view, 0);
        gtk_text_view_set_left_margin(notes_view, 12);
        gtk_text_view_set_right_margin(notes_view, 12);
        gtk_text_view_set_top_margin(notes_view, 10);
        gtk_text_view_set_bottom_margin(notes_view, 10);
        gtk_text_view_set_pixels_below_lines(notes_view, 3);
        gtk_container_add(scroll, notes_view);
        if let Some(values) = initial {
            let notes = values[3];
            gtk_text_buffer_set_text(
                gtk_text_view_get_buffer(notes_view),
                notes.as_ptr().cast(),
                i32::try_from(notes.len())?,
            );
        }
        fields.push(notes_view);

        gtk_dialog_add_button(dialog.0, c"Cancel".as_ptr(), -6);
        gtk_dialog_add_button(
            dialog.0,
            if initial.is_some() {
                c"Save changes"
            } else {
                c"Add entry"
            }
            .as_ptr(),
            1,
        );
        gtk_widget_show_all(dialog.0);
        gtk_widget_grab_focus(fields[0]);
        #[cfg(test)]
        {
            assert!(gtk_widget_get_allocated_height(scroll) > 200);
            assert!(gtk_widget_get_allocated_width(scroll) > 600);
            assert_eq!(gtk_entry_get_visibility(fields[2]), 0);
            unsafe extern "C" {
                fn gtk_editable_select_region(entry: Widget, start: i32, end: i32);
            }
            gtk_editable_select_region(fields[0], 0, 2);
            assert_eq!(
                selected_text(fields[0], false)?.as_slice(),
                if initial.is_some() {
                    b"Te"
                } else {
                    b"" as &[u8]
                }
            );
            gtk_toggle_button_set_active(show, 1);
            assert_ne!(gtk_entry_get_visibility(fields[3]), 0);
            gtk_toggle_button_set_active(show, 0);
            assert_eq!(gtk_entry_get_visibility(fields[2]), 0);
            if let Some(values) = initial {
                assert_eq!(CStr::from_ptr(gtk_entry_get_text(fields[1])), c"user");
                assert_eq!(CStr::from_ptr(gtk_entry_get_text(fields[2])), c"");
                assert_eq!(
                    CStr::from_ptr(gtk_entry_get_text(fields[4])),
                    c"https://example.org"
                );
                assert_eq!(
                    read_notes(notes_view, false)?.as_slice(),
                    values[3].as_bytes()
                );
                gtk_entry_set_text(fields[1], c"updated".as_ptr());
            } else {
                gtk_entry_set_text(fields[0], c"New".as_ptr());
                gtk_text_buffer_set_text(
                    gtk_text_view_get_buffer(notes_view),
                    c"first\nsecond".as_ptr(),
                    -1,
                );
            }
            g_timeout_add(200, accept_dialog, dialog.0);
        }
        loop {
            let response = run_dialog(dialog.0, false);
            match response {
                31..=34 => {
                    gtk_toggle_button_set_active(show, 0);
                    let Some((db, index, window)) = stored else {
                        continue;
                    };
                    let result = (|| -> Result<()> {
                        ensure!(db.current(), "Database changed. Reopen it first.");
                        match response {
                            34 => open_url(CStr::from_ptr(gtk_entry_get_text(fields[4])).to_str()?),
                            33 => {
                                let value = db.invoke("copy", index, "Password")?;
                                if wayland() {
                                    clipboard::portal_copy(value, settings.timeout)
                                } else {
                                    clipboard::guarded(value, settings)
                                }
                            }
                            _ => {
                                let action = if response == 31 {
                                    "EntryAutoTypeUsername"
                                } else {
                                    "EntryAutoTypePassword"
                                };
                                dialog.hide();
                                db.auto_type(
                                    index,
                                    super::super::builtin_autotype(action, settings.autotype_tab),
                                    settings,
                                    window,
                                )
                            }
                        }
                    })();
                    if !idle_lock_pending() {
                        gtk_widget_show_all(dialog.0);
                    }
                    if let Err(error) = result {
                        info("Entry", &error.to_string())?;
                    }
                    continue;
                }
                id @ (10 | 11 | 14 | 15 | 20 | 21 | 24 | 25) => {
                    if let Err(e) =
                        copy_text(fields[(id % 10) as usize], id % 10 == 5, id >= 20, settings)
                    {
                        info("Clipboard", &e.to_string())?;
                    }
                    continue;
                }
                2 => {
                    let mut generated = generated_password(settings)?;
                    gtk_toggle_button_set_active(show, 0);
                    generated.push('\0');
                    for i in [2, 3] {
                        gtk_entry_set_text(fields[i], generated.as_ptr().cast());
                    }
                    if !clear_password.is_null() {
                        gtk_toggle_button_set_active(clear_password, 0);
                    }
                    continue;
                }
                1 | 3..=6 => {}
                _ => break,
            }
            let notes = read_notes(fields[5], false)?;
            let text = |i: usize| -> Result<&[u8]> {
                if i == 5 {
                    Ok(notes.as_slice())
                } else {
                    Ok(CStr::from_ptr(gtk_entry_get_text(fields[i])).to_bytes())
                }
            };
            if (3..=6).contains(&response)
                && let Some(values) = initial
            {
                let changed = gtk_toggle_button_get_active(clear_password) != 0
                    || !text(2)?.is_empty()
                    || !text(3)?.is_empty()
                    || [0, 1, 4, 5]
                        .into_iter()
                        .zip(values)
                        .any(|(i, v)| text(i).is_ok_and(|current| current != v.as_bytes()));
                if changed
                    && !confirm(
                        "Discard unsaved changes and open fields, files and history?",
                        "Discard changes",
                    )?
                {
                    continue;
                }
                return Ok(Some(EntryAction::Advanced(response - 3)));
            }
            let mut mask = 1u8;
            if let Some(values) = initial {
                for (field, original, bit) in [(1, 1, 2), (4, 2, 8), (5, 3, 16)] {
                    if text(field)? != values[original].as_bytes() {
                        mask |= bit;
                    }
                }
                if !text(2)?.is_empty() && gtk_toggle_button_get_active(clear_password) != 0 {
                    info(
                        "Entry",
                        "Uncheck Clear stored password to set a new password.",
                    )?;
                    continue;
                }
                if !text(2)?.is_empty() || gtk_toggle_button_get_active(clear_password) != 0 {
                    if text(2)?.is_empty()
                        && !confirm("Clear the stored password?", "Clear password")?
                    {
                        continue;
                    }
                    mask |= 4;
                }
                if mask == 1 && text(0)? == values[0].as_bytes() && text(3)?.is_empty() {
                    break;
                }
            }
            if text(2)? != text(3)? {
                info("Entry", "The passwords do not match.")?;
                continue;
            }
            if text(0)?.is_empty() {
                info("Entry", "Enter a title.")?;
                continue;
            }
            let mut capacity = 4 + usize::from(initial.is_some());
            for (bit, i) in [0, 1, 2, 4, 5].into_iter().enumerate() {
                if initial.is_none() || mask & (1 << bit) != 0 {
                    capacity += text(i)?.len();
                }
            }
            if capacity > 65536 {
                info(
                    "Entry too large",
                    "The changed fields exceed the 64 KiB session limit. Shorten them before saving.",
                )?;
                continue;
            }
            let mut result = Zeroizing::new(String::with_capacity(capacity));
            if initial.is_some() {
                result.push(char::from(mask));
            }
            for (bit, i) in [0, 1, 2, 4, 5].into_iter().enumerate() {
                if i != 0 {
                    result.push('\0');
                }
                if initial.is_none() || mask & (1 << bit) != 0 {
                    result.push_str(std::str::from_utf8(text(i)?)?);
                }
            }
            gtk_toggle_button_set_active(show, 0);
            if let Some(saved) = save(&result)? {
                return Ok(Some(EntryAction::Save(saved)));
            }
            #[cfg(test)]
            g_timeout_add(100, accept_dialog, dialog.0);
        }
        Ok(None)
    }
}

pub fn advanced(
    attrs: &[&str],
    files: &[String],
    history: &[String],
    icon: usize,
    initial_page: i32,
    mut preview: impl FnMut(&str, usize) -> Result<()>,
) -> Result<Option<(&'static str, usize)>> {
    // SAFETY: The dialog owns each page, its list and the buttons until dismissal.
    unsafe {
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, c"Fields, files and history".as_ptr());
        gtk_window_set_default_size(dialog.0, 650, 420);
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 12);
        let book = gtk_notebook_new();
        gtk_box_pack_start(area, book, 1, 1, 0);
        let page = |title: &str| -> Result<Widget> {
            let body = gtk_box_new(1, 10);
            gtk_container_set_border_width(body, 12);
            gtk_notebook_append_page(book, body, gtk_label_new(CString::new(title)?.as_ptr()));
            Ok(body)
        };
        let mut actions = Vec::new();
        let mut section =
            |title: &str, items: &[&str], buttons: &[(&str, &'static str, bool)]| -> Result<()> {
                let body = page(&format!("{title} ({})", items.len()))?;
                let list = gtk_list_box_new();
                let scroll = gtk_scrolled_window_new(null_mut(), null_mut());
                gtk_scrolled_window_set_shadow_type(scroll, 1);
                gtk_container_add(scroll, list);
                gtk_box_pack_start(body, scroll, 1, 1, 0);
                if items.is_empty() {
                    let empty = if title == "History" {
                        c"No saved versions. Use Snapshot to save the current fields and icon."
                    } else {
                        c"No items yet."
                    };
                    let label = gtk_label_new(empty.as_ptr());
                    gtk_container_add(list, label);
                    gtk_widget_set_sensitive(list, 0);
                } else {
                    for item in items {
                        let line = gtk_box_new(0, 8);
                        gtk_container_set_border_width(line, 8);
                        let label = gtk_label_new(CString::new(*item)?.as_ptr());
                        gtk_label_set_xalign(label, 0.);
                        gtk_label_set_ellipsize(label, 3);
                        gtk_box_pack_start(line, label, 1, 1, 0);
                        gtk_container_add(list, line);
                    }
                    gtk_list_box_select_row(list, gtk_list_box_get_row_at_index(list, 0));
                }
                let row = gtk_box_new(0, 5);
                gtk_box_pack_start(body, row, 0, 1, 0);
                for &(caption, op, needs_item) in buttons {
                    let button = gtk_button_new_with_label(CString::new(caption)?.as_ptr());
                    gtk_widget_set_sensitive(button, (!needs_item || !items.is_empty()).into());
                    gtk_box_pack_start(row, button, 0, 0, 0);
                    actions.push((op, list, needs_item));
                    connect(button, c"clicked", dialog.0, actions.len() as i32);
                }
                Ok(())
            };
        section(
            "Custom fields",
            attrs,
            &[
                ("Add", "new-attribute", false),
                ("Show", "attribute-view", true),
                ("Edit", "attribute", true),
                ("Copy", "attribute-copy", true),
                ("Delete", "attribute-delete", true),
            ],
        )?;
        section(
            "Attachments",
            &files.iter().map(String::as_str).collect::<Vec<_>>(),
            &[
                ("Attach", "attach", false),
                ("Size", "attachment-size", true),
                ("Save as…", "extract", true),
                ("Remove", "detach", true),
            ],
        )?;
        section(
            "History",
            &history.iter().map(String::as_str).collect::<Vec<_>>(),
            &[
                ("Show", "preview", true),
                ("Snapshot", "snapshot", false),
                ("Restore fields", "restore", true),
                ("Delete", "forget-version", true),
            ],
        )?;
        let area = page("Icon")?;
        gtk_box_pack_start(
            area,
            gtk_label_new(CString::new(format!("Entry icon • current ID {icon}"))?.as_ptr()),
            0,
            0,
            0,
        );
        let mut row = null_mut();
        for (i, bytes) in icons::DATABASE.iter().enumerate() {
            if i % 12 == 0 {
                row = gtk_box_new(0, 2);
                gtk_box_pack_start(area, row, 0, 0, 0);
            }
            let button = gtk_button_new();
            gtk_button_set_image(button, image(bytes, 20)?);
            gtk_button_set_always_show_image(button, 1);
            gtk_widget_set_tooltip_text(button, CString::new(format!("Set icon {i}"))?.as_ptr());
            gtk_box_pack_start(row, button, 0, 0, 0);
            connect(button, c"clicked", dialog.0, 100 + i as i32);
        }
        gtk_dialog_add_button(dialog.0, c"Close".as_ptr(), -6);
        #[cfg(test)]
        g_timeout_add(80, accept_dialog, dialog.0);
        gtk_widget_show_all(dialog.0);
        gtk_notebook_set_current_page(book, initial_page);
        #[cfg(test)]
        {
            unsafe extern "C" {
                fn gtk_notebook_get_current_page(book: Widget) -> i32;
            }
            assert_eq!(gtk_notebook_get_current_page(book), initial_page);
        }
        loop {
            let response = run_dialog(dialog.0, false);
            if response >= 100 {
                return Ok(Some(("icon", (response - 100) as usize)));
            }
            if response <= 0 {
                return Ok(None);
            }
            let (op, list, needs_item) = actions[response as usize - 1];
            let row = gtk_list_box_get_selected_row(list);
            ensure!(!needs_item || !row.is_null(), "Select an item");
            let index = if needs_item {
                gtk_list_box_row_get_index(row) as usize
            } else {
                0
            };
            if matches!(op, "preview" | "attribute-view" | "attachment-size") {
                preview(op, index)?;
                continue;
            }
            return Ok(Some((op, index)));
        }
    }
}
