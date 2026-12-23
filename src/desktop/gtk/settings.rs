use super::*;

#[test]
#[ignore = "requires a GTK display"]
fn gpg_file_limit_dialog() -> Result<()> {
    super::init()?;
    for gpg_limit_mb in [100, 180] {
        let prefs = Settings {
            gpg_limit_mb,
            ..Settings::default()
        };
        let saved = settings(&prefs)?.ok_or_else(|| anyhow::anyhow!("Settings dismissed"))?;
        assert_eq!(saved.gpg_limit_mb, gpg_limit_mb);
        assert_eq!(saved.limits, prefs.limits);
    }
    Ok(())
}

pub(crate) fn settings(settings: &Settings) -> Result<Option<Settings>> {
    // SAFETY: The modal dialog owns all settings controls until the values are copied.
    unsafe {
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, c"Settings".as_ptr());
        let notebook = gtk_notebook_new();
        gtk_box_pack_start(gtk_dialog_get_content_area(dialog.0), notebook, 1, 1, 0);
        let page = |title: &CStr| {
            let area = gtk_box_new(1, 12);
            gtk_container_set_border_width(area, 18);
            gtk_notebook_append_page(notebook, area, gtk_label_new(title.as_ptr()));
            area
        };
        unsafe extern "C" {
            fn gtk_notebook_set_tab_pos(book: Widget, side: i32);
            fn gtk_notebook_get_current_page(book: Widget) -> i32;
        }
        gtk_notebook_set_tab_pos(notebook, 0);
        let area = page(c"General");
        let security = page(c"Security");
        let clipboard_page = page(c"Clipboard");
        let typing = page(c"Auto-Type");
        let generator = page(c"Generator");
        let tools = page(c"Tools");
        let show = gtk_check_button_new_with_label(c"Show toolbar".as_ptr());
        gtk_toggle_button_set_active(show, settings.toolbar.into());
        gtk_box_pack_start(area, show, 0, 0, 0);
        let group = gtk_check_button_new_with_label(c"Show group column in entry list".as_ptr());
        gtk_toggle_button_set_active(group, settings.show_group.into());
        gtk_box_pack_start(area, group, 0, 0, 0);
        let removal = gtk_check_button_new_with_label(
            c"Lock all databases when the monitored YubiKey is removed".as_ptr(),
        );
        gtk_toggle_button_set_active(removal, settings.lock_on_removal.into());
        gtk_box_pack_start(security, removal, 0, 0, 0);
        let backup = gtk_check_button_new_with_label(
            c"Save an encrypted backup before upgrading to RQDBX".as_ptr(),
        );
        gtk_toggle_button_set_active(backup, settings.backup_upgrade.into());
        gtk_box_pack_start(security, backup, 0, 0, 0);
        let search_enter =
            gtk_check_button_new_with_label(c"Search only when I press Enter".as_ptr());
        gtk_toggle_button_set_active(search_enter, settings.search_enter.into());
        gtk_box_pack_start(area, search_enter, 0, 0, 0);
        let hide_intentaiops =
            gtk_check_button_new_with_label(c"Hide IntentAIOps from Tools".as_ptr());
        gtk_toggle_button_set_active(hide_intentaiops, settings.hide_intentaiops.into());
        gtk_box_pack_start(tools, hide_intentaiops, 0, 0, 0);
        let hide_gpg_master =
            gtk_check_button_new_with_label(c"Hide GPG Master from Tools".as_ptr());
        gtk_toggle_button_set_active(hide_gpg_master, settings.hide_gpg_master.into());
        gtk_box_pack_start(tools, hide_gpg_master, 0, 0, 0);
        let hide_rqkey_hide =
            gtk_check_button_new_with_label(c"Hide RQKey Hide from Tools".as_ptr());
        gtk_toggle_button_set_active(hide_rqkey_hide, settings.hide_rqkey_hide.into());
        gtk_box_pack_start(tools, hide_rqkey_hide, 0, 0, 0);
        let autotype_tab = gtk_check_button_new_with_label(c"Press Tab before Auto-Type".as_ptr());
        gtk_toggle_button_set_active(autotype_tab, settings.autotype_tab.into());
        gtk_box_pack_start(typing, autotype_tab, 0, 0, 0);

        let numeric = |parent, label: &CStr, min, max, value| {
            let row = gtk_box_new(0, 14);
            let caption = gtk_label_new(label.as_ptr());
            gtk_label_set_xalign(caption, 0.0);
            let spin = gtk_spin_button_new_with_range(min, max, 1.0);
            gtk_spin_button_set_value(spin, value);
            gtk_label_set_mnemonic_widget(caption, spin);
            gtk_box_pack_start(row, caption, 1, 1, 0);
            gtk_box_pack_start(row, spin, 0, 0, 0);
            gtk_box_pack_start(parent, row, 0, 1, 0);
            spin
        };
        let delay = numeric(
            typing,
            c"Delay per key (milliseconds)",
            0.,
            250.,
            f64::from(settings.key_delay),
        );
        let seconds = numeric(
            clipboard_page,
            c"Clear clipboard after (seconds)",
            1.,
            300.,
            f64::from(settings.timeout),
        );
        let lock = numeric(
            security,
            c"Lock after inactivity (seconds)",
            5.,
            3600.,
            f64::from(settings.idle),
        );
        let session = numeric(
            security,
            c"Maximum session (minutes, 0 disables)",
            0.,
            1440.,
            f64::from(settings.session_minutes),
        );
        let note = gtk_label_new(c"At the limit all databases lock, even during use.\nUnlocking requires your factors and may prompt for the YubiKey again.".as_ptr());
        gtk_label_set_xalign(note, 0.);
        gtk_box_pack_start(security, note, 0, 0, 0);
        let reveal = numeric(
            security,
            c"Hide revealed passwords after (seconds)",
            1.,
            120.,
            f64::from(settings.reveal_seconds),
        );
        let length = numeric(
            generator,
            c"Password length",
            12.,
            128.,
            settings.length as f64,
        );
        let indicator = gtk_label_new(CString::new(clipboard::indicator().label())?.as_ptr());
        gtk_label_set_xalign(indicator, 0.0);
        gtk_box_pack_start(clipboard_page, indicator, 0, 0, 0);
        let symbols = gtk_check_button_new_with_label(
            c"Include special characters in generated passwords".as_ptr(),
        );
        gtk_toggle_button_set_active(symbols, settings.symbols.into());
        gtk_box_pack_start(generator, symbols, 0, 0, 0);
        let entries = file_limit_settings(notebook, settings)?;
        gtk_dialog_add_button(dialog.0, c"Reset this section".as_ptr(), 3);
        gtk_dialog_add_button(dialog.0, c"Permissions…".as_ptr(), 2);
        gtk_dialog_add_button(dialog.0, c"Cancel".as_ptr(), -6);
        gtk_dialog_add_button(dialog.0, c"OK".as_ptr(), 1);
        #[cfg(test)]
        g_timeout_add(80, accept_dialog, dialog.0);
        gtk_widget_show_all(dialog.0);
        loop {
            match run_dialog(dialog.0, false) {
                3 => {
                    let defaults = Settings::default();
                    match gtk_notebook_get_current_page(notebook) {
                        0 => {
                            gtk_toggle_button_set_active(show, defaults.toolbar.into());
                            gtk_toggle_button_set_active(group, defaults.show_group.into());
                            gtk_toggle_button_set_active(
                                search_enter,
                                defaults.search_enter.into(),
                            );
                        }
                        1 => {
                            gtk_toggle_button_set_active(removal, defaults.lock_on_removal.into());
                            gtk_toggle_button_set_active(backup, defaults.backup_upgrade.into());
                            gtk_spin_button_set_value(lock, defaults.idle.into());
                            gtk_spin_button_set_value(session, defaults.session_minutes.into());
                            gtk_spin_button_set_value(reveal, defaults.reveal_seconds.into());
                        }
                        2 => gtk_spin_button_set_value(seconds, defaults.timeout.into()),
                        3 => {
                            gtk_spin_button_set_value(delay, defaults.key_delay.into());
                            gtk_toggle_button_set_active(autotype_tab, defaults.autotype_tab.into())
                        }
                        4 => {
                            gtk_spin_button_set_value(length, defaults.length as f64);
                            gtk_toggle_button_set_active(symbols, defaults.symbols.into());
                        }
                        5 => {
                            gtk_toggle_button_set_active(
                                hide_intentaiops,
                                defaults.hide_intentaiops.into(),
                            );
                            gtk_toggle_button_set_active(
                                hide_gpg_master,
                                defaults.hide_gpg_master.into(),
                            );
                            gtk_toggle_button_set_active(
                                hide_rqkey_hide,
                                defaults.hide_rqkey_hide.into(),
                            );
                        }
                        6 => {
                            for (entry, limit) in entries
                                .iter()
                                .zip(defaults.limits.into_iter().chain([defaults.gpg_limit_mb]))
                            {
                                gtk_spin_button_set_value(*entry, limit.into());
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                2 => {
                    permissions(
                        settings.hide_intentaiops
                            || gtk_toggle_button_get_active(hide_intentaiops) != 0,
                    )?;
                    continue;
                }
                1 => {}
                _ => break,
            }
            let mut limits = settings.limits;
            let mut gpg_limit_mb = settings.gpg_limit_mb;
            for (entry, limit) in entries
                .iter()
                .zip(limits.iter_mut().chain([&mut gpg_limit_mb]))
            {
                gtk_spin_button_update(*entry);
                *limit = u16::try_from(gtk_spin_button_get_value_as_int(*entry))?;
            }
            for control in [seconds, lock, length, session, reveal, delay] {
                gtk_spin_button_update(control);
            }
            return Ok(Some(Settings {
                limits,
                gpg_limit_mb,
                lock_on_removal: gtk_toggle_button_get_active(removal) != 0,
                backup_upgrade: gtk_toggle_button_get_active(backup) != 0,
                show_group: gtk_toggle_button_get_active(group) != 0,
                key_delay: gtk_spin_button_get_value_as_int(delay) as u16,
                session_minutes: gtk_spin_button_get_value_as_int(session) as u32,
                reveal_seconds: gtk_spin_button_get_value_as_int(reveal) as u32,
                toolbar: gtk_toggle_button_get_active(show) != 0,
                search_enter: gtk_toggle_button_get_active(search_enter) != 0,
                autotype_tab: gtk_toggle_button_get_active(autotype_tab) != 0,
                hide_intentaiops: gtk_toggle_button_get_active(hide_intentaiops) != 0,
                hide_gpg_master: gtk_toggle_button_get_active(hide_gpg_master) != 0,
                hide_rqkey_hide: gtk_toggle_button_get_active(hide_rqkey_hide) != 0,
                timeout: gtk_spin_button_get_value_as_int(seconds) as u32,
                idle: gtk_spin_button_get_value_as_int(lock) as u32,
                length: gtk_spin_button_get_value_as_int(length) as usize,
                symbols: gtk_toggle_button_get_active(symbols) != 0,
            }));
        }
        Ok(None)
    }
}

fn file_limit_settings(notebook: Widget, settings: &Settings) -> Result<Vec<Widget>> {
    // SAFETY: The settings notebook owns the page and its controls on the GTK thread.
    unsafe {
        let page = gtk_box_new(1, 16);
        gtk_container_set_border_width(page, 18);
        gtk_notebook_append_page(notebook, page, gtk_label_new(c"File Limits".as_ptr()));
        let description = CString::new(format!(
            "Set maximum sizes for databases and GPG Master text files.\nAllowed range: 1 to {} MB.",
            vault::MAX_MB
        ))?;
        let hint = gtk_label_new(description.as_ptr());
        wrap_label(hint);
        gtk_label_set_xalign(hint, 0.0);
        gtk_box_pack_start(page, hint, 0, 0, 0);
        let grid = gtk_grid_new();
        gtk_grid_set_row_spacing(grid, 8);
        gtk_grid_set_column_spacing(grid, 12);
        gtk_box_pack_start(page, grid, 0, 1, 0);
        let mut entries = Vec::new();
        for (row, (format, limit)) in vault::FILE_TYPES
            .into_iter()
            .zip(settings.limits)
            .chain([("GPG Master", settings.gpg_limit_mb)])
            .enumerate()
        {
            let label = gtk_label_new(CString::new(format)?.as_ptr());
            gtk_label_set_xalign(label, 0.0);
            let entry = gtk_spin_button_new_with_range(1.0, f64::from(vault::MAX_MB), 1.0);
            gtk_spin_button_set_value(entry, f64::from(limit));
            gtk_label_set_mnemonic_widget(label, entry);
            gtk_grid_attach(grid, label, 0, row as i32, 1, 1);
            gtk_grid_attach(grid, entry, 1, row as i32, 1, 1);
            gtk_grid_attach(grid, gtk_label_new(c"MB".as_ptr()), 2, row as i32, 1, 1);
            entries.push(entry);
        }
        Ok(entries)
    }
}
