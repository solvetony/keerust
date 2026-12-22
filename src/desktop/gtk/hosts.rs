use super::*;

pub(crate) fn intent_host(
    labels: &[String],
    path: &Path,
) -> Result<Option<crate::desktop::intent::HostAction>> {
    use crate::desktop::intent::HostAction;
    // SAFETY: The dialog owns the host selector and response buttons.
    unsafe {
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, c"IntentAIOps (SSH Connection)".as_ptr());
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 16);
        gtk_box_set_spacing(area, 10);
        gtk_window_set_default_size(dialog.0, 620, 420);
        let header = gtk_box_new(0, 10);
        gtk_box_pack_start(header, image(icons::DATABASE[30], 28)?, 0, 0, 0);
        let heading = gtk_label_new(c"SSH Connections".as_ptr());
        gtk_style_context_add_class(gtk_widget_get_style_context(heading), c"title".as_ptr());
        gtk_box_pack_start(header, heading, 0, 0, 0);
        let count = CString::new(format!("{} hosts", labels.len()))?;
        let count = gtk_label_new(count.as_ptr());
        gtk_style_context_add_class(gtk_widget_get_style_context(count), c"dim-label".as_ptr());
        gtk_box_pack_start(header, count, 0, 0, 4);
        gtk_box_pack_start(area, header, 0, 0, 0);
        let file = gtk_label_new(CString::new(path.to_string_lossy().as_bytes())?.as_ptr());
        wrap_label(file);
        gtk_label_set_xalign(file, 0.);
        gtk_box_pack_start(area, file, 0, 0, 0);
        let search = gtk_search_entry_new();
        gtk_entry_set_placeholder_text(search, c"Filter by hostname or address".as_ptr());
        gtk_box_pack_start(area, search, 0, 0, 0);
        let body = gtk_box_new(0, 16);
        gtk_box_pack_start(area, body, 1, 1, 0);
        let list = gtk_list_box_new();
        gtk_list_box_set_activate_on_single_click(list, 0);
        let left = gtk_box_new(1, 6);
        gtk_box_pack_start(body, left, 1, 1, 0);
        let headings = gtk_box_new(0, 8);
        gtk_box_pack_start(left, headings, 0, 0, 0);
        unsafe extern "C" {
            fn gtk_list_box_set_sort_func(
                list: Widget,
                sort: unsafe extern "C" fn(Widget, Widget, Widget) -> i32,
                data: Widget,
                destroy: Option<unsafe extern "C" fn(Widget)>,
            );
            fn gtk_box_set_homogeneous(widget: Widget, homogeneous: i32);
        }
        unsafe extern "C" fn compare(a: Widget, b: Widget, key: Widget) -> i32 {
            // SAFETY: Both rows retain their labels and key is a static property name.
            unsafe {
                let value =
                    |row| CStr::from_ptr(gtk_label_get_text(g_object_get_data(row, key.cast())));
                value(a).cmp(value(b)) as i32
            }
        }
        unsafe extern "C" fn sort(button: Widget, list: Widget) {
            // SAFETY: The label key has static storage and the button belongs to the dialog.
            unsafe {
                let key = g_object_get_data(button, c"column".as_ptr());
                gtk_list_box_set_sort_func(list, compare, key, None);
            }
        }
        gtk_box_set_homogeneous(headings, 1);
        for (caption, key) in [(c"Hostname", c"host-label"), (c"Address", c"address-label")] {
            let button = gtk_button_new_with_label(caption.as_ptr());
            g_object_set_data(button, c"column".as_ptr(), key.as_ptr().cast_mut().cast());
            g_signal_connect_data(button, c"clicked".as_ptr(), sort, list, None, 0);
            gtk_box_pack_start(headings, button, 1, 1, 0);
        }
        for (index, host) in labels.iter().enumerate() {
            let row = gtk_box_new(0, 10);
            gtk_box_set_homogeneous(row, 1);
            gtk_container_set_border_width(row, 8);
            gtk_container_add(list, row);
            let item = gtk_list_box_get_row_at_index(list, index as i32);
            g_object_set_data(item, c"index".as_ptr(), (index + 1) as Widget);
            let (name, address) = host.split_once('\n').unwrap_or((host, ""));
            for (text, key) in [(name, c"host-label"), (address, c"address-label")] {
                let label = gtk_label_new(CString::new(text)?.as_ptr());
                gtk_label_set_ellipsize(label, 3);
                gtk_label_set_xalign(label, 0.);
                gtk_widget_set_tooltip_text(label, CString::new(text)?.as_ptr());
                gtk_box_pack_start(row, label, 1, 1, 0);
                g_object_set_data(item, key.as_ptr(), label);
            }
        }
        let scroll = gtk_scrolled_window_new(null_mut(), null_mut());
        gtk_container_add(scroll, list);
        gtk_box_pack_start(left, scroll, 1, 1, 0);
        let panel = gtk_box_new(1, 8);
        gtk_box_pack_start(body, panel, 0, 0, 0);
        let button = |label: &CStr, response, action: &str| -> Result<()> {
            let widget = gtk_button_new_with_label(label.as_ptr());
            if let Some(svg) = icons::action(action) {
                gtk_button_set_image(widget, image(svg, 16)?);
                gtk_button_set_always_show_image(widget, 1);
            }
            connect(widget, c"clicked", dialog.0, response);
            if matches!(response, 1 | 2 | 4) {
                gtk_widget_set_sensitive(widget, (!labels.is_empty()).into());
            }
            gtk_box_pack_start(panel, widget, 0, 0, 0);
            Ok(())
        };
        button(c"Type SSH command", 1, "IntentAIOps (SSH Connection)")?;
        button(c"Type SSH credential", 2, "EntryCopyPassword")?;
        gtk_box_pack_start(panel, gtk_separator_new(0), 0, 0, 4);
        let port = gtk_spin_button_new_with_range(1.0, 65535.0, 1.0);
        gtk_spin_button_set_value(port, 1080.0);
        let port_label = gtk_label_new(c"Local SOCKS port".as_ptr());
        gtk_label_set_mnemonic_widget(port_label, port);
        gtk_box_pack_start(panel, port_label, 0, 0, 0);
        gtk_box_pack_start(panel, port, 0, 0, 0);
        button(c"Type SOCKS command", 4, "IntentAIOps (SSH Connection)")?;
        gtk_box_pack_start(panel, gtk_box_new(1, 0), 1, 1, 0);
        button(c"Choose settings file…", 3, "DatabaseOpen")?;
        button(c"Close", -6, "Cancel")?;
        let hint = gtk_label_new(
            c"Focus your terminal within five seconds and press Enter after KeeRust types the command. Use the credential action at the matching prompt. Stop a SOCKS tunnel with Ctrl+C in its terminal.".as_ptr(),
        );
        wrap_label(hint);
        gtk_label_set_xalign(hint, 0.0);
        gtk_box_pack_start(area, hint, 0, 0, 0);
        unsafe extern "C" fn filter(search: Widget, list: Widget) {
            // SAFETY: Each row owns both labels used to filter it.
            unsafe {
                let query = CStr::from_ptr(gtk_entry_get_text(search))
                    .to_string_lossy()
                    .to_lowercase();
                let mut first: Widget = null_mut();
                for i in 0..i32::MAX {
                    let row = gtk_list_box_get_row_at_index(list, i);
                    if row.is_null() {
                        break;
                    }
                    let matches = [c"host-label", c"address-label"].iter().any(|key| {
                        let label = g_object_get_data(row, key.as_ptr());
                        CStr::from_ptr(gtk_label_get_text(label))
                            .to_string_lossy()
                            .to_lowercase()
                            .contains(&query)
                    });
                    gtk_widget_set_visible(row, matches.into());
                    if matches && first.is_null() {
                        first = row;
                    }
                }
                gtk_list_box_select_row(list, first);
            }
        }
        unsafe extern "C" fn activate(list: Widget, row: Widget, dialog: Widget) {
            // SAFETY: The activated row and dialog are live for this signal.
            unsafe {
                gtk_list_box_select_row(list, row);
                gtk_dialog_response(dialog, 1);
            }
        }
        g_signal_connect_data(search, c"changed".as_ptr(), filter, list, None, 0);
        connect(search, c"activate", dialog.0, 1);
        g_signal_connect_object(list, c"row-activated".as_ptr(), activate, dialog.0, 0);
        gtk_list_box_select_row(list, gtk_list_box_get_row_at_index(list, 0));
        gtk_widget_show_all(dialog.0);
        #[cfg(test)]
        {
            gtk_list_box_set_sort_func(
                list,
                compare,
                c"address-label".as_ptr().cast_mut().cast(),
                None,
            );
            gtk_entry_set_text(search, c"192.0.2.1".as_ptr());
            g_timeout_add(50, accept_dialog, dialog.0);
        }
        let action = run_dialog(dialog.0, false);
        let selected = gtk_list_box_get_selected_row(list);
        let index = if selected.is_null() || gtk_widget_get_visible(selected) == 0 {
            -1
        } else {
            g_object_get_data(selected, c"index".as_ptr()) as usize as i32 - 1
        };
        Ok(match action {
            1 if index >= 0 => Some(HostAction::Command(index as usize, None)),
            4 if index >= 0 => {
                gtk_spin_button_update(port);
                Some(HostAction::Command(
                    index as usize,
                    Some(u16::try_from(gtk_spin_button_get_value_as_int(port))?),
                ))
            }
            2 if index >= 0 => Some(HostAction::Password(index as usize)),
            3 => Some(HostAction::Browse),
            _ => None,
        })
    }
}
