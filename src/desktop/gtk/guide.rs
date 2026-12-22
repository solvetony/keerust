use super::*;
use crate::desktop::protection;

unsafe extern "C" {
    fn gtk_label_set_markup(label: Widget, markup: Text);
    fn gtk_expander_new(label: Text) -> Widget;
}

pub fn memory_warning(status: &str) -> Result<()> {
    // SAFETY: The modal dialog owns its children and copies all label text.
    unsafe {
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, c"Flatpak and memory protection".as_ptr());
        gtk_window_set_default_size(dialog.0, 660, 560);
        let area = gtk_dialog_get_content_area(dialog.0);
        let scroll = gtk_scrolled_window_new(null_mut(), null_mut());
        let page = gtk_box_new(1, 10);
        gtk_container_set_border_width(page, 20);
        gtk_container_add(scroll, page);
        gtk_box_pack_start(area, scroll, 1, 1, 0);
        let paragraph = |parent, text: &str| -> Result<()> {
            let label = gtk_label_new(CString::new(text)?.as_ptr());
            wrap_label(label);
            gtk_label_set_xalign(label, 0.);
            gtk_box_pack_start(parent, label, 0, 1, 0);
            Ok(())
        };
        let heading = |text: &'static CStr| {
            let label = gtk_label_new(null_mut());
            gtk_label_set_markup(label, text.as_ptr());
            gtk_label_set_xalign(label, 0.);
            gtk_box_pack_start(page, label, 0, 1, 4);
        };
        let mut snippets = Vec::new();
        let mut code = |parent, text: &str, caption: &CStr| -> Result<()> {
            let block = gtk_label_new(null_mut());
            let escaped = quick_xml::escape::escape(text);
            gtk_label_set_markup(block, CString::new(format!("<tt>{escaped}</tt>"))?.as_ptr());
            gtk_label_set_selectable(block, 1);
            gtk_label_set_xalign(block, 0.);
            wrap_label(block);
            gtk_box_pack_start(parent, block, 0, 1, 0);
            let button = gtk_button_new_with_label(caption.as_ptr());
            gtk_widget_set_halign(button, 1);
            gtk_box_pack_start(parent, button, 0, 0, 0);
            snippets.push(text.to_owned());
            connect(button, c"clicked", dialog.0, snippets.len() as i32);
            Ok(())
        };
        heading(c"<big><b>Launch KeeRust</b></big>");
        paragraph(
            page,
            "Open KeeRust from GNOME Activities or run this command in your desktop terminal. Both use the installed Flatpak. No sudo or extra permissions are needed to launch it.",
        )?;
        code(page, protection::LAUNCH, c"Copy launch command")?;
        heading(c"<big><b>Memory protection</b></big>");
        paragraph(page, status)?;
        if let Some(setup) = protection::commands() {
            let section = gtk_expander_new(c"Ubuntu setup for 512 MiB".as_ptr());
            gtk_box_pack_start(page, section, 0, 1, 0);
            let body = gtk_box_new(1, 8);
            gtk_container_add(section, body);
            code(body, setup, c"Copy 512 MiB setup")?;
        }
        heading(c"<big><b>Optional full-process locking</b></big>");
        paragraph(
            page,
            "An unlimited hard limit lets any program running as your user pin enough RAM to exhaust the computer. Keep the 512 MiB limit if you cannot accept that risk.",
        )?;
        let section = gtk_expander_new(c"Ubuntu administrator commands and rollback".as_ptr());
        gtk_box_pack_start(page, section, 0, 1, 0);
        let body = gtk_box_new(1, 8);
        gtk_container_add(section, body);
        paragraph(
            body,
            "Use only after the KeeRust 512 MiB setup. Run in the host terminal as your desktop user with sudo access. This replaces the two settings files below. To restore 512 MiB, change mode=full to mode=limited before running. Reboot after either change.",
        )?;
        code(body, protection::FULL, c"Copy full locking setup")?;
        heading(c"<big><b>Verify after reboot</b></big>");
        paragraph(
            page,
            "Check the host and Flatpak hard limits. Expect 524288 for the recommended setting or unlimited for full locking. Reopen KeeRust and check the status here to confirm that locking succeeded.",
        )?;
        code(page, protection::CHECK, c"Copy checks")?;
        let feedback = gtk_label_new(c"".as_ptr());
        gtk_box_pack_start(area, feedback, 0, 1, 4);
        gtk_dialog_add_button(dialog.0, c"Close".as_ptr(), -7);
        gtk_widget_show_all(dialog.0);
        #[cfg(test)]
        {
            g_timeout_add(80, super::accept_dialog, dialog.0);
        }
        loop {
            let response = run_dialog(dialog.0, false);
            if response <= 0 {
                break;
            }
            let snippet = &snippets[response as usize - 1];
            clipboard::copy(Zeroizing::new(snippet.as_bytes().to_vec()), 120)?;
            gtk_label_set_text(feedback, c"Copied. Clipboard clears in 2 minutes.".as_ptr());
            #[cfg(test)]
            {
                unsafe extern "C" fn close(dialog: Widget) -> i32 {
                    // SAFETY: The test dialog is live until the modal response.
                    unsafe { gtk_dialog_response(dialog, -7) };
                    0
                }
                g_timeout_add(80, close, dialog.0);
            }
        }
    }
    Ok(())
}
