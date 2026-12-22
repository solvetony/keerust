use super::*;
pub fn about() -> Result<()> {
    let version = CString::new(env!("CARGO_PKG_VERSION"))?;
    let logo = pixbuf(icons::LOGO, 96)?;
    // SAFETY: GTK retains the logo and copies the strings. The dialog owns its widgets.
    unsafe {
        let dialog = Dialog(gtk_about_dialog_new());
        gtk_about_dialog_set_program_name(dialog.0, c"KeeRust".as_ptr());
        gtk_about_dialog_set_version(dialog.0, version.as_ptr());
        gtk_about_dialog_set_logo(dialog.0, logo);
        g_object_unref(logo);
        gtk_about_dialog_set_comments(dialog.0, c"Inspired by KeePassX and gpg4usb.".as_ptr());
        gtk_about_dialog_set_copyright(
            dialog.0,
            c"Copyright (C) 2026 Eugene Gusev <admin@hda.me>".as_ptr(),
        );
        gtk_about_dialog_set_license(
            dialog.0,
            c"Original code under GPLv2 or GPLv3.\nDesktop distribution under GPLv3.\n\nRun keerust --licenses for full terms and credits.".as_ptr(),
        );
        run_dialog(dialog.0, false);
    }
    Ok(())
}
