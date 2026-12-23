use super::*;
use anyhow::Context;
use vault::rqkey_image;

const TITLE: &CStr = c"RQKey Hide";
const IMAGE_PATTERNS: &[&CStr] = &[c"*.[pP][nN][gG]", c"*.[jJ][pP][gG]", c"*.[jJ][pP][eE][gG]"];
const KEY_PATTERN: &CStr = c"*.[rR][qQ][kK][eE][yY]";

pub(super) fn choose_key(parent: Widget, images: bool) -> Result<Option<PathBuf>> {
    let mut patterns = vec![KEY_PATTERN];
    let caption = if images {
        patterns.extend_from_slice(IMAGE_PATTERNS);
        c"Choose a .rqkey file or an image containing it"
    } else {
        c"Choose a .rqkey file"
    };
    pick_path(parent, 0, caption, c"", None, Some((caption, &patterns)))
}

fn pick_image(parent: Widget, caption: &CStr) -> Result<Option<PathBuf>> {
    pick_path(
        parent,
        0,
        caption,
        c"",
        None,
        Some((c"PNG and JPEG images", IMAGE_PATTERNS)),
    )
}

fn process<T: Send>(
    parent: Widget,
    message: &str,
    work: impl FnOnce() -> Result<T> + Send,
) -> Result<Option<T>> {
    std::thread::scope(|scope| {
        let worker = scope.spawn(work);
        let ready = gpg_master::wait_for_operation(
            parent,
            TITLE,
            &mut || Ok(worker.is_finished()),
            message,
        );
        let result = worker
            .join()
            .map_err(|_| anyhow::anyhow!("Image operation stopped"))?;
        if ready? { result.map(Some) } else { Ok(None) }
    })
}

pub(in crate::desktop) fn run(parent: &Dialog) -> Result<()> {
    let mut image_path: Option<PathBuf> = None;
    let mut capacity = 0;
    let mut key = None;
    let mut key_size = 0;
    let mut folder = None;
    let sandboxed = Path::new("/.flatpak-info").exists();
    // SAFETY: GTK copies the strings and owns each control for the life of this dialog.
    unsafe {
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, TITLE.as_ptr());
        gtk_window_set_transient_for(dialog.0, parent.0);
        gtk_window_set_default_size(dialog.0, 560, -1);
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 16);
        gtk_box_set_spacing(area, 12);
        let description = gtk_label_new(c"Hide an RQKey in the image data of a PNG or JPEG copy. To unlock, select that copy instead of the .rqkey file.".as_ptr());
        wrap_label(description);
        gtk_label_set_xalign(description, 0.0);
        gtk_box_pack_start(area, description, 0, 1, 0);
        let row = |caption: &CStr, icon, id| -> Result<Widget> {
            let row = gtk_box_new(0, 8);
            gtk_box_pack_start(area, row, 0, 1, 0);
            let button = gtk_button_new_with_label(caption.as_ptr());
            gtk_button_set_image(button, image(icon, 16)?);
            gtk_button_set_always_show_image(button, 1);
            gtk_box_pack_start(row, button, 0, 0, 0);
            connect(button, c"clicked", dialog.0, id);
            let value = gtk_label_new(c"Not selected".as_ptr());
            gtk_label_set_xalign(value, 0.0);
            gtk_label_set_ellipsize(value, 2);
            gtk_box_pack_start(row, value, 1, 1, 0);
            Ok(value)
        };
        let source_label = row(c"Choose image...", icons::DATABASE[55], 2)?;
        let preview_image = gtk_image_new_from_pixbuf(null_mut());
        gtk_box_pack_start(area, preview_image, 0, 0, 0);
        let key_label = row(c"Choose RQKey...", icons::DATABASE[0], 3)?;
        let folder_label = row(c"Choose output folder...", icons::DATABASE[49], 4)?;
        let beside = gtk_check_button_new_with_label(c"Save beside the original image".as_ptr());
        gtk_toggle_button_set_active(beside, 1);
        gtk_box_pack_start(area, beside, 0, 1, 0);
        connect(beside, c"toggled", dialog.0, 5);
        let name_row = gtk_box_new(0, 8);
        let name_label = gtk_label_new_with_mnemonic(c"Output _filename:".as_ptr());
        let name = gtk_entry_new();
        gtk_entry_set_placeholder_text(name, c"Choose a cover image first".as_ptr());
        gtk_entry_set_activates_default(name, 1);
        gtk_label_set_mnemonic_widget(name_label, name);
        gtk_box_pack_start(name_row, name_label, 0, 0, 0);
        gtk_box_pack_start(name_row, name, 1, 1, 0);
        gtk_box_pack_start(area, name_row, 0, 1, 0);
        let status = gtk_label_new(c"Choose a cover image and an RQKey.".as_ptr());
        wrap_label(status);
        gtk_label_set_xalign(status, 0.0);
        gtk_box_pack_start(area, status, 0, 1, 0);
        let warning = gtk_label_new(c"The key is not encrypted. Keep a separate .rqkey backup. Editing, resizing, or recompressing the image can destroy the key. The copy may omit image metadata.".as_ptr());
        wrap_label(warning);
        gtk_label_set_xalign(warning, 0.0);
        gtk_box_pack_start(area, warning, 0, 1, 0);
        gtk_dialog_add_button(dialog.0, c"Close".as_ptr(), -6);
        gtk_dialog_add_button(dialog.0, c"Verify image...".as_ptr(), 6);
        gtk_dialog_add_button(dialog.0, c"Hide RQKey".as_ptr(), 1);
        gtk_dialog_set_default_response(dialog.0, 1);
        gtk_widget_show_all(dialog.0);
        let display = |label: Widget, path: &Path, detail: &str| -> Result<()> {
            let name = CString::new(format!(
                "{}{detail}",
                path.file_name()
                    .unwrap_or(path.as_os_str())
                    .to_string_lossy()
            ))?;
            let full = CString::new(path.to_string_lossy().as_bytes())?;
            gtk_label_set_text(label, name.as_ptr());
            gtk_widget_set_tooltip_text(label, full.as_ptr());
            Ok(())
        };
        loop {
            let same_folder = gtk_toggle_button_get_active(beside) != 0;
            if same_folder {
                gtk_label_set_text(folder_label, c"Same folder as the image".as_ptr());
                gtk_widget_set_tooltip_text(folder_label, null_mut());
            } else if let Some(path) = folder.as_deref() {
                display(folder_label, path, "")?;
            } else {
                gtk_label_set_text(folder_label, c"Not selected".as_ptr());
            }
            let capacity_ok = key_size != 0 && capacity >= key_size;
            let text = if image_path.is_none() || key.is_none() {
                "Choose a cover image and an RQKey.".into()
            } else if capacity_ok {
                format!("Enough capacity: {capacity} bytes available, {key_size} needed.")
            } else {
                format!(
                    "Not enough capacity: {capacity} bytes available, {key_size} needed. Choose a larger or more detailed image."
                )
            };
            gtk_label_set_text(status, CString::new(text)?.as_ptr());
            gtk_dialog_set_response_sensitive(
                dialog.0,
                1,
                (capacity_ok && (same_folder || folder.is_some())).into(),
            );
            match run_dialog(dialog.0, false) {
                2 => {
                    if let Some(path) = pick_image(dialog.0, c"Choose a cover image")? {
                        match process(dialog.0, "Checking image capacity...", || {
                            rqkey_image::preview(&path)
                        }) {
                            Ok(Some(preview)) => {
                                let pixels = pixbuf(&preview.thumbnail, 160)?;
                                gtk_image_set_from_pixbuf(preview_image, pixels);
                                g_object_unref(pixels);
                                display(
                                    source_label,
                                    &path,
                                    &format!("  ({} x {})", preview.width, preview.height),
                                )?;
                                let stem = path.file_stem().unwrap_or_default().to_string_lossy();
                                gtk_entry_set_text(
                                    name,
                                    CString::new(format!("{stem}-copy.{}", preview.extension))?
                                        .as_ptr(),
                                );
                                capacity = preview.capacity;
                                image_path = Some(path);
                            }
                            Ok(None) => return Ok(()),
                            Err(error) => info("Cannot use this image", &format!("{error:#}"))?,
                        }
                    }
                }
                3 => {
                    if let Some(path) = choose_key(dialog.0, false)? {
                        match process(dialog.0, "Checking RQKey format...", || {
                            rqkey_image::key_size(&path)
                        }) {
                            Ok(Some(size)) => {
                                display(
                                    key_label,
                                    &path,
                                    &format!("  (valid RQKey, {size} bytes)"),
                                )?;
                                key_size = size;
                                key = Some(path);
                            }
                            Ok(None) => return Ok(()),
                            Err(error) => info("Cannot use this key", &format!("{error:#}"))?,
                        }
                    }
                }
                4 => {
                    let initial = folder
                        .as_deref()
                        .or_else(|| image_path.as_deref().and_then(Path::parent));
                    if let Some(path) =
                        pick_path(dialog.0, 2, c"Choose an output folder", c"", initial, None)?
                    {
                        folder = Some(path);
                        gtk_toggle_button_set_active(beside, 0);
                    }
                }
                5 => {}
                6 => {
                    if let Some(path) = pick_image(dialog.0, c"Choose an image to verify")? {
                        match process(dialog.0, "Verifying the hidden RQKey...", || {
                            rqkey_image::verify(&path)
                        }) {
                            Ok(Some(())) => info(
                                "Image verified",
                                "This image contains an intact RQKey. Verification does not check that it matches a particular database.",
                            )?,
                            Ok(None) => return Ok(()),
                            Err(error) => info("Cannot verify image", &format!("{error:#}"))?,
                        }
                    }
                }
                1 => {
                    let source = image_path.as_deref().context("Choose a cover image")?;
                    let key = key.as_deref().context("Choose a .rqkey file")?;
                    let sibling = source.parent().context("The image has no parent folder")?;
                    let filename = CStr::from_ptr(gtk_entry_get_text(name))
                        .to_str()?
                        .trim()
                        .to_owned();
                    if same_folder && sandboxed {
                        // A document grant for one file cannot create a sibling in its host folder.
                        let authorized = pick_path(
                            dialog.0,
                            2,
                            c"Allow access to the original image folder (or choose another folder)",
                            c"",
                            None,
                            None,
                        )?;
                        let Some(path) = authorized else {
                            continue;
                        };
                        folder = Some(path);
                        gtk_toggle_button_set_active(beside, 0);
                    }
                    let dest = if same_folder && !sandboxed {
                        sibling
                    } else {
                        folder.as_deref().context("Choose an output folder")?
                    };
                    let saved = process(
                        dialog.0,
                        "Hiding the RQKey and verifying the image copy...",
                        || rqkey_image::embed(source, key, dest, &filename),
                    );
                    match saved {
                        Ok(Some(path)) => {
                            info(
                                "RQKey hidden",
                                &format!(
                                    "Verified image saved to:\n{}\n\nYour original image and key were not changed.",
                                    path.display()
                                ),
                            )?;
                            return Ok(());
                        }
                        Ok(None) => return Ok(()),
                        Err(error) => info("Cannot hide RQKey", &format!("{error:#}"))?,
                    }
                }
                _ => return Ok(()),
            }
        }
    }
}
