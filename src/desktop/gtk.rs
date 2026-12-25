mod browser;
pub(super) mod gpg_master;
mod guide;
mod keyboard;
pub(super) mod rqkey_hide;
use super::{Credentials, Database, Settings, clipboard, yubikey};
use anyhow::{Result, ensure};
use dioxus::{
    core::{DynamicNode, TemplateNode, VNode},
    prelude::*,
};
pub use guide::memory_warning;
use keerust::{icons, ui, vault};
use std::path::Path;
use std::{
    ffi::{CStr, CString, OsStr, c_char, c_void},
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    process::Stdio,
    ptr::null_mut,
};
use zeroize::{Zeroize, Zeroizing};

type Widget = *mut c_void;
type Text = *const c_char;
#[link(name = "libgtk-3.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn kr_monitor_session(lock: extern "C" fn());
    fn g_set_prgname(name: Text);
    fn g_set_application_name(name: Text);
    fn gtk_settings_get_default() -> Widget;
    fn g_object_set(object: Widget, first: Text, ...);
    fn gtk_show_uri_on_window(window: Widget, uri: Text, time: u32, error: Widget) -> i32;
    fn gtk_window_set_default_icon(icon: Widget);
    fn gtk_button_set_image(button: Widget, image: Widget);
    fn gtk_button_set_always_show_image(button: Widget, always: i32);
    fn gtk_image_new_from_pixbuf(pixbuf: Widget) -> Widget;
    fn gtk_image_set_from_pixbuf(image: Widget, pixbuf: Widget);
    fn g_memory_input_stream_new_from_data(
        data: *const u8,
        length: isize,
        destroy: Option<unsafe extern "C" fn(Widget)>,
    ) -> Widget;
    fn gtk_init_check(argc: *mut i32, argv: *mut *mut *mut c_char) -> i32;
    fn gtk_accel_group_new() -> Widget;
    fn gtk_window_add_accel_group(window: Widget, group: Widget);
    fn gtk_widget_add_accelerator(
        button: Widget,
        signal: Text,
        group: Widget,
        key: u32,
        mods: u32,
        flags: u32,
    );
    fn gtk_entry_set_width_chars(entry: Widget, width: i32);
    fn gtk_entry_set_max_length(entry: Widget, max: i32);
    fn gtk_dialog_new() -> Widget;
    fn gtk_about_dialog_new() -> Widget;
    fn gtk_about_dialog_set_program_name(dialog: Widget, name: Text);
    fn gtk_about_dialog_set_version(dialog: Widget, version: Text);
    fn gtk_about_dialog_set_logo(dialog: Widget, logo: Widget);
    fn gtk_about_dialog_set_comments(dialog: Widget, comments: Text);
    fn gtk_about_dialog_set_copyright(dialog: Widget, copyright: Text);
    fn gtk_about_dialog_set_license(dialog: Widget, license: Text);
    fn gtk_widget_set_size_request(widget: Widget, width: i32, height: i32);
    fn gtk_window_set_accept_focus(window: Widget, setting: i32);
    fn gtk_window_set_deletable(window: Widget, deletable: i32);
    fn gtk_css_provider_new() -> Widget;
    fn gtk_css_provider_load_from_data(
        provider: Widget,
        data: Text,
        len: isize,
        error: *mut Widget,
    ) -> i32;
    fn gtk_style_context_add_provider(context: Widget, provider: Widget, priority: u32);
    fn gtk_widget_set_no_show_all(widget: Widget, no_show_all: i32);
    fn gtk_window_set_title(window: Widget, title: Text);
    fn gtk_window_set_transient_for(window: Widget, parent: Widget);
    fn gtk_window_set_default_size(window: Widget, width: i32, height: i32);
    fn gtk_dialog_get_content_area(dialog: Widget) -> Widget;
    fn gtk_container_set_border_width(widget: Widget, width: u32);
    fn gtk_box_set_spacing(widget: Widget, spacing: i32);
    fn gtk_box_pack_start(container: Widget, child: Widget, expand: i32, fill: i32, padding: u32);
    fn gtk_label_set_line_wrap(label: Widget, wrap: i32);
    fn gtk_label_set_line_wrap_mode(label: Widget, mode: i32);
    fn gtk_label_set_max_width_chars(label: Widget, width: i32);
    #[cfg(test)]
    fn gtk_widget_get_allocated_width(widget: Widget) -> i32;
    fn gtk_label_new(text: Text) -> Widget;
    fn gtk_label_set_text(label: Widget, text: Text);
    fn gtk_label_set_markup(label: Widget, markup: Text);
    fn gtk_label_set_selectable(widget: Widget, selectable: i32);
    fn gtk_label_set_xalign(widget: Widget, align: f32);
    fn g_signal_stop_emission_by_name(entry: Widget, name: Text);
    fn gtk_entry_new() -> Widget;
    fn gtk_entry_set_visibility(entry: Widget, visible: i32);
    fn gtk_entry_set_text(entry: Widget, text: Text);
    fn gtk_entry_get_text(entry: Widget) -> Text;
    fn gtk_notebook_set_current_page(book: Widget, page: i32);
    fn gtk_notebook_new() -> Widget;
    fn gtk_notebook_append_page(book: Widget, child: Widget, label: Widget) -> i32;
    fn gtk_grid_new() -> Widget;
    fn gtk_grid_set_column_spacing(grid: Widget, spacing: u32);
    fn gtk_grid_set_row_spacing(grid: Widget, spacing: u32);
    fn gtk_grid_attach(grid: Widget, child: Widget, left: i32, top: i32, width: i32, height: i32);
    fn gtk_widget_set_hexpand(widget: Widget, expand: i32);
    fn gtk_label_new_with_mnemonic(text: Text) -> Widget;
    fn gtk_label_set_mnemonic_widget(label: Widget, widget: Widget);
    fn gtk_entry_set_placeholder_text(entry: Widget, text: Text);
    fn gtk_scrolled_window_set_shadow_type(scroll: Widget, shadow: i32);
    fn gtk_text_view_set_accepts_tab(view: Widget, accepts: i32);
    fn gtk_text_view_set_left_margin(view: Widget, margin: i32);
    fn gtk_text_view_set_right_margin(view: Widget, margin: i32);
    fn gtk_text_view_set_top_margin(view: Widget, margin: i32);
    fn gtk_text_view_set_bottom_margin(view: Widget, margin: i32);
    fn gtk_text_view_set_pixels_below_lines(view: Widget, pixels: i32);
    #[cfg(test)]
    fn gtk_widget_get_allocated_height(widget: Widget) -> i32;
    #[cfg(test)]
    fn gtk_entry_get_visibility(entry: Widget) -> i32;
    fn gtk_text_view_new() -> Widget;
    fn gtk_text_view_get_buffer(text_view: Widget) -> Widget;
    fn gtk_text_view_set_wrap_mode(text_view: Widget, wrap_mode: i32);
    fn gtk_text_buffer_set_text(buffer: Widget, text: Text, len: i32);
    fn gtk_editable_get_selection_bounds(widget: Widget, start: *mut i32, end: *mut i32) -> i32;
    fn gtk_editable_get_chars(widget: Widget, start: i32, end: i32) -> *mut c_char;
    fn gtk_text_buffer_get_selection_bounds(buffer: Widget, start: Widget, end: Widget) -> i32;
    fn gtk_text_view_set_editable(view: Widget, editable: i32);
    fn gtk_text_buffer_get_start_iter(buffer: Widget, iter: Widget);
    fn gtk_text_buffer_get_end_iter(buffer: Widget, iter: Widget);
    fn gtk_text_buffer_get_text(
        buffer: Widget,
        start: Widget,
        end: Widget,
        include_hidden: i32,
    ) -> Text;
    fn gtk_dialog_add_button(dialog: Widget, text: Text, response: i32) -> Widget;
    fn gtk_widget_show_all(widget: Widget);
    fn gtk_widget_hide(widget: Widget);
    fn gtk_widget_set_margin_bottom(widget: Widget, margin: i32);
    fn gtk_widget_set_halign(widget: Widget, align: i32);
    fn gtk_widget_get_style_context(widget: Widget) -> Widget;
    fn gtk_style_context_add_class(context: Widget, class: Text);

    #[cfg(test)]
    fn gtk_widget_get_margin_bottom(widget: Widget) -> i32;
    fn gtk_spinner_new() -> Widget;
    fn gtk_spinner_start(spinner: Widget);
    #[cfg(test)]
    fn gtk_dialog_get_widget_for_response(dialog: Widget, response: i32) -> Widget;
    fn gtk_dialog_run(dialog: Widget) -> i32;
    fn gtk_widget_destroy(widget: Widget);
    fn gtk_box_new(orientation: i32, spacing: i32) -> Widget;
    fn gtk_container_add(container: Widget, widget: Widget);
    fn gtk_widget_set_sensitive(widget: Widget, value: i32);
    fn gtk_widget_set_tooltip_text(widget: Widget, text: Text);
    fn gtk_widget_grab_focus(widget: Widget);
    fn gtk_check_menu_item_new_with_label(text: Text) -> Widget;
    fn gtk_check_menu_item_set_active(widget: Widget, active: i32);
    fn gtk_check_button_new_with_label(text: Text) -> Widget;
    fn gtk_toggle_button_set_active(widget: Widget, active: i32);
    fn gtk_toggle_button_get_active(widget: Widget) -> i32;
    fn gtk_combo_box_text_new() -> Widget;
    fn gtk_combo_box_text_append_text(widget: Widget, text: Text);
    fn gtk_combo_box_text_remove_all(widget: Widget);
    fn gtk_combo_box_set_active(widget: Widget, index: i32);
    fn gtk_combo_box_get_active(widget: Widget) -> i32;
    fn gtk_button_new() -> Widget;
    fn gtk_spin_button_new_with_range(min: f64, max: f64, step: f64) -> Widget;
    fn gtk_spin_button_set_value(spin: Widget, value: f64);
    fn gtk_spin_button_get_value_as_int(spin: Widget) -> i32;
    fn gtk_spin_button_update(spin: Widget);
    fn gtk_button_new_with_label(text: Text) -> Widget;
    fn gtk_separator_new(orientation: i32) -> Widget;
    fn gtk_separator_menu_item_new() -> Widget;
    fn gtk_image_menu_item_new_with_label(text: Text) -> Widget;
    fn gtk_image_menu_item_set_image(item: Widget, image: Widget);
    fn gtk_image_menu_item_set_always_show_image(item: Widget, value: i32);
    fn gtk_paned_new(orientation: i32) -> Widget;
    fn gtk_paned_pack1(split: Widget, child: Widget, resize: i32, shrink: i32);
    fn gtk_paned_pack2(split: Widget, child: Widget, resize: i32, shrink: i32);
    fn gtk_paned_set_wide_handle(split: Widget, wide: i32);
    fn gtk_paned_set_position(split: Widget, position: i32);
    fn gtk_paned_get_position(split: Widget) -> i32;
    fn gtk_widget_set_margin_start(widget: Widget, margin: i32);
    fn gtk_label_set_ellipsize(label: Widget, mode: i32);
    fn gtk_scrolled_window_new(h: Widget, v: Widget) -> Widget;
    fn gtk_list_box_set_activate_on_single_click(list: Widget, active: i32);
    fn g_signal_connect_object(
        instance: Widget,
        signal: Text,
        callback: unsafe extern "C" fn(Widget, Widget, Widget),
        object: Widget,
        flags: u32,
    ) -> u64;

    fn gtk_search_entry_new() -> Widget;
    fn gtk_widget_set_visible(widget: Widget, visible: i32);
    fn gtk_label_get_text(widget: Widget) -> Text;
    fn gtk_list_box_new() -> Widget;
    fn gtk_list_box_get_selected_row(list: Widget) -> Widget;
    fn gtk_list_box_get_row_at_index(list: Widget, index: i32) -> Widget;
    fn gtk_list_box_row_get_index(row: Widget) -> i32;
    fn gtk_list_box_select_row(list: Widget, row: Widget);
    fn gtk_dialog_set_default_response(dialog: Widget, id: i32);
    fn gtk_entry_set_activates_default(entry: Widget, active: i32);
    fn gtk_menu_bar_new() -> Widget;
    fn gtk_menu_new() -> Widget;
    fn gtk_menu_item_new_with_label(label: Text) -> Widget;
    fn gtk_menu_item_set_submenu(menu_item: Widget, submenu: Widget);
    fn gtk_menu_shell_append(menu_shell: Widget, child: Widget);
    fn g_signal_connect_data(
        instance: Widget,
        signal: Text,
        handler: unsafe extern "C" fn(Widget, Widget),
        data: Widget,
        destroy: Option<unsafe extern "C" fn(Widget, Widget)>,
        flags: u32,
    ) -> u64;
    fn gtk_file_chooser_set_show_hidden(chooser: Widget, show_hidden: i32);
    fn gtk_file_chooser_native_new(
        title: Text,
        parent: Widget,
        action: i32,
        accept: Text,
        cancel: Text,
    ) -> Widget;
    fn gtk_file_chooser_set_current_name(dialog: Widget, name: Text);
    fn gtk_file_chooser_set_current_folder(dialog: Widget, folder: Text) -> i32;
    fn gtk_file_filter_new() -> Widget;
    fn gtk_file_filter_set_name(filter: Widget, name: Text);
    fn gtk_file_filter_add_pattern(filter: Widget, pattern: Text);
    fn gtk_file_chooser_add_filter(dialog: Widget, filter: Widget);
    fn gtk_native_dialog_run(dialog: Widget) -> i32;
    fn gtk_native_dialog_hide(dialog: Widget);
    fn g_signal_handler_disconnect(instance: Widget, id: u64);
    fn gtk_file_chooser_get_filename(dialog: Widget) -> *mut c_char;
    fn g_object_unref(obj: Widget);
    fn g_free(obj: Widget);
    fn gtk_dialog_set_response_sensitive(dialog: Widget, id: i32, enabled: i32);
    fn gtk_progress_bar_new() -> Widget;
    fn gtk_progress_bar_set_fraction(bar: Widget, fraction: f64);
    fn gtk_progress_bar_set_show_text(bar: Widget, show: i32);
    fn gtk_progress_bar_set_text(bar: Widget, text: Text);
    fn gtk_widget_get_window(widget: Widget) -> Widget;
    fn gtk_widget_get_visible(widget: Widget) -> i32;
    fn gtk_widget_show(widget: Widget);
    fn gtk_dialog_response(dialog: Widget, id: i32);
    fn g_object_get_data(object: Widget, key: Text) -> Widget;
    fn g_object_set_data(object: Widget, key: Text, data: Widget);
    fn g_timeout_add(
        interval: u32,
        callback: unsafe extern "C" fn(Widget) -> i32,
        data: Widget,
    ) -> u32;
    fn g_source_remove(id: u32) -> i32;
}

#[link(name = "libgdk-3.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn gdk_event_get_event_type(event: Widget) -> i32;
}

#[link(name = "gdk_pixbuf-2.0")]
unsafe extern "C" {
    fn gdk_pixbuf_new_from_stream_at_scale(
        stream: Widget,
        width: i32,
        height: i32,
        preserve: i32,
        cancel: Widget,
        error: *mut Widget,
    ) -> Widget;
}

fn pixbuf(bytes: &[u8], size: i32) -> Result<Widget> {
    // SAFETY: The bytes outlive the synchronous read and the stream is released here.
    unsafe {
        let stream =
            g_memory_input_stream_new_from_data(bytes.as_ptr(), bytes.len() as isize, None);
        let pixbuf =
            gdk_pixbuf_new_from_stream_at_scale(stream, size, size, 1, null_mut(), null_mut());
        g_object_unref(stream);
        ensure!(!pixbuf.is_null(), "Cannot load image preview or icon");
        Ok(pixbuf)
    }
}

fn image(bytes: &'static [u8], size: i32) -> Result<Widget> {
    let pixels = pixbuf(bytes, size)?;
    // SAFETY: The image retains the pixbuf before the local reference is released.
    unsafe {
        let image = gtk_image_new_from_pixbuf(pixels);
        g_object_unref(pixels);
        Ok(image)
    }
}

fn guarded_entry() -> Widget {
    entry_input(None)
}

fn entry_input(copy: Option<(Widget, i32)>) -> Widget {
    unsafe extern "C" fn clear_entry(entry: Widget, _: Widget) {
        // SAFETY: The destroy signal runs while the entry still owns its buffer.
        unsafe {
            gtk_entry_set_text(entry, c"".as_ptr());
        }
    }
    // SAFETY: The new GtkEntry owns its buffer and signal handlers.
    unsafe {
        let entry = gtk_entry_new();
        g_signal_connect_data(entry, c"destroy".as_ptr(), clear_entry, null_mut(), None, 0);
        guard_clipboard(entry, copy);
        entry
    }
}

unsafe fn guard_clipboard(entry: Widget, copy: Option<(Widget, i32)>) {
    unsafe extern "C" fn block(entry: Widget, signal: Widget) {
        // SAFETY: Signal names are static and the emitting entry is live.
        unsafe { g_signal_stop_emission_by_name(entry, signal.cast()) }
    }
    // SAFETY: Both GtkEntry and GtkTextView expose these zero-argument signals.
    unsafe {
        if let Some((dialog, id)) = copy {
            connect(entry, c"copy-clipboard", dialog, id);
        }
        for name in [c"copy-clipboard", c"cut-clipboard"] {
            g_signal_connect_data(
                entry,
                name.as_ptr(),
                block,
                name.as_ptr().cast_mut().cast(),
                None,
                0,
            );
        }
        gtk_widget_set_tooltip_text(
            entry,
            if copy.is_some() {
                c"Select text and press Ctrl+C for a timed copy."
            } else {
                c"Use the entry menu to copy saved fields with timed clearing."
            }
            .as_ptr(),
        );
    }
}

unsafe fn wrap_label(label: Widget) {
    // SAFETY: The caller provides a live GtkLabel.
    unsafe {
        gtk_label_set_line_wrap(label, 1);
        gtk_label_set_line_wrap_mode(label, 2);
        gtk_label_set_max_width_chars(label, 64);
    }
}

unsafe fn read_notes(view: Widget, selected: bool) -> Result<Zeroizing<Vec<u8>>> {
    // SAFETY: The view owns the buffer. GTK returns an allocated UTF-8 string.
    unsafe {
        let buffer = gtk_text_view_get_buffer(view);
        let mut start = [0usize; 16];
        let mut end = [0usize; 16];
        if selected {
            if gtk_text_buffer_get_selection_bounds(
                buffer,
                start.as_mut_ptr().cast(),
                end.as_mut_ptr().cast(),
            ) == 0
            {
                return Ok(Zeroizing::default());
            }
        } else {
            gtk_text_buffer_get_start_iter(buffer, start.as_mut_ptr().cast());
            gtk_text_buffer_get_end_iter(buffer, end.as_mut_ptr().cast());
        }
        let raw = gtk_text_buffer_get_text(
            buffer,
            start.as_mut_ptr().cast(),
            end.as_mut_ptr().cast(),
            1,
        );
        take_text(raw.cast_mut())
    }
}

unsafe fn take_text(raw: *mut c_char) -> Result<Zeroizing<Vec<u8>>> {
    // SAFETY: GTK transfers an allocated, writable string to the caller.
    unsafe {
        ensure!(!raw.is_null(), "Cannot read selected text");
        let bytes = Zeroizing::new(CStr::from_ptr(raw).to_bytes().to_vec());
        std::slice::from_raw_parts_mut(raw.cast::<u8>(), bytes.len()).zeroize();
        g_free(raw.cast());
        Ok(bytes)
    }
}

unsafe fn selected_text(widget: Widget, multiline: bool) -> Result<Zeroizing<Vec<u8>>> {
    // SAFETY: The caller identifies the widget as GtkTextView or GtkEntry.
    unsafe {
        if multiline {
            return read_notes(widget, true);
        }
        let (mut start, mut end) = (0, 0);
        if gtk_editable_get_selection_bounds(widget, &mut start, &mut end) == 0 {
            return Ok(Zeroizing::default());
        }
        take_text(gtk_editable_get_chars(widget, start, end))
    }
}

unsafe fn copy_text(
    widget: Widget,
    multiline: bool,
    whole: bool,
    settings: &Settings,
) -> Result<()> {
    // SAFETY: The current modal editor owns the selected widget.
    let bytes = unsafe {
        if !whole {
            selected_text(widget, multiline)?
        } else if multiline {
            read_notes(widget, false)?
        } else {
            take_text(gtk_editable_get_chars(widget, 0, -1))?
        }
    };
    if !bytes.is_empty() {
        clipboard::guarded(bytes, settings)?;
    }
    Ok(())
}

unsafe extern "C" fn countdown(label: Widget) -> i32 {
    let text = clipboard::remaining()
        .map(|n| format!("Clipboard clears in {n} s"))
        .unwrap_or_default();
    // SAFETY: The dialog removes this source before dropping the label.
    unsafe { gtk_label_set_text(label, CString::new(text).unwrap_or_default().as_ptr()) }
    1
}
pub(super) fn wayland() -> bool {
    keyboard::wayland_display()
}
pub fn init() -> Result<()> {
    // SAFETY: Process names are static C strings set before GTK initialization.
    unsafe {
        g_set_prgname(c"me.hda.KeeRust".as_ptr());
        g_set_application_name(c"KeeRust".as_ptr());
    }
    ensure!(
        // SAFETY: GTK permits null argc and argv on the main thread.
        unsafe { gtk_init_check(null_mut(), null_mut()) } != 0,
        "No GTK display available"
    );
    // SAFETY: GTK retains the default icon independently of the local reference.
    unsafe {
        g_object_set(
            gtk_settings_get_default(),
            c"gtk-recent-files-enabled".as_ptr(),
            0i32,
            std::ptr::null::<c_char>(),
        );
        let logo = pixbuf(icons::LOGO, 128)?;
        if wayland() {
            kr_monitor_session(session_lock);
        }
        gtk_window_set_default_icon(logo);
        g_object_unref(logo);
    }
    Ok(())
}

fn check_destination(path: &Path) -> Result<()> {
    ensure!(
        path.extension().is_none(),
        "Enter a database name without an extension. For example, Personal creates Personal and Personal.rqkey in the same folder."
    );
    for file in [path, &vault::rqkey_path(path)] {
        match file.symlink_metadata() {
            Ok(_) => anyhow::bail!(
                "{} already exists. Choose another name or folder. Neither file will be replaced.",
                file.display()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn rqdbx_path(folder: &Path, name: &str) -> Result<PathBuf> {
    let path = Path::new(name);
    ensure!(
        path.file_name() == Some(path.as_os_str()),
        "Enter a database name, not a path."
    );
    let path = folder.join(path);
    check_destination(&path)?;
    Ok(path)
}

#[test]
fn database_and_key_names() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = rqdbx_path(dir.path(), "My Vault")?;
    assert_eq!(path, dir.path().join("My Vault"));
    let key = dir.path().join("My Vault.rqkey");
    assert_eq!(vault::rqkey_path(&path), key);
    for name in [
        "",
        ".",
        "..",
        "../Vault",
        "/Vault",
        "nested/Vault",
        "Vault/",
    ] {
        assert!(rqdbx_path(dir.path(), name).is_err());
    }
    for suffix in ["rqdbx", "kdbx", "rqkey", ""] {
        assert!(check_destination(&dir.path().join(format!("My Vault.{suffix}"))).is_err());
    }
    std::fs::write(&key, b"reserved")?;
    assert!(
        rqdbx_path(dir.path(), "My Vault")
            .unwrap_err()
            .to_string()
            .contains("My Vault.rqkey")
    );
    std::fs::remove_file(key)?;
    std::fs::write(&path, b"reserved")?;
    assert!(rqdbx_path(dir.path(), "My Vault").is_err());
    Ok(())
}

pub fn rqdbx_destination(caption: &CStr, default: &CStr) -> Result<Option<PathBuf>> {
    // A file portal grant cannot publish the required sibling .rqkey.
    let Some(folder) = choose_path(2, caption, c"")? else {
        return Ok(None);
    };
    let label = format!(
        "Database name (without extension)\nThe database and its .rqkey will be saved together in:\n{}",
        folder.display()
    );
    let mut name = Zeroizing::new(default.to_str()?.to_owned());
    while let Some(candidate) = prompt(&label, &name)? {
        match rqdbx_path(&folder, &candidate) {
            Ok(path) => return Ok(Some(path)),
            Err(e) => info("Choose a database name", &e.to_string())?,
        }
        name = candidate;
    }
    Ok(None)
}

pub fn choose(new: bool, key: bool) -> Result<Option<PathBuf>> {
    if new && !key {
        return rqdbx_destination(
            c"Choose a folder for the new RQDBX database and key",
            c"Database",
        );
    }
    file(
        new,
        match (new, key) {
            (true, true) => c"Create KeeRust key file",
            (false, true) => c"Open KeeRust key file",
            _ => c"Open database",
        },
        if key { c"Keyfile" } else { c"Database" },
    )
}
pub fn file(new: bool, caption: &CStr, default: &CStr) -> Result<Option<PathBuf>> {
    choose_path(new.into(), caption, default)
}

fn choose_path(action: i32, caption: &CStr, default: &CStr) -> Result<Option<PathBuf>> {
    pick_path(null_mut(), action, caption, default, None, None)
}

fn pick_path(
    parent: Widget,
    action: i32,
    caption: &CStr,
    default: &CStr,
    folder: Option<&Path>,
    filter: Option<(&CStr, &[&CStr])>,
) -> Result<Option<PathBuf>> {
    let folder = folder
        .map(|path| CString::new(path.as_os_str().as_bytes()))
        .transpose()?;
    // SAFETY: The native dialog stays live until the owned filename is copied and freed.
    unsafe {
        let dialog = gtk_file_chooser_native_new(
            caption.as_ptr(),
            parent,
            action,
            match action {
                1 => c"Save",
                2 => c"Select folder",
                _ => c"Open",
            }
            .as_ptr(),
            c"Cancel".as_ptr(),
        );
        if action == 1 {
            gtk_file_chooser_set_current_name(dialog, default.as_ptr());
        } else {
            gtk_file_chooser_set_show_hidden(dialog, 1);
        }
        if let Some(folder) = folder {
            gtk_file_chooser_set_current_folder(dialog, folder.as_ptr());
        }
        if let Some((name, patterns)) = filter {
            let filter = gtk_file_filter_new();
            gtk_file_filter_set_name(filter, name.as_ptr());
            for pattern in patterns {
                gtk_file_filter_add_pattern(filter, pattern.as_ptr());
            }
            gtk_file_chooser_add_filter(dialog, filter);
            let all = gtk_file_filter_new();
            gtk_file_filter_set_name(all, c"All files".as_ptr());
            gtk_file_filter_add_pattern(all, c"*".as_ptr());
            gtk_file_chooser_add_filter(dialog, all);
        }
        let mut path = None;
        if run_dialog(dialog, true) == -3 {
            let raw = gtk_file_chooser_get_filename(dialog);
            if !raw.is_null() {
                path = Some(PathBuf::from(OsStr::from_bytes(
                    CStr::from_ptr(raw).to_bytes(),
                )));
                g_free(raw.cast());
            }
        }
        g_object_unref(dialog);
        Ok(path)
    }
}

struct UsbParent {
    dialog: Widget,
    window: Widget,
    handle: Option<CString>,
}

thread_local! {
    static USB_PARENTS: std::cell::RefCell<Vec<UsbParent>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[link(name = "libgdk-3.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn gdk_wayland_window_export_handle(
        window: Widget,
        callback: unsafe extern "C" fn(Widget, Text, Widget),
        data: Widget,
        destroy: Option<unsafe extern "C" fn(Widget)>,
    ) -> i32;
    fn gdk_wayland_window_unexport_handle(window: Widget);
}

pub(super) fn usb_parent() -> Option<CString> {
    USB_PARENTS.with_borrow(|parents| {
        parents.iter().rev().find_map(|parent| {
            // SAFETY: Dialog removes its entry before GTK destroys the widget.
            (unsafe { gtk_widget_get_visible(parent.dialog) } != 0)
                .then(|| parent.handle.clone())
                .flatten()
        })
    })
}

fn export_usb_parent(dialog: Widget) {
    if !std::path::Path::new("/.flatpak-info").exists()
        || !wayland()
        || USB_PARENTS.with_borrow(|parents| parents.iter().any(|p| p.dialog == dialog))
    {
        return;
    }
    unsafe extern "C" fn exported(_: Widget, value: Text, dialog: Widget) {
        // SAFETY: GDK supplies a NUL-terminated handle during the callback.
        let handle = unsafe { CStr::from_ptr(value) };
        USB_PARENTS.with_borrow_mut(|parents| {
            if let Some(parent) = parents.iter_mut().find(|parent| parent.dialog == dialog) {
                parent.handle = CString::new([b"wayland:", handle.to_bytes()].concat()).ok();
            }
        });
        if clipboard::automatic() {
            yubikey::monitor();
        }
    }
    // SAFETY: The dialog is realized and retained until unexport in Dialog::drop.
    unsafe {
        let window = gtk_widget_get_window(dialog);
        if window.is_null() {
            return;
        }
        USB_PARENTS.with_borrow_mut(|parents| {
            parents.push(UsbParent {
                dialog,
                window,
                handle: None,
            })
        });
        if gdk_wayland_window_export_handle(window, exported, dialog, None) == 0 {
            USB_PARENTS.with_borrow_mut(|parents| parents.retain(|p| p.dialog != dialog));
            if clipboard::automatic() {
                yubikey::monitor();
            }
        }
    }
}

pub(super) struct Dialog(Widget);
impl Dialog {
    pub(super) fn hide(&self) {
        unsafe extern "C" {
            fn gdk_display_get_default() -> Widget;
            fn gdk_display_flush(display: Widget);
        }
        // SAFETY: The dialog and default display remain live on the GTK thread.
        unsafe {
            gtk_widget_hide(self.0);
            gdk_display_flush(gdk_display_get_default());
        }
    }
}

impl Drop for Dialog {
    fn drop(&mut self) {
        // SAFETY: Dialog uniquely owns the live GTK widget on the GTK thread.
        unsafe {
            let parent = USB_PARENTS.with_borrow_mut(|parents| {
                parents
                    .iter()
                    .position(|parent| parent.dialog == self.0)
                    .map(|index| parents.remove(index))
            });
            if let Some(parent) = parent {
                gdk_wayland_window_unexport_handle(parent.window);
            }
            gtk_widget_destroy(self.0);
        }
    }
}

fn render(page: VNode, initial: &str) -> Result<(Dialog, Widget, Vec<String>)> {
    // SAFETY: The main thread has initialized GTK before rendering.
    let dialog = Dialog(unsafe { gtk_dialog_new() });
    let mut actions = Vec::new();
    let mut entry = null_mut();
    // SAFETY: The dialog owns attached widgets and GTK copies the temporary C strings.
    unsafe {
        gtk_window_set_title(dialog.0, c"KeeRust".as_ptr());
        gtk_window_set_default_size(dialog.0, 620, 240);
        let group = gtk_accel_group_new();
        gtk_window_add_accel_group(dialog.0, group);
        g_object_unref(group);
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 20);
        gtk_box_set_spacing(area, 12);
        for node in page.template.roots {
            let TemplateNode::Element { tag, children, .. } = node else {
                anyhow::bail!("unsupported root")
            };
            if *tag == "input" {
                entry = guarded_entry();
                gtk_entry_set_max_length(entry, 512);
                gtk_entry_set_text(entry, CString::new(initial)?.as_ptr());
                gtk_box_pack_start(area, entry, 0, 1, 0);
                continue;
            }
            let text = match children {
                [TemplateNode::Text { text }] => *text,
                [TemplateNode::Dynamic { id }] => match &page.dynamic_nodes[*id] {
                    DynamicNode::Text(t) => &t.value,
                    _ => anyhow::bail!("expected RSX text"),
                },
                _ => anyhow::bail!("expected a label"),
            };
            let label = CString::new(text)?;
            if *tag == "button" {
                actions.push(text.to_owned());
                let button = gtk_dialog_add_button(dialog.0, label.as_ptr(), actions.len() as i32);
                if let Some(svg) = icons::action(text) {
                    gtk_button_set_image(button, image(svg, 18)?);
                    gtk_button_set_always_show_image(button, 1);
                }
                let shortcut = match text {
                    "Open database" => Some('o'),
                    "Save title" => Some('s'),
                    "Lock" => Some('l'),
                    "Quit" => Some('q'),
                    _ => None,
                };
                if let Some(key) = shortcut {
                    gtk_widget_add_accelerator(
                        button,
                        c"clicked".as_ptr(),
                        group,
                        key as u32,
                        4,
                        1,
                    );
                }
            } else {
                if *tag == "h1" {
                    gtk_box_pack_start(area, image(icons::SMALL, 56)?, 0, 0, 0);
                }
                let widget = gtk_label_new(label.as_ptr());
                wrap_label(widget);
                gtk_label_set_xalign(widget, if *tag == "h1" { 0.5 } else { 0. });
                gtk_box_pack_start(area, widget, 0, 1, 0);
            }
        }
        gtk_widget_show_all(dialog.0);
    }
    Ok((dialog, entry, actions))
}

pub fn autotype() -> Result<bool> {
    let page = rsx! {
        p {"After granting permission, focus the first test field within five seconds."}
        p {"Use dummy fields only. No Enter or clipboard."}
        button {"Type keerust"}
        button {"keerust → Tab → sample"}
        button {"Cancel"}
    };
    let (dialog, _, _) = render(page.map_err(|_| anyhow::anyhow!("Auto-Type layout"))?, "")?;
    // SAFETY: The owning Dialog remains alive until the modal call returns.
    let mode = match unsafe { run_dialog(dialog.0, false) } {
        1 => "portal",
        2 => "login",
        _ => return Ok(false),
    };
    drop(dialog);
    wait_for_worker(mode, "Waiting for permission or typing public test data…")
}

pub fn shortcut() -> Result<bool> {
    wait_for_worker(
        "shortcut",
        "Approve a shortcut, then press it within 60 seconds. Suggested Ctrl+Alt+A.",
    )
}

fn wait_for_worker(mode: &str, message: &str) -> Result<bool> {
    let child = super::worker_command()?
        .args(["--desktop", mode])
        .stdin(Stdio::null())
        .spawn()?;
    wait(child, message)
}

pub fn await_output(out: &std::process::ChildStdout, message: &str, cancelled: &str) -> Result<()> {
    use std::os::fd::AsFd;
    let (dialog, _, _) = render(
        rsx! {p{"{message}"} button{"Cancel"}}.map_err(|_| anyhow::anyhow!("clipboard layout"))?,
        "",
    )?;
    ensure!(wait_for_output(&dialog, out.as_fd()), "{cancelled}");
    Ok(())
}

pub(super) fn operation_progress(
    fd: std::os::fd::BorrowedFd<'_>,
    title: &CStr,
    stage: &str,
    mut receive: impl FnMut() -> Result<Zeroizing<Vec<u8>>>,
) -> Result<Zeroizing<Vec<u8>>> {
    // SAFETY: The dialog owns the bar throughout the modal loop.
    unsafe {
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, title.as_ptr());
        gtk_window_set_default_size(dialog.0, 360, -1);
        gtk_window_set_deletable(dialog.0, 0);
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 20);
        let bar = gtk_progress_bar_new();
        gtk_progress_bar_set_show_text(bar, 1);
        gtk_box_pack_start(area, bar, 0, 0, 0);
        let mut percent = 0;
        loop {
            let label = CString::new(format!("{stage}   {percent}%"))?;
            gtk_progress_bar_set_fraction(bar, f64::from(percent) / 100.0);
            gtk_progress_bar_set_text(bar, label.as_ptr());
            gtk_widget_show_all(dialog.0);
            if !wait_for_output(&dialog, fd) {
                ensure!(!idle_lock_pending(), "Upgrade interrupted");
                continue;
            }
            let frame = receive()?;
            match frame.as_slice() {
                [0xfe, value @ 0..=99] => percent = *value,
                _ => return Ok(frame),
            }
        }
    }
}

pub(super) fn idle_lock_pending() -> bool {
    LOCK_PENDING.get()
}

fn wait_for_output(dialog: &Dialog, fd: std::os::fd::BorrowedFd<'_>) -> bool {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn g_unix_fd_add(
            fd: i32,
            condition: u32,
            callback: unsafe extern "C" fn(i32, u32, Widget) -> i32,
            data: Widget,
        ) -> u32;
    }
    unsafe extern "C" fn ready(_: i32, _: u32, dialog: Widget) -> i32 {
        // SAFETY: The source is removed before this dialog is dropped.
        unsafe {
            gtk_dialog_response(dialog, 2);
        }
        1
    }
    // SAFETY: The parent holds the descriptor and dialog through this modal loop.
    unsafe {
        let source = g_unix_fd_add(fd.as_raw_fd(), 1 | 8 | 16, ready, dialog.0);
        let response = run_dialog(dialog.0, false);
        g_source_remove(source);
        response == 2
    }
}
pub fn wait(child: std::process::Child, message: &str) -> Result<bool> {
    let (progress, _, _) = render(
        rsx! {p {"{message}"} button {"Cancel"}}.map_err(|_| anyhow::anyhow!("progress layout"))?,
        "",
    )?;
    struct Poll {
        dialog: Widget,
        child: std::process::Child,
        done: bool,
    }
    unsafe extern "C" fn tick(ptr: Widget) -> i32 {
        // SAFETY: Only this GTK callback accesses the stack Poll during the modal loop.
        let poll = unsafe { &mut *ptr.cast::<Poll>() };
        if let Ok(None) = poll.child.try_wait() {
            return 1;
        }
        poll.done = true;
        // SAFETY: The caller retains the progress dialog until the timer is removed.
        unsafe { gtk_dialog_response(poll.dialog, 2) };
        0
    }
    let mut poll = Poll {
        dialog: progress.0,
        child,
        done: false,
    };
    // SAFETY: Poll stays in place until the single-threaded callback finishes or is removed.
    unsafe {
        let source = g_timeout_add(80, tick, (&raw mut poll).cast());
        run_dialog(progress.0, false);
        if !poll.done {
            g_source_remove(source);
            let _ = poll.child.kill();
        }
    }
    Ok(poll.child.wait()?.success() && poll.done)
}

#[cfg(test)]
#[test]
#[ignore = "requires a GTK display"]
fn unlock_window() -> Result<()> {
    unsafe extern "C" {
        fn gtk_progress_bar_get_fraction(bar: Widget) -> f64;
        fn gtk_progress_bar_get_text(bar: Widget) -> Text;
    }
    init()?;
    permissions(false)?;
    assert!(matches!(
        intent_host(
            &["one\n192.0.2.2".into(), "two\n192.0.2.1".into()],
            Path::new("settings.json")
        )?,
        Some(super::intent::HostAction::Command(1, None))
    ));
    session_lock();
    assert!(take_idle_lock());
    let dir = tempfile::tempdir()?;
    let database = dir.path().join("KeeRust unlock retry test");
    std::fs::copy("tests/data/Login.rqdbx", &database)?;
    std::fs::copy("tests/data/Login.rqkey", vault::rqkey_path(&database))?;
    let mut tries = 0;
    let retry = master_dialog(&database, false, None, |factors, progress| {
        tries += 1;
        assert_eq!(factors.keyfile.as_deref(), Some(Path::new("synthetic.key")));
        assert_eq!(factors.slot, Some(2));
        assert_eq!(
            factors.password.map(|(_, len)| len),
            Some(if tries == 1 { 5 } else { 0 })
        );
        if tries == 1 {
            progress.wait_until(|| {
                // SAFETY: The test still owns the unlock dialog and its progress bar.
                assert_eq!(unsafe { gtk_widget_get_visible(progress.bar) }, 0);
                anyhow::bail!("Wrong password")
            })?;
        }
        let mut ticks = 0;
        assert!(progress.wait_until(|| {
            ticks += 1;
            if ticks == 1 {
                progress.show("Loading entries", 42);
            }
            if ticks == 2 {
                // SAFETY: Both windows are owned by the running test.
                unsafe {
                    assert_eq!(gtk_widget_get_visible(progress.dialog), 0);
                    assert_ne!(gtk_widget_get_visible(progress.loading), 0);
                    assert!(gtk_dialog_get_widget_for_response(progress.loading, -6).is_null());
                    assert!(!gtk_dialog_get_widget_for_response(progress.dialog, -6).is_null());
                    assert_eq!(gtk_progress_bar_get_fraction(progress.bar), 0.42);
                    assert_eq!(
                        CStr::from_ptr(gtk_progress_bar_get_text(progress.bar)),
                        c"Loading entries   42%"
                    );
                    progress.show("Resaving database", 75);
                    assert_eq!(gtk_progress_bar_get_fraction(progress.bar), 0.75);
                    assert_eq!(
                        CStr::from_ptr(gtk_progress_bar_get_text(progress.bar)),
                        c"Resaving database   75%"
                    );
                }
            }
            Ok(ticks == 3)
        })?);
        assert_eq!(ticks, 3);

        Ok(Some(()))
    })?;
    assert_eq!(retry, Some(()));
    assert_eq!(tries, 2);
    Ok(())
}

#[cfg(test)]
#[test]
#[ignore = "requires a GTK display"]
fn native_dialog() -> Result<()> {
    init()?;
    let small = message_dialog("Entry", "Enter a title.")?;
    let error = message_dialog(
        "Database",
        "Cannot open database.\nYubiKey slot 2 selected. Response received.\nPassword enabled.\nKey file selected.",
    )?;
    // SAFETY: Both realized dialogs are owned by the test.
    unsafe {
        let height = gtk_widget_get_allocated_height(small.0);
        assert!(height < 140 && gtk_widget_get_allocated_width(small.0) < 420);
        assert!(gtk_widget_get_allocated_height(error.0) > height);
    }
    drop(error);
    drop(small);

    assert_eq!(
        main_window(None, "", &Settings::default(), &[])?.0,
        ("DatabaseOpen", None)
    );
    assert_eq!(
        main_window(None, "Locked.", &Settings::default(), &[])?.0,
        ("DatabaseOpen", None)
    );
    let mut sample = Database {
        path: "Example".into(),
        fingerprint: [0; 32],
        indexed: true,
        rows: Zeroizing::new(vec![(3, "Test".to_owned(), "Edited".to_owned(), 1)]),
        query: Default::default(),
        hits: Default::default(),
        selection: Default::default(),
        group: None,
        names: Zeroizing::new(vec!["Test".into()]),
        name: Zeroizing::default(),
        session: std::cell::RefCell::new(None),
    };
    if std::env::var_os("KEERUST_TEST_CONTEXT").is_some() {
        sample.names.push("Test/Personal".into());
        sample
            .rows
            .push((8, "Test/Personal".into(), "Second".into(), 2));
        assert_eq!(
            main_window(Some(&sample), "context", &Settings::default(), &[])?.0,
            ("EntryAutoType", Some(8))
        );
        assert_eq!(
            main_window(Some(&sample), "context", &Settings::default(), &[])?.0,
            ("GroupEdit", Some(1))
        );
        return Ok(());
    }
    {
        use super::SessionWorker;
        use std::os::unix::net::UnixDatagram;
        let file = tempfile::NamedTempFile::new()?;
        let fixture = include_bytes!("../../tests/data/Login.rqdbx");
        std::fs::write(file.path(), fixture)?;
        sample.path = file.path().to_owned();
        sample.fingerprint = keerust::keys::hash(fixture);
        let (ui, mock) = UnixDatagram::pair()?;
        mock.set_read_timeout(Some(std::time::Duration::from_secs(1)))?;
        let pending = yubikey::Pending::new(
            std::process::Command::new("sleep").arg("5").spawn()?,
            ui,
            "",
        );
        *sample.session.borrow_mut() = Some(SessionWorker::start(
            &sample.path,
            Credentials {
                pending: Some(pending),
                slot: Some(2),
                rqkey: Some("tests/data/Login.rqkey".into()),
                ..Default::default()
            },
        )?);
        mock.send(&9u32.to_le_bytes())?;
        mock.send(b"test-user")?;
        clipboard::copy(Zeroizing::new(b"old clipboard".to_vec()), 10)?;
        assert_eq!(
            main_window(Some(&sample), "copy entry", &Settings::default(), &[])?.0,
            ("DatabaseOpen", Some(3))
        );
        let mut request = [0; 512];
        let n = mock.recv(&mut request)?;
        assert!(request[..n].starts_with(b"copy\x003\0"));
        let n = mock.recv(&mut request)?;
        let parsed = super::material(&request[..n], true)?;
        assert_eq!(parsed.rqkey, Some(Path::new("tests/data/Login.rqkey")));
        assert_eq!(parsed.slot, Some(2));
        assert_eq!(parsed.payload, "UserName");
        assert_eq!(
            clipboard::test_text().as_deref(),
            Some(b"test-user".as_slice())
        );
        clipboard::clear();
        sample.clear_session();
        sample.path = "Example".into();
    }
    let long = "x".repeat(300);
    let (wrapped, _, _) = render(rsx! {p{"{long}"} button{"OK"}}.unwrap(), "")?;
    // SAFETY: The test owns the realized dialog.
    assert!(unsafe { gtk_widget_get_allocated_width(wrapped.0) } < 900);
    drop(wrapped);
    assert!(!available("UpgradeRqdbx", Some(&sample), false));
    sample.indexed = false;
    assert!(available("UpgradeRqdbx", Some(&sample), false));
    sample.indexed = true;
    assert_eq!(
        main_window(
            Some(&sample),
            "",
            &Settings::default(),
            std::slice::from_ref(&sample)
        )?
        .0,
        ("DatabaseOpen", Some(3))
    );
    sample
        .rows
        .extend((100..10100).map(|i| (i, "Test".into(), format!("Entry {i}"), 1)));
    sample
        .rows
        .push((8, "Test/Child".into(), "Second".into(), 2));
    assert_eq!(
        main_window(Some(&sample), "filter", &Settings::default(), &[])?.0,
        ("DatabaseOpen", Some(8))
    );
    assert_eq!(sample.query.borrow().as_str(), "CHILD sec");
    sample.query.get_mut().zeroize();
    sample.group = Some(0);
    assert!(!sample.visible(false).any(|row| row.0 == 8));
    assert!(sample.visible(true).any(|row| row.0 == 8));
    sample.names[0] = "Tes".into();
    assert_eq!(sample.visible(true).count(), 0);
    sample.names[0] = "Test".into();
    sample.group = None;
    let added = entry_with_actions(None, &Settings::default(), None, |input| {
        Ok(Some(input.to_owned()))
    })?
    .expect("new entry");
    let EntryAction::Save(added) = added else {
        panic!("expected new entry")
    };
    assert_eq!(added.as_str(), "New\0\0\0\0first\nsecond");
    let long_notes = "line one\nline two\n".repeat(300);
    let mut attempts = 0;
    let edit = entry_with_actions(
        Some(["Test", "user", "https://example.org", &long_notes]),
        &Settings::default(),
        None,
        |input| {
            attempts += 1;
            assert_eq!(input, "\x03Test\0updated\0\0\0");
            Ok((attempts == 2).then(|| input.to_owned()))
        },
    )?
    .expect("changed field");
    assert_eq!(attempts, 2);
    let EntryAction::Save(edit) = edit else {
        panic!("expected edited entry")
    };
    assert_eq!(edit.as_str(), "\x03Test\0updated\0\0\0");
    sample.names.push("Test/Child".into());
    sample.group = Some(1);
    assert_eq!(
        main_window(Some(&sample), "activate group", &Settings::default(), &[])?.0,
        ("Group", Some(1))
    );
    assert_eq!(GROUP_WIDTH.get(), 315);
    sample.group = None;
    assert_eq!(
        main_window(Some(&sample), "activate group", &Settings::default(), &[])?.0,
        ("All", None)
    );
    assert_eq!(
        main_window(
            Some(&sample),
            "",
            &Settings {
                toolbar: false,
                idle: 0,
                ..Settings::default()
            },
            &[]
        )?
        .0,
        ("LockDatabases", None)
    );
    assert!(authorize(&sample, c"View entry", Some(3))?.is_none());
    assert!(take_idle_lock());
    assert!(prompt("Idle dialog", "synthetic")?.is_none());
    assert!(take_idle_lock());
    assert!(credentials(Path::new("Synthetic"), false)?.is_none());
    assert!(take_idle_lock());
    if std::env::var_os("KEERUST_TEST_CHOOSER").is_some() {
        assert!(choose(false, false)?.is_none());
        assert!(take_idle_lock());
    }
    IDLE_SECONDS.set(300);
    LAST_INPUT.set(std::time::Instant::now());
    session_lock();
    assert!(prompt("Screen locked", "synthetic")?.is_none());
    assert!(take_idle_lock());
    unsafe extern "C" fn request_lock(_: Widget) -> i32 {
        session_lock();
        0
    }
    // SAFETY: The one-shot test timer does not access its user data.
    unsafe { g_timeout_add(0, request_lock, std::ptr::null_mut()) };
    let mut delivery_attempts = 0;
    await_intent_key(|| {
        delivery_attempts += 1;
        Ok(true)
    })?;
    assert_eq!(delivery_attempts, 0);
    assert!(take_idle_lock());
    LOCK_ON_REMOVAL.set(false);
    token_removed();
    assert!(!take_idle_lock());
    LOCK_ON_REMOVAL.set(true);
    token_removed();
    assert!(take_idle_lock());
    LOCK_ON_REMOVAL.set(false);
    SESSION_START.set(Some(
        std::time::Instant::now() - std::time::Duration::from_secs(61),
    ));
    SESSION_MINUTES.set(1);
    assert!(session_expired());
    session_closed();
    assert!(!session_expired());
    SESSION_MINUTES.set(0);
    for (complete, passive) in [(true, false), (true, true), (false, false)] {
        let (reader, writer) = std::os::unix::net::UnixDatagram::pair()?;
        reader.set_nonblocking(true)?;
        let child = std::process::Command::new("sleep").arg("15").spawn()?;
        for msg in ["serial\n", if passive { "slot2\n" } else { "slot1\n" }] {
            writer.send(msg.as_bytes())?;
        }
        let report = if passive {
            "2\tSlot 2 - Passive\n"
        } else {
            "1\tSlot 1 - Press\n"
        };
        if complete {
            writer.send(report.as_bytes())?;
        } else {
            writer.send(b"slot2\n")?;
        }
        let start = std::time::Instant::now();
        let (slots, message, pending) =
            wait_for_slots(child, reader, std::time::Duration::from_secs(20))?;
        assert_eq!(pending.is_some(), complete);
        if complete {
            assert_eq!(slots, report);
            let pending = pending.unwrap();
            assert_eq!(pending.prompt(2).contains("No touch required"), passive);
            assert!(!pending.prompt(1).contains("No touch required"));
            assert!(message.is_empty());
            assert!(start.elapsed().as_secs() < 2);
        } else {
            assert!(slots.is_empty());
            assert!(message.contains("slot 2") && message.contains("Timed out"));
            assert!(start.elapsed().as_secs() < 8);
        }
    }
    assert_eq!(
        advanced(
            &["Custom"],
            &["Sample".into()],
            &["Version 1".into(), "Version 2".into()],
            1,
            2,
            |_, _| Ok(())
        )?,
        Some(("new-attribute", 0))
    );
    view_text("History version 1", "Title\nTest", &Settings::default())?;
    let prefs =
        settings(&Settings::default())?.ok_or_else(|| anyhow::anyhow!("Settings dismissed"))?;
    assert_eq!(prefs.length, 24);
    assert_eq!(prefs.timeout, 10);
    assert_eq!(prefs.limits, vault::DEFAULT_LIMITS);
    let limits = [1, 32, 64, 100, 128, 192, vault::MAX_MB];
    let saved = settings(&Settings {
        limits,
        ..Settings::default()
    })?
    .ok_or_else(|| anyhow::anyhow!("Settings dismissed"))?;
    assert_eq!(saved.limits, limits);
    let child = std::process::Command::new("printf")
        .arg("ready")
        .stdout(Stdio::piped())
        .spawn()?;
    await_output(
        child.stdout.as_ref().unwrap(),
        "Opening database",
        "Cancelled",
    )?;
    assert_eq!(child.wait_with_output()?.stdout, b"ready");
    // SAFETY: The test dialog owns both widgets and runs on the GTK thread.
    unsafe {
        let dialog = Dialog(gtk_dialog_new());
        let area = gtk_dialog_get_content_area(dialog.0);
        let challenge = gtk_check_button_new_with_label(c"YubiKey".as_ptr());
        let combo = gtk_combo_box_text_new();
        gtk_box_pack_start(area, challenge, 0, 0, 0);
        gtk_box_pack_start(area, combo, 0, 0, 0);
        let (manual, _) = yubikey::choices("")?;
        populate_slots(combo, &manual, 0)?;
        link_slot(combo, challenge);
        assert_eq!(gtk_toggle_button_get_active(challenge), 0);
        assert_eq!(
            yubikey::scan_order(false, gtk_combo_box_get_active(combo)),
            "prefer-2"
        );
        let (items, active) = yubikey::choices("2\tSlot 2 - Passive\n")?;
        populate_slots(combo, &items, active)?;
        assert_eq!(gtk_combo_box_get_active(combo), 1);
        assert_ne!(gtk_toggle_button_get_active(challenge), 0);
        gtk_toggle_button_set_active(challenge, 0);
        for slot in [0, 1] {
            gtk_combo_box_set_active(combo, slot);
            assert_ne!(gtk_toggle_button_get_active(challenge), 0);
            gtk_toggle_button_set_active(challenge, 0);
        }
    }
    for bytes in icons::DATABASE {
        // SAFETY: Each successful pixbuf call returns one owned reference.
        unsafe {
            g_object_unref(pixbuf(bytes, 24)?);
        }
    }
    unsafe extern "C" fn emit_copy(field: Widget) -> i32 {
        unsafe extern "C" {
            fn g_signal_emit_by_name(widget: Widget, name: Text, ...);
        }
        // SAFETY: The test field is live and copy-clipboard takes no arguments.
        unsafe {
            g_signal_emit_by_name(field, c"copy-clipboard".as_ptr());
        }
        0
    }
    // SAFETY: Both widgets are owned by this modal test dialog.
    unsafe {
        unsafe extern "C" {
            fn gtk_editable_select_region(field: Widget, start: i32, end: i32);
        }
        let test = Dialog(gtk_dialog_new());
        let field = entry_input(Some((test.0, 10)));
        gtk_container_add(gtk_dialog_get_content_area(test.0), field);
        gtk_entry_set_text(field, c"before日本語after".as_ptr());
        gtk_widget_show_all(test.0);
        gtk_editable_select_region(field, 6, 9);
        g_timeout_add(80, emit_copy, field);
        assert_eq!(run_dialog(test.0, false), 10);
        assert_eq!(selected_text(field, false)?.as_slice(), "日本語".as_bytes());
    }
    let (dialog, entry, actions) = render(
        rsx! {p {"Test"} input {} button {"Save title"}}.unwrap(),
        "Sample Entry",
    )?;
    assert_eq!(actions, ["Save title"]);
    unsafe extern "C" fn finish(dialog: Widget) -> i32 {
        // SAFETY: The timer receives the live dialog pointer from the test loop.
        unsafe { gtk_dialog_response(dialog, 1) };
        0
    }
    // SAFETY: The dialog owns the entry and remains live through the timer response.
    unsafe {
        assert_eq!(CStr::from_ptr(gtk_entry_get_text(entry)), c"Sample Entry");
        g_timeout_add(200, finish, dialog.0);
        assert_eq!(run_dialog(dialog.0, false), 1);
    }
    Ok(())
}

pub fn info(title: &str, body: &str) -> Result<()> {
    let dialog = message_dialog(title, body)?;
    // SAFETY: The dialog stays alive throughout the modal loop.
    unsafe {
        run_dialog(dialog.0, false);
    }
    Ok(())
}

mod about;
pub use about::about;

fn message_dialog(title: &str, body: &str) -> Result<Dialog> {
    // SAFETY: The dialog uniquely owns its GTK widgets on the GTK thread.
    let dialog = Dialog(unsafe { gtk_dialog_new() });
    // SAFETY: The dialog owns its widgets and GTK copies the temporary C strings.
    unsafe {
        let heading = CString::new(title)?;
        let text = CString::new(body)?;
        gtk_window_set_title(dialog.0, heading.as_ptr());
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 12);
        gtk_widget_set_size_request(area, 200, -1);
        let label = gtk_label_new(text.as_ptr());
        wrap_label(label);
        gtk_label_set_xalign(label, 0.0);
        gtk_widget_set_margin_bottom(label, 12);
        gtk_box_pack_start(area, label, 0, 1, 0);
        gtk_dialog_add_button(dialog.0, c"OK".as_ptr(), 1);
        gtk_widget_show_all(dialog.0);
    }
    Ok(dialog)
}

unsafe extern "C" fn respond(_: Widget, data: Widget) {
    // SAFETY: The signal owns the boxed response until disconnect and the dialog owns its sender.
    unsafe {
        let (dialog, id) = *data.cast::<(Widget, i32)>();
        let copy =
            g_object_get_data(dialog, c"keerust-entry-copy".as_ptr()).cast::<EntryCopy<'_>>();
        if let Some(copy) = copy.as_ref()
            && !copy.portal
            && let Ok(index) = usize::try_from(id - 1)
            && let Some(field) = copy
                .actions
                .get(index)
                .and_then(|action| copy_field(action))
        {
            copy.publish(field);
            return;
        }
        gtk_dialog_response(dialog, id);
    }
}
unsafe extern "C" fn release(data: Widget, _: Widget) {
    // SAFETY: GObject invokes the destroy callback once for this connection.
    unsafe {
        drop(Box::from_raw(data.cast::<(Widget, i32)>()));
    }
}
fn connect(sender: Widget, signal: &CStr, dialog: Widget, id: i32) {
    let data = Box::into_raw(Box::new((dialog, id)));
    // SAFETY: The connected action signals have no arguments beyond the widget and user data.
    unsafe {
        g_signal_connect_data(
            sender,
            signal.as_ptr(),
            respond,
            data.cast(),
            Some(release),
            0,
        );
    }
}

mod hosts;
pub(super) use hosts::intent_host;

pub(super) fn await_intent_key(mut deliver: impl FnMut() -> Result<bool>) -> Result<()> {
    struct Pending<'a> {
        deliver: &'a mut dyn FnMut() -> Result<bool>,
        dialog: Widget,
        result: Result<bool>,
    }
    unsafe extern "C" fn tick(data: Widget) -> i32 {
        // SAFETY: The modal loop owns the stack state until its timer is removed.
        unsafe {
            let pending = &mut *data.cast::<Pending<'_>>();
            if idle_lock_pending() {
                gtk_dialog_response(pending.dialog, -21);
                return 1;
            }
            pending.result = (pending.deliver)();
            if !matches!(pending.result, Ok(false)) {
                gtk_dialog_response(pending.dialog, 2);
            }
        }
        1
    }
    // SAFETY: The dialog and pending state outlive the timer.
    unsafe {
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, c"IntentAIOps SSH".as_ptr());
        gtk_window_set_accept_focus(dialog.0, 0);
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 16);
        let label = gtk_label_new(c"Press Enter in the host terminal to start SSH.".as_ptr());
        gtk_box_pack_start(area, label, 0, 0, 0);
        gtk_dialog_add_button(dialog.0, c"Cancel".as_ptr(), -6);
        gtk_widget_show_all(dialog.0);
        let mut pending = Pending {
            deliver: &mut deliver,
            dialog: dialog.0,
            result: Ok(false),
        };
        let timer = g_timeout_add(40, tick, (&raw mut pending).cast());
        run_dialog(dialog.0, false);
        g_source_remove(timer);
        pending.result.map(|_| ())
    }
}

pub(super) fn intent_type(value: &str) -> Result<()> {
    std::thread::sleep(std::time::Duration::from_secs(5));
    for c in value.chars() {
        let symbol = if u32::from(c) <= 255 {
            u32::from(c)
        } else {
            0x01000000 | u32::from(c)
        };
        clipboard::tap(&symbol.to_le_bytes())?;
    }
    Ok(())
}

pub fn prompt(label: &str, initial: &str) -> Result<Option<Zeroizing<String>>> {
    prompt_field(label, initial, false)
}
pub fn secret(label: &str) -> Result<Option<Zeroizing<String>>> {
    prompt_field(label, "", true)
}
fn prompt_field(label: &str, initial: &str, hidden: bool) -> Result<Option<Zeroizing<String>>> {
    let page = rsx! {label{"{label}"} input{} button{"OK"} button{"Cancel"}};
    let (dialog, entry, _) = render(page.map_err(|_| anyhow::anyhow!("edit layout"))?, initial)?;
    // SAFETY: The entry belongs to this dialog through the copy.
    unsafe {
        gtk_entry_set_visibility(entry, (!hidden).into());
        gtk_dialog_set_default_response(dialog.0, 1);
        gtk_entry_set_activates_default(entry, 1);
        if run_dialog(dialog.0, false) != 1 {
            return Ok(None);
        }
        Ok(Some(Zeroizing::new(
            CStr::from_ptr(gtk_entry_get_text(entry))
                .to_str()?
                .to_owned(),
        )))
    }
}
pub fn confirm(message: &str, action: &str) -> Result<bool> {
    let page = rsx! {p{"{message}"} button{"Cancel"} button{"{action}"}};
    let (dialog, _, _) = render(
        page.map_err(|_| anyhow::anyhow!("confirmation layout"))?,
        "",
    )?;
    // SAFETY: The dialog owns both buttons throughout the modal loop.
    Ok(unsafe { run_dialog(dialog.0, false) } == 2)
}

unsafe extern "C" fn expire_reveal(toggle: Widget) -> i32 {
    // SAFETY: The destroy handler cancels the timer before GTK releases the toggle.
    unsafe {
        g_object_set_data(toggle, c"reveal-timer".as_ptr(), null_mut());
        gtk_toggle_button_set_active(toggle, 0);
    }
    0
}

unsafe extern "C" fn cancel_reveal(toggle: Widget, _: Widget) {
    // SAFETY: This ID belongs to the live toggle on the main loop.
    unsafe {
        let id = g_object_get_data(toggle, c"reveal-timer".as_ptr()) as usize as u32;
        if id != 0 {
            g_object_set_data(toggle, c"reveal-timer".as_ptr(), null_mut());
            g_source_remove(id);
        }
    }
}

unsafe extern "C" fn show_password(toggle: Widget, entry: Widget) {
    // SAFETY: Both controls live in the same dialog until dismissal.
    unsafe {
        cancel_reveal(toggle, null_mut());
        let active = gtk_toggle_button_get_active(toggle);
        if active != 0 {
            let id = g_timeout_add(REVEAL_SECONDS.get() * 1000, expire_reveal, toggle);
            g_object_set_data(toggle, c"reveal-timer".as_ptr(), id as usize as Widget);
        }
        gtk_entry_set_visibility(entry, active);
    }
}

type ScanResult = (String, String, Option<yubikey::Pending>);
fn scan_yubikey(order: &str) -> Result<ScanResult> {
    let (child, reader) = yubikey::detector(order)?;
    wait_for_slots(child, reader, std::time::Duration::from_secs(80))
}

fn wait_for_slots(
    child: std::process::Child,
    reader: std::os::unix::net::UnixDatagram,
    access_timeout: std::time::Duration,
) -> Result<ScanResult> {
    use std::time::{Duration, Instant};
    struct Scan {
        dialog: Widget,
        label: Widget,
        reader: std::os::unix::net::UnixDatagram,
        deadline: Instant,
        stage: &'static CStr,
        report: String,
        child: std::process::Child,
    }
    unsafe extern "C" fn tick(ptr: Widget) -> i32 {
        // SAFETY: The modal loop owns the scanner and both GTK widgets until source removal.
        let scan = unsafe { &mut *ptr.cast::<Scan>() };
        let running = matches!(scan.child.try_wait(), Ok(None));
        let mut packet = [0u8; 256];
        let response = loop {
            match scan.reader.recv(&mut packet) {
                Ok(n) => match &packet[..n] {
                    b"done\n" => break 1,
                    b"serial\n" => scan.stage = c"Reading YubiKey serial number…",
                    b"slot1\n" => scan.stage = c"Checking YubiKey slot 1…",
                    b"slot2\n" => scan.stage = c"Checking YubiKey slot 2…",
                    line if line.starts_with(b"1\t") || line.starts_with(b"2\t") => {
                        let Ok(text) = std::str::from_utf8(line) else {
                            break 3;
                        };
                        scan.report.push_str(text);
                        break 1;
                    }
                    _ => break 3,
                },
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= scan.deadline {
                        break 2;
                    }
                    if running {
                        return 1;
                    }
                    break 3;
                }
                Err(_) => break 3,
            }
            scan.deadline = Instant::now() + Duration::from_secs(5);
            // SAFETY: GTK copies the static label during the live progress dialog.
            unsafe {
                gtk_label_set_text(scan.label, scan.stage.as_ptr());
            }
        };
        // SAFETY: The timer is removed as soon as this response ends the modal loop.
        unsafe {
            gtk_dialog_response(scan.dialog, response);
        }
        1
    }
    let stage = c"Connecting to YubiKey…";
    // SAFETY: The dialog owns its label, and the timer borrows scan only inside run_dialog.
    let (scan, response) = unsafe {
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, c"Detect YubiKey".as_ptr());
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 20);
        let row = gtk_box_new(0, 12);
        gtk_widget_set_margin_bottom(row, 18);
        gtk_box_pack_start(area, row, 1, 1, 0);
        let spinner = gtk_spinner_new();
        gtk_box_pack_start(row, spinner, 0, 0, 0);
        gtk_spinner_start(spinner);
        let label = gtk_label_new(stage.as_ptr());
        wrap_label(label);
        gtk_box_pack_start(row, label, 1, 1, 0);
        gtk_dialog_add_button(dialog.0, c"Cancel".as_ptr(), -6);
        gtk_widget_show_all(dialog.0);
        #[cfg(test)]
        {
            assert_eq!(gtk_widget_get_margin_bottom(row), 18);
            assert!(!gtk_dialog_get_widget_for_response(dialog.0, -6).is_null());
            assert!(gtk_dialog_get_widget_for_response(dialog.0, 1).is_null());
            assert!(gtk_dialog_get_widget_for_response(dialog.0, -5).is_null());
        }
        let mut scan = Scan {
            dialog: dialog.0,
            label,
            reader,
            deadline: Instant::now() + access_timeout,
            stage,
            report: String::new(),
            child,
        };
        let source = g_timeout_add(80, tick, (&raw mut scan).cast());
        let response = run_dialog(dialog.0, false);
        g_source_remove(source);
        (scan, response)
    };
    let pending = yubikey::Pending::new(scan.child, scan.reader, &scan.report);
    if response == 1 && !scan.report.is_empty() {
        return Ok((scan.report, String::new(), Some(pending)));
    }
    let status = match response {
        1 => "No challenge-response slots detected.".into(),
        2 => format!(
            "{} Timed out. Select a slot manually or retry.",
            scan.stage.to_string_lossy()
        ),
        3 => "Cannot access the YubiKey. Approval is separate from host USB access. Run KeeRust from a terminal for details.".into(),
        _ => "Scan cancelled.".into(),
    };
    Ok((String::new(), status, None))
}

fn populate_slots(combo: Widget, items: &[(u8, String)], active: usize) -> Result<()> {
    // SAFETY: The dialog owns the combo and GTK copies the labels.
    unsafe {
        gtk_combo_box_text_remove_all(combo);
        for (_, name) in items {
            gtk_combo_box_text_append_text(combo, CString::new(name.as_str())?.as_ptr());
        }
        gtk_combo_box_set_active(combo, active as i32);
    }
    Ok(())
}

fn link_slot(combo: Widget, challenge: Widget) {
    unsafe extern "C" fn selected(combo: Widget, challenge: Widget) {
        // SAFETY: Both widgets belong to the credentials dialog.
        unsafe {
            if gtk_combo_box_get_active(combo) >= 0 {
                gtk_toggle_button_set_active(challenge, 1);
            }
        }
    }
    // SAFETY: The signal is connected after populating the combo, for this dialog only.
    unsafe {
        gtk_combo_box_set_active(combo, -1);
        g_signal_connect_data(combo, c"changed".as_ptr(), selected, challenge, None, 0);
    }
}

mod unlock;
pub(super) use unlock::*;

const MENUS: &[(&str, &[&str])] = &[
    (
        "Database",
        &[
            "DatabaseNew",
            "DatabaseOpen",
            "DatabaseSaveAs",
            "UpgradeRqdbx",
            "DatabaseClose",
            "",
            "ChangeMasterKey",
            "ChangeDatabaseSettings",
            "",
            "ImportKeePass1",
            "ExportCsv",
            "RepairDatabase",
            "",
            "Quit",
        ],
    ),
    (
        "Entries",
        &[
            "EntryNew",
            "EntryClone",
            "EntryEdit",
            "Fields, files and history…",
            "EntryDelete",
            "EntryCopyUsername",
            "EntryCopyPassword",
            "Attributes",
            "EntryAutoType",
            "EntryOpenUrl",
            "Search",
        ],
    ),
    ("Groups", &["GroupNew", "GroupEdit", "GroupDelete"]),
    ("View", &["Toggle"]),
    (
        "Tools",
        &[
            "RqkeyHide",
            "GpgMaster",
            "IntentAIOps (SSH Connection)",
            "LockDatabases",
            "ClearClipboard",
            "Settings",
            "Import KeePassX settings…",
            "Auto-Type test",
            "Shortcut test",
            "Wait for Auto-Type shortcut",
        ],
    ),
    ("Help", &["MemoryProtection", "About"]),
];
const TOOLS: &[&str] = &[
    "DatabaseOpen",
    "",
    "EntryNew",
    "EntryEdit",
    "EntryDelete",
    "",
    "EntryCopyUsername",
    "EntryCopyPassword",
    "EntryAutoType",
    "",
    "LockDatabases",
    "Search",
];

fn available(id: &str, db: Option<&Database>, selected: bool) -> bool {
    match id {
        "DatabaseNew"
        | "DatabaseOpen"
        | "Quit"
        | "Toggle"
        | "Settings"
        | "About"
        | "MemoryProtection"
        | "Import KeePassX settings…"
        | "ClearClipboard"
        | "RqkeyHide"
        | "Auto-Type test"
        | "Shortcut test" => true,
        "ImportKeePass1" | "RepairDatabase" => true,
        "UpgradeRqdbx" => db.is_some_and(|db| !db.indexed),
        "GroupDelete" => db.and_then(|d| d.group).is_some_and(|i| i != 0),
        "IntentAIOps (SSH Connection)"
        | "GpgMaster"
        | "GroupNew"
        | "GroupEdit"
        | "ExportCsv"
        | "ChangeMasterKey"
        | "DatabaseClose"
        | "DatabaseSaveAs"
        | "LockDatabases"
        | "Search"
        | "ChangeDatabaseSettings" => db.is_some(),
        "Wait for Auto-Type shortcut"
        | "EntryCopyUsername"
        | "EntryCopyTitle"
        | "EntryCopyNotes"
        | "EntryCopyPassword"
        | "EntryCopyURL"
        | "EntryAutoTypeUsername"
        | "EntryAutoTypePassword"
        | "EntryAutoTypeCustom"
        | "EntryAutoType"
        | "EntryOpenUrl"
        | "Fields, files and history…"
        | "EntryClone" => selected,
        "EntryNew" => db.is_some(),
        "EntryDelete" => selected,
        "EntryEdit" => selected,
        _ => false,
    }
}

thread_local! {
    static LOCK_ON_REMOVAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SESSION_START: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
    static SESSION_MINUTES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static REVEAL_SECONDS: std::cell::Cell<u32> = const { std::cell::Cell::new(15) };
    pub(super) static GROUP_WIDTH: std::cell::Cell<i32> = const { std::cell::Cell::new(230) };
 static LAST_INPUT:std::cell::Cell<std::time::Instant>=std::cell::Cell::new(std::time::Instant::now());
 static IDLE_SECONDS:std::cell::Cell<u32>=const{std::cell::Cell::new(300)};
 static LOCK_PENDING:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};
}
pub(super) fn configure_security(settings: &Settings) {
    LOCK_ON_REMOVAL.set(settings.lock_on_removal);
    SESSION_MINUTES.set(settings.session_minutes);
    REVEAL_SECONDS.set(settings.reveal_seconds);
}

pub(super) fn session_started() {
    if SESSION_START.get().is_none() {
        SESSION_START.set(Some(std::time::Instant::now()));
    }
}

pub(super) fn session_closed() {
    SESSION_START.set(None);
}

fn session_expired() -> bool {
    let minutes = SESSION_MINUTES.get();
    minutes > 0
        && SESSION_START
            .get()
            .is_some_and(|start| start.elapsed().as_secs() >= u64::from(minutes) * 60)
}

pub(super) extern "C" fn token_removed() {
    if LOCK_ON_REMOVAL.get() {
        session_lock();
    }
}

extern "C" fn session_lock() {
    LOCK_PENDING.set(true);
}

fn suspend_offset() -> i64 {
    let mut boot = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut active = boot;
    // SAFETY: Both clocks write into local timespec values.
    unsafe {
        libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut boot);
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut active);
    }
    (boot.tv_sec - active.tv_sec) * 1000 + (boot.tv_nsec - active.tv_nsec) / 1_000_000
}

pub fn take_idle_lock() -> bool {
    LOCK_PENDING.replace(false)
}
unsafe extern "C" fn activity(_: Widget, event: Widget, _: Widget) {
    // SAFETY: GTK passes a live GdkEvent during event-after.
    if matches!(unsafe{gdk_event_get_event_type(event)},3..=9|31|37..=40) {
        LAST_INPUT.set(std::time::Instant::now());
    }
}
struct Idle {
    suspend_offset: i64,
    dialog: Widget,
    native: bool,
}
unsafe extern "C" fn check_idle(data: Widget) -> i32 {
    // SAFETY: run_dialog keeps Idle alive until this timer is removed.
    let idle = unsafe { &*data.cast::<Idle>() };
    if LOCK_PENDING.get()
        || session_expired()
        || suspend_offset() - idle.suspend_offset > 100
        || LAST_INPUT.get().elapsed().as_secs() >= u64::from(IDLE_SECONDS.get())
    {
        LOCK_PENDING.set(true);
        // SAFETY: The modal loop removes this source before releasing the dialog.
        unsafe {
            if idle.native {
                gtk_native_dialog_hide(idle.dialog);
            } else {
                gtk_dialog_response(idle.dialog, -21);
            }
        }
    }
    1
}
unsafe fn run_dialog(dialog: Widget, native: bool) -> i32 {
    if LOCK_PENDING.get() {
        return -21;
    }
    if !native {
        export_usb_parent(dialog);
    }
    let mut state = Idle {
        dialog,
        native,
        suspend_offset: suspend_offset(),
    };
    // SAFETY: The caller retains the dialog and its GTK type through the nested loop.
    unsafe {
        let handler = (!native)
            .then(|| g_signal_connect_object(dialog, c"event-after".as_ptr(), activity, dialog, 0));
        let timer = g_timeout_add(250, check_idle, (&raw mut state).cast());
        let response = if native {
            gtk_native_dialog_run(dialog)
        } else {
            gtk_dialog_run(dialog)
        };
        g_source_remove(timer);
        if let Some(id) = handler {
            g_signal_handler_disconnect(dialog, id);
        }
        if LOCK_PENDING.get() { -21 } else { response }
    }
}
struct EntryCopy<'a> {
    actions: &'a [&'static str],
    view: &'a browser::Results<'a>,
    db: &'a Database,
    settings: &'a Settings,
    portal: bool,
    status: Widget,
}

impl EntryCopy<'_> {
    unsafe fn publish(&self, field: &str) {
        // SAFETY: The signal runs while the main window owns its selection and status label.
        let result = (|| {
            ensure!(!self.view.running, "Wait for the current search to finish.");
            // SAFETY: The menu callback runs with the results view alive.
            let index = unsafe { self.view.selected() }
                .ok_or_else(|| anyhow::anyhow!("Select an entry to copy."))?;
            ensure!(
                self.db.current(),
                "Database changed. Reopen it before copying."
            );
            let value = self.db.invoke("copy", index, field)?;
            ensure!(!value.is_empty(), "The selected field is empty.");
            if self.portal {
                clipboard::portal_copy(value, self.settings.timeout)
            } else {
                clipboard::guarded(value, self.settings)
            }
        })();
        let message = match result {
            Ok(()) => "Copied to clipboard".to_owned(),
            Err(error) => format!("Copy failed. {error}"),
        };
        // SAFETY: The main window retains the status label for the callback.
        unsafe {
            gtk_label_set_text(
                self.status,
                CString::new(message).unwrap_or_default().as_ptr(),
            );
        }
    }
}

fn copy_field(action: &str) -> Option<&'static str> {
    Some(match action {
        "EntryCopyTitle" => "Title",
        "EntryCopyUsername" => "UserName",
        "EntryCopyPassword" => "Password",
        "EntryCopyURL" => "URL",
        "EntryCopyNotes" => "Notes",
        _ => return None,
    })
}

pub fn main_window(
    db: Option<&Database>,
    message: &str,
    settings: &Settings,
    tabs: &[Database],
) -> Result<((&'static str, Option<usize>), Dialog)> {
    let Settings {
        toolbar,
        idle: idle_seconds,
        search_enter,
        ..
    } = *settings;
    let has_rows = db.is_some_and(|d| d.visible(true).next().is_some());
    let mut actions = Vec::new();
    let mut list_widget = null_mut();
    let mut search = null_mut();
    let mut results = None;
    let mut split = null_mut();
    let mut groups = null_mut();
    #[cfg(test)]
    let mut open_item = null_mut();
    #[cfg(test)]
    let mut copy_item = null_mut();
    #[cfg(test)]
    let mut lock_open: Widget = null_mut();
    // SAFETY: Each widget is attached to this dialog and GTK copies the label strings.
    unsafe {
        let portal_entry_copy = keyboard::wayland_display();
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, c"KeeRust".as_ptr());
        gtk_window_set_default_size(dialog.0, 900, 570);
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 0);
        let accel = gtk_accel_group_new();
        gtk_window_add_accel_group(dialog.0, accel);
        g_object_unref(accel);
        let bar = gtk_menu_bar_new();
        gtk_box_pack_start(area, bar, 0, 1, 0);
        let mut bind = |item, id: &'static str, menu: bool, enabled: bool| {
            gtk_widget_set_sensitive(item, enabled.into());
            if !enabled {
                gtk_widget_set_tooltip_text(
                    item,
                    c"Unavailable in this view or database format".as_ptr(),
                );
                return;
            }
            #[cfg(test)]
            if menu && id == "DatabaseOpen" {
                open_item = item;
            }
            #[cfg(test)]
            if menu && id == "EntryCopyUsername" {
                copy_item = item;
            }
            actions.push(id);
            let signal = if menu { c"activate" } else { c"clicked" };
            connect(item, signal, dialog.0, actions.len() as i32);
            if menu
                && let Some((_, shortcut)) = ui::SHORTCUTS.iter().find(|(key, _)| *key == id)
                && let Some(key) = shortcut.chars().last()
            {
                let mods = 4
                    | u32::from(shortcut.contains("Shift"))
                    | (u32::from(shortcut.contains("Alt")) << 3);
                gtk_widget_add_accelerator(
                    item,
                    signal.as_ptr(),
                    accel,
                    key.to_ascii_lowercase() as u32,
                    mods,
                    1,
                );
            }
        };
        let submenu = |parent, text: &str| -> Result<Widget> {
            let item = gtk_menu_item_new_with_label(CString::new(text)?.as_ptr());
            let menu = gtk_menu_new();
            gtk_menu_item_set_submenu(item, menu);
            gtk_menu_shell_append(parent, item);
            Ok(menu)
        };
        for &(name, items) in MENUS {
            let menu = submenu(bar, name)?;
            for &id in items {
                if (id == "IntentAIOps (SSH Connection)" && settings.hide_intentaiops)
                    || (id == "GpgMaster" && settings.hide_gpg_master)
                    || (id == "RqkeyHide" && settings.hide_rqkey_hide)
                {
                    continue;
                }
                if id.is_empty() {
                    gtk_menu_shell_append(menu, gtk_separator_menu_item_new());
                    continue;
                }
                if id == "Attributes" {
                    let sub = submenu(menu, "Copy attribute to clipboard")?;
                    for attr in ["EntryCopyTitle", "EntryCopyURL", "EntryCopyNotes"] {
                        let item =
                            gtk_menu_item_new_with_label(CString::new(ui::label(attr))?.as_ptr());
                        gtk_menu_shell_append(sub, item);
                        bind(item, attr, true, has_rows);
                    }
                    continue;
                }
                let label = CString::new(
                    if id == "Fields, files and history…"
                        || id == "Import KeePassX settings…"
                        || id.ends_with(" test")
                        || id == "Wait for Auto-Type shortcut"
                    {
                        id
                    } else {
                        ui::label(id)
                    },
                )?;
                let item = if id == "Toggle" {
                    let item = gtk_check_menu_item_new_with_label(label.as_ptr());
                    gtk_check_menu_item_set_active(item, toolbar.into());
                    item
                } else {
                    let item = gtk_image_menu_item_new_with_label(label.as_ptr());
                    if let Some(svg) = icons::action(id) {
                        gtk_image_menu_item_set_image(item, image(svg, 16)?);
                        gtk_image_menu_item_set_always_show_image(item, 1);
                    }
                    item
                };
                gtk_menu_shell_append(menu, item);
                bind(item, id, true, available(id, db, has_rows));
            }
        }
        if toolbar {
            let strip = gtk_box_new(0, 3);
            gtk_container_set_border_width(strip, 4);
            gtk_box_pack_start(area, strip, 0, 1, 0);
            for &id in TOOLS {
                if id.is_empty() {
                    gtk_box_pack_start(strip, gtk_separator_new(1), 0, 0, 4);
                    continue;
                }
                let button = gtk_button_new();
                let svg = icons::action(id)
                    .ok_or_else(|| anyhow::anyhow!("missing toolbar icon {id}"))?;
                gtk_button_set_image(button, image(svg, 20)?);
                gtk_button_set_always_show_image(button, 1);
                bind(button, id, false, available(id, db, has_rows));
                gtk_widget_set_tooltip_text(button, CString::new(ui::label(id))?.as_ptr());
                gtk_box_pack_start(strip, button, 0, 0, 0);
            }
        }
        gtk_box_pack_start(area, gtk_separator_new(0), 0, 1, 0);
        let label = |text: &str| -> Result<Widget> {
            let w = gtk_label_new(CString::new(text)?.as_ptr());
            gtk_label_set_xalign(w, 0.);
            Ok(w)
        };
        let scroll = |child| {
            let w = gtk_scrolled_window_new(null_mut(), null_mut());
            gtk_container_add(w, child);
            w
        };
        if let Some(db) = db {
            if !tabs.is_empty() {
                let bar = gtk_box_new(0, 4);
                gtk_box_pack_start(area, bar, 0, 1, 0);
                for other in tabs {
                    let title = CString::new(
                        other
                            .path
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .as_bytes(),
                    )?;
                    let button = gtk_button_new_with_label(title.as_ptr());
                    gtk_widget_set_tooltip_text(
                        button,
                        CString::new(other.path.as_os_str().as_bytes())?.as_ptr(),
                    );
                    bind(button, "Tab", false, true);
                    gtk_box_pack_start(bar, button, 0, 0, 0);
                }
            }
            let tab = gtk_box_new(0, 8);
            gtk_container_set_border_width(tab, 6);
            gtk_box_pack_start(tab, image(icons::SMALL, 20)?, 0, 0, 0);
            gtk_box_pack_start(
                tab,
                label(&db.path.file_name().unwrap_or_default().to_string_lossy())?,
                0,
                0,
                0,
            );
            gtk_box_pack_start(
                tab,
                label(if db.indexed { "RQDBX 1.0" } else { "KDBX" })?,
                0,
                0,
                8,
            );
            if let Some(i) = db.group
                && let Some(group) = db.names.get(i)
            {
                gtk_box_pack_start(tab, label(group)?, 0, 0, 8);
            }
            let view = browser::Results::new(tab, dialog.0, db, search_enter, settings.show_group)?;
            let list = view.list;
            list_widget = list;
            search = view.search;
            results = Some(view);
            gtk_box_pack_start(area, tab, 0, 1, 0);
            split = gtk_paned_new(0);
            gtk_paned_set_wide_handle(split, 1);
            gtk_box_pack_start(area, split, 1, 1, 0);
            let sidebar = gtk_box_new(1, 4);
            gtk_widget_set_size_request(sidebar, 112, -1);
            let heading = label("Groups")?;
            gtk_widget_set_margin_start(heading, 10);
            gtk_box_pack_start(sidebar, heading, 0, 1, 8);
            groups = gtk_list_box_new();
            gtk_list_box_set_activate_on_single_click(groups, 1);
            let mut parents: Vec<&str> = Vec::new();
            for (i, path) in std::iter::once("All entries")
                .chain(db.names.iter().map(String::as_str))
                .enumerate()
            {
                while parents
                    .last()
                    .is_some_and(|p| !path.strip_prefix(*p).is_some_and(|s| s.starts_with('/')))
                {
                    parents.pop();
                }
                let name = parents.last().map_or(path, |p| &path[p.len() + 1..]);
                let line = gtk_box_new(0, 8);
                gtk_container_set_border_width(line, 5);
                gtk_widget_set_margin_start(line, 4 + 16 * parents.len().min(8) as i32);
                let icon = if i == 0 {
                    icons::SMALL
                } else if db.group == Some(i - 1) {
                    icons::DATABASE[49]
                } else {
                    icons::DATABASE[48]
                };
                gtk_box_pack_start(line, image(icon, 18)?, 0, 0, 0);
                let title = label(if name.is_empty() { "(unnamed)" } else { name })?;
                gtk_label_set_ellipsize(title, 3);
                gtk_box_pack_start(line, title, 1, 1, 0);
                gtk_widget_set_tooltip_text(line, CString::new(path)?.as_ptr());
                gtk_container_add(groups, line);
                if super::intent::hidden(path) {
                    let row = gtk_list_box_get_row_at_index(groups, i as i32);
                    gtk_widget_set_no_show_all(row, 1);
                    gtk_widget_hide(row);
                }
                if i > 0 {
                    parents.push(path);
                }
            }
            let active =
                gtk_list_box_get_row_at_index(groups, db.group.map_or(0, |i| i as i32 + 1));
            gtk_list_box_select_row(groups, active);
            unsafe extern "C" fn select_group(list: Widget, row: Widget, dialog: Widget) {
                // SAFETY: The active dialog owns both the list and its row.
                unsafe {
                    gtk_list_box_select_row(list, row);
                    gtk_dialog_response(dialog, -22);
                }
            }
            g_signal_connect_object(groups, c"row-activated".as_ptr(), select_group, dialog.0, 0);
            gtk_box_pack_start(sidebar, scroll(groups), 1, 1, 0);
            gtk_paned_pack1(split, sidebar, 0, 0);
            gtk_paned_set_position(split, GROUP_WIDTH.get());
            if !active.is_null() {
                gtk_widget_grab_focus(active);
            }
            let pane = gtk_box_new(1, 4);
            gtk_container_set_border_width(pane, 8);
            gtk_paned_pack2(split, pane, 1, 0);
            gtk_box_pack_start(pane, scroll(list), 1, 1, 0);
            browser::details_panel(list, pane);
        } else {
            let center = gtk_box_new(1, 14);
            gtk_box_pack_start(area, center, 1, 0, 0);
            gtk_box_pack_start(center, image(icons::LOGO, 100)?, 0, 0, 0);
            if message == "Locked." {
                gtk_window_set_title(dialog.0, c"KeeRust - Locked".as_ptr());
                gtk_box_pack_start(
                    center,
                    gtk_label_new(c"All databases are locked.".as_ptr()),
                    0,
                    0,
                    0,
                );
                let open = gtk_button_new_with_label(c"Open…".as_ptr());
                gtk_widget_set_tooltip_text(open, c"Open database (Ctrl+O)".as_ptr());
                bind(open, "DatabaseOpen", false, true);
                gtk_widget_set_halign(open, 3);
                #[cfg(test)]
                {
                    lock_open = open;
                }
                gtk_box_pack_start(center, open, 0, 0, 0);
            } else {
                gtk_box_pack_start(center, gtk_label_new(c"Welcome!".as_ptr()), 0, 0, 0);
            }
        }
        gtk_box_pack_start(area, gtk_separator_new(0), 0, 1, 0);
        let status = gtk_box_new(0, 8);
        gtk_box_pack_start(area, status, 0, 1, 6);
        let status_text = label(message)?;
        gtk_box_pack_start(status, status_text, 1, 1, 6);
        if super::protection::warning().is_some() {
            let warning = gtk_button_new_with_label(c"⚠ Partial swap protection…".as_ptr());
            gtk_widget_set_tooltip_text(
                warning,
                c"Some sensitive data may reach swap. Show Linux memory limit recommendations."
                    .as_ptr(),
            );
            bind(warning, "MemoryProtection", false, true);
            gtk_box_pack_start(status, warning, 0, 0, 6);
        }
        if db.is_some() {
            browser::context(
                list_widget,
                dialog.0,
                &mut actions,
                &[
                    "EntryAutoType",
                    "EntryAutoTypeUsername",
                    "EntryAutoTypePassword",
                    "EntryAutoTypeCustom",
                    "EntryCopyUsername",
                    "EntryCopyPassword",
                    "EntryCopyURL",
                    "EntryCopyTitle",
                    "EntryCopyNotes",
                    "EntryOpenUrl",
                    "",
                    "EntryNew",
                    "EntryEdit",
                    "Fields, files and history…",
                    "EntryClone",
                    "EntryDelete",
                ],
            )?;
            browser::context(
                groups,
                dialog.0,
                &mut actions,
                &["GroupNew", "GroupEdit", "GroupDelete"],
            )?;
        }
        let counter = label("")?;
        gtk_box_pack_start(status, counter, 0, 0, 8);
        let ticker = clipboard::remaining().map(|_| {
            countdown(counter);
            g_timeout_add(250, countdown, counter)
        });
        gtk_widget_show_all(dialog.0);

        #[cfg(test)]
        {
            unsafe extern "C" fn activate(item: Widget) -> i32 {
                unsafe extern "C" {
                    fn gtk_menu_item_activate(item: Widget);
                }
                // SAFETY: The running test dialog retains the menu until activation.
                unsafe {
                    gtk_menu_item_activate(item);
                }
                0
            }
            assert!(!open_item.is_null());
            if !lock_open.is_null() {
                assert!(
                    gtk_widget_get_allocated_width(lock_open)
                        < gtk_widget_get_allocated_width(dialog.0) / 2
                );
            }
            if message == "copy entry" {
                assert!(!copy_item.is_null());
                g_timeout_add(20, activate, copy_item);
            }
            if message == "filter" {
                browser::focus(search);
                let view = results.as_mut().unwrap();
                view.test_filter()?;
            }
            if message == "activate group" {
                unsafe extern "C" fn activate_row(row: Widget) -> i32 {
                    unsafe extern "C" {
                        fn gtk_widget_activate(widget: Widget) -> i32;
                    }
                    // SAFETY: The test dialog owns the selected row.
                    unsafe {
                        gtk_widget_activate(row);
                    }
                    0
                }
                assert_eq!(gtk_paned_get_position(split), GROUP_WIDTH.get());
                gtk_paned_set_position(split, 315);
                g_timeout_add(80, activate_row, gtk_list_box_get_selected_row(groups));
            } else if idle_seconds != 0 && message != "context" {
                g_timeout_add(80, activate, open_item);
            }
        }
        IDLE_SECONDS.set(idle_seconds);
        LAST_INPUT.set(std::time::Instant::now());
        let response = if let Some(view) = results.as_mut() {
            unsafe extern "C" fn wake(dialog: Widget) -> i32 {
                // SAFETY: The timer is removed before leaving the dialog loop.
                unsafe {
                    gtk_dialog_response(dialog, -25);
                }
                1
            }
            loop {
                if LAST_INPUT.get().elapsed().as_secs() >= u64::from(idle_seconds) {
                    break -21;
                }
                let timer = view.waiting().then(|| g_timeout_add(30, wake, dialog.0));
                let copy = EntryCopy {
                    actions: &actions,
                    view,
                    db: db.expect("results require an open database"),
                    settings,
                    portal: portal_entry_copy,
                    status: status_text,
                };
                g_object_set_data(
                    dialog.0,
                    c"keerust-entry-copy".as_ptr(),
                    std::ptr::from_ref(&copy).cast_mut().cast(),
                );
                let code = run_dialog(dialog.0, false);
                g_object_set_data(dialog.0, c"keerust-entry-copy".as_ptr(), null_mut());
                if let Some(id) = timer {
                    g_source_remove(id);
                }
                let action = (code > 0).then(|| actions[code as usize - 1]);
                match code {
                    -23 | -24 => view.changed(code == -24)?,
                    -25 => {
                        if let Err(e) = view.tick() {
                            view.failed(&e);
                        }
                    }
                    _ if action == Some("Search") => browser::focus(search),
                    _ if view.running
                        && (code > 0 || matches!(code, -20 | -22))
                        && !matches!(action, Some("DatabaseClose" | "LockDatabases" | "Quit")) =>
                    {
                        continue;
                    }
                    _ if portal_entry_copy && let Some(field) = action.and_then(copy_field) => {
                        copy.publish(field);
                    }
                    _ => break code,
                }
            }
        } else {
            export_usb_parent(dialog.0);
            gtk_dialog_run(dialog.0)
        };
        LAST_INPUT.set(std::time::Instant::now());
        if let Some(id) = ticker {
            g_source_remove(id);
        }
        if !split.is_null() && response != -4 {
            GROUP_WIDTH.set(gtk_paned_get_position(split));
        }
        if response == -22 && !groups.is_null() {
            let row = gtk_list_box_get_selected_row(groups);
            ensure!(!row.is_null(), "Missing group selection");
            let index = gtk_list_box_row_get_index(row);
            let action = if index == 0 {
                ("All", None)
            } else {
                ("Group", Some(index as usize - 1))
            };
            return Ok((action, dialog));
        }
        if response == -21 {
            take_idle_lock();
            return Ok((("LockDatabases", None), dialog));
        }
        if response <= 0 && response != -20 {
            return Ok((("Quit", None), dialog));
        }
        gtk_widget_set_sensitive(dialog.0, 0);
        let index = usize::try_from(response)
            .unwrap_or_default()
            .saturating_sub(1);
        let id = if response == -20 {
            "EntryEdit"
        } else {
            actions[index]
        };
        if matches!(id, "GroupEdit" | "GroupDelete" | "GroupNew") {
            let row = gtk_list_box_get_selected_row(groups);
            ensure!(!row.is_null(), "Missing group selection");
            let index = gtk_list_box_row_get_index(row);
            if id == "GroupDelete" && index <= 1 {
                return Ok((("All", None), dialog));
            }
            return Ok(((id, Some((index as usize).saturating_sub(1))), dialog));
        }
        if id == "Tab" {
            return Ok((
                (
                    id,
                    Some(actions[..index].iter().filter(|a| **a == id).count()),
                ),
                dialog,
            ));
        }
        let selected = results.as_ref().and_then(|view| view.selected());
        if let Some(db) = db {
            db.selection.set(selected);
        }
        Ok(((id, selected), dialog))
    }
}
pub fn open_url(url: &str) -> Result<()> {
    let host = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .and_then(|s| s.split(['/', '?', '#']).next())
        .unwrap_or_default();
    ensure!(
        !host.is_empty()
            && !host.contains('@')
            && !url.contains(['\\', '\0'])
            && !url.chars().any(|c| c.is_control() || c.is_whitespace())
            && url.len() <= 2048,
        "Only HTTP and HTTPS addresses without embedded credentials can be opened"
    );
    if confirm(
        &format!("Send this URL to your external browser?\n{url}"),
        "Open URL",
    )? {
        let uri = CString::new(url)?;
        ensure!(
            // SAFETY: GTK copies the verified URI. Null parent and error storage are supported.
            unsafe { gtk_show_uri_on_window(null_mut(), uri.as_ptr(), 0, null_mut()) } != 0,
            "Could not open browser"
        );
    }
    Ok(())
}
#[cfg(test)]
unsafe extern "C" fn accept_dialog(dialog: Widget) -> i32 {
    // SAFETY: The test dialog is live during its modal response.
    unsafe {
        gtk_dialog_response(dialog, 1);
    }
    0
}
pub(super) fn csv_format() -> Option<bool> {
    // SAFETY: The modal dialog owns its controls until the response is read.
    unsafe {
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, c"Export unencrypted CSV".as_ptr());
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 18);
        gtk_box_set_spacing(area, 12);
        gtk_box_pack_start(
            area,
            gtk_label_new(c"The file will contain unencrypted passwords.".as_ptr()),
            0,
            0,
            0,
        );
        let safe = gtk_check_button_new_with_label(
            c"Spreadsheet mode: prefix potential formulas with an apostrophe".as_ptr(),
        );
        gtk_box_pack_start(area, safe, 0, 0, 0);
        gtk_dialog_add_button(dialog.0, c"Cancel".as_ptr(), -6);
        gtk_dialog_add_button(dialog.0, c"Export plaintext CSV".as_ptr(), 1);
        gtk_widget_show_all(dialog.0);
        (run_dialog(dialog.0, false) == 1).then(|| gtk_toggle_button_get_active(safe) != 0)
    }
}

mod permissions;
use permissions::permissions;

mod settings;
pub(super) use settings::settings;

pub fn view_text(title: &str, text: &str, settings: &Settings) -> Result<()> {
    // SAFETY: The dialog owns the read-only text view and its selection handlers.
    unsafe {
        let dialog = Dialog(gtk_dialog_new());
        gtk_window_set_title(dialog.0, CString::new(title)?.as_ptr());
        gtk_window_set_default_size(dialog.0, 590, 410);
        let area = gtk_dialog_get_content_area(dialog.0);
        gtk_container_set_border_width(area, 12);
        let scroll = gtk_scrolled_window_new(null_mut(), null_mut());
        gtk_box_pack_start(area, scroll, 1, 1, 0);
        let view = gtk_text_view_new();
        gtk_text_view_set_editable(view, 0);
        gtk_text_view_set_wrap_mode(view, 3);
        gtk_text_view_set_left_margin(view, 12);
        gtk_text_view_set_right_margin(view, 12);
        gtk_text_view_set_top_margin(view, 10);
        gtk_text_view_set_accepts_tab(view, 0);
        guard_clipboard(view, Some((dialog.0, 15)));
        gtk_container_add(scroll, view);
        gtk_text_buffer_set_text(
            gtk_text_view_get_buffer(view),
            text.as_ptr().cast(),
            i32::try_from(text.len())?,
        );
        gtk_dialog_add_button(dialog.0, c"Close".as_ptr(), -6);
        gtk_widget_show_all(dialog.0);
        #[cfg(test)]
        g_timeout_add(80, accept_dialog, dialog.0);
        while run_dialog(dialog.0, false) == 15 {
            if let Err(e) = copy_text(view, true, false, settings) {
                info("Clipboard", &e.to_string())?;
            }
        }
    }
    Ok(())
}

fn generated_password(settings: &Settings) -> Result<Zeroizing<String>> {
    vault::generate_with(
        settings.length,
        [true, true, true, settings.symbols],
        true,
        true,
    )
}

mod editor;
pub(super) use editor::*;
