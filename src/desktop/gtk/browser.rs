use super::*;

unsafe extern "C" {
    fn gtk_menu_attach_to_widget(menu: Widget, widget: Widget, detach: Widget);
    fn gtk_menu_popup_at_pointer(menu: Widget, event: Widget);
    fn gtk_list_box_get_row_at_y(list: Widget, y: i32) -> Widget;
    fn gtk_widget_get_visible(widget: Widget) -> i32;
    fn gtk_search_entry_new() -> Widget;
    fn gtk_entry_set_placeholder_text(entry: Widget, text: Text);
    fn gtk_editable_select_region(entry: Widget, start: i32, end: i32);
    fn g_object_set_data(object: Widget, key: Text, data: Widget);
    fn g_object_get_data(object: Widget, key: Text) -> Widget;
    fn gdk_event_get_button(event: Widget, button: *mut u32) -> i32;
    fn gdk_event_get_coords(event: Widget, x: *mut f64, y: *mut f64) -> i32;
}

unsafe extern "C" fn popup(list: Widget, event: Widget, menu: Widget) {
    let (mut button, mut x, mut y) = (0, 0., 0.);
    // SAFETY: GTK provides the list's button event and retains the attached menu.
    unsafe {
        if gdk_event_get_event_type(event) != 4
            || gdk_event_get_button(event, &mut button) == 0
            || button != 3
            || gdk_event_get_coords(event, &mut x, &mut y) == 0
        {
            return;
        }
        let delete = g_object_get_data(menu, c"delete-group".as_ptr());
        if delete.is_null() {
            let mut path = null_mut();
            if gtk_tree_view_get_path_at_pos(
                list,
                x as i32,
                y as i32,
                &mut path,
                null_mut(),
                null_mut(),
                null_mut(),
            ) == 0
            {
                return;
            }
            let model = gtk_tree_view_get_model(list);
            let mut iter = Iter::default();
            let mut is_key = 0i32;
            if gtk_tree_model_get_iter(model, &mut iter, path) != 0 {
                gtk_tree_model_get(model, &mut iter, 3i32, &raw mut is_key, -1i32);
            }
            if is_key != 0 {
                gtk_tree_path_free(path);
                return;
            }
            gtk_tree_view_set_cursor(list, path, null_mut(), 0);
            gtk_tree_path_free(path);
        } else {
            let row = gtk_list_box_get_row_at_y(list, y as i32);
            if row.is_null() || gtk_widget_get_visible(row) == 0 {
                return;
            }
            let index = gtk_list_box_row_get_index(row);
            if index == 0 {
                return;
            }
            gtk_widget_set_sensitive(delete, (index > 1).into());
            gtk_list_box_select_row(list, row);
        }
        gtk_menu_popup_at_pointer(menu, event);
    }
}

pub(super) unsafe fn context(
    list: Widget,
    dialog: Widget,
    actions: &mut Vec<&'static str>,
    ids: &[&'static str],
) -> Result<()> {
    // SAFETY: The menu is attached to its list and all actions belong to the same dialog.
    unsafe {
        let menu = gtk_menu_new();
        gtk_menu_attach_to_widget(menu, list, null_mut());
        for &id in ids {
            if id.is_empty() {
                gtk_menu_shell_append(menu, gtk_separator_menu_item_new());
                continue;
            }
            let caption = match id {
                "EntryCopyTitle" => "Copy title",
                "EntryCopyURL" => "Copy URL",
                "EntryCopyNotes" => "Copy notes",
                "Fields, files and history…" => id,
                _ => ui::label(id),
            };
            let item = gtk_image_menu_item_new_with_label(CString::new(caption)?.as_ptr());
            if let Some(svg) = icons::action(id) {
                gtk_image_menu_item_set_image(item, image(svg, 16)?);
                gtk_image_menu_item_set_always_show_image(item, 1);
            }
            gtk_menu_shell_append(menu, item);
            if id == "GroupDelete" {
                g_object_set_data(menu, c"delete-group".as_ptr(), item);
            }
            actions.push(id);
            connect(item, c"activate", dialog, actions.len() as i32);
        }
        gtk_widget_show_all(menu);
        g_signal_connect_object(list, c"event-after".as_ptr(), popup, menu, 0);
    }
    Ok(())
}

pub(super) unsafe fn focus(search: Widget) {
    // SAFETY: Search is the current dialog's live GtkSearchEntry.
    unsafe {
        gtk_widget_grab_focus(search);
        gtk_editable_select_region(search, 0, -1);
    }
}

use anyhow::Context;
use base64::prelude::*;
use std::time::{Duration, Instant};

#[repr(C)]
#[derive(Default)]
struct Iter {
    stamp: i32,
    data: [Widget; 3],
}

unsafe extern "C" {
    fn gdk_pixbuf_get_type() -> usize;
    fn gtk_list_store_newv(count: i32, types: *mut usize) -> Widget;
    fn gtk_tree_view_column_add_attribute(
        column: Widget,
        renderer: Widget,
        attribute: Text,
        index: i32,
    );
    fn gtk_list_store_append(store: Widget, iter: *mut Iter);
    fn gtk_list_store_set(store: Widget, iter: *mut Iter, ...);
    fn gtk_tree_view_new() -> Widget;
    fn gtk_tree_view_get_model(view: Widget) -> Widget;
    fn gtk_tree_view_set_model(view: Widget, model: Widget);
    fn gtk_tree_view_set_enable_search(view: Widget, enabled: i32);
    fn gtk_tree_view_set_fixed_height_mode(view: Widget, enabled: i32);
    fn gtk_tree_view_get_selection(view: Widget) -> Widget;
    fn gtk_tree_selection_get_selected(
        selection: Widget,
        model: *mut Widget,
        iter: *mut Iter,
    ) -> i32;
    fn gtk_tree_model_get_path(model: Widget, iter: *mut Iter) -> Widget;
    fn gtk_tree_model_get_iter(model: Widget, iter: *mut Iter, path: Widget) -> i32;
    fn gtk_tree_model_get(model: Widget, iter: *mut Iter, ...);
    fn gtk_tree_path_get_indices(path: Widget) -> *mut i32;
    fn gtk_tree_path_free(path: Widget);
    fn gtk_tree_path_new_from_indices(first: i32, ...) -> Widget;
    fn gtk_tree_view_column_set_visible(column: Widget, visible: i32);
    fn gtk_tree_view_set_cursor(view: Widget, path: Widget, column: Widget, edit: i32);
    fn gtk_tree_view_get_path_at_pos(
        view: Widget,
        x: i32,
        y: i32,
        path: *mut Widget,
        column: *mut Widget,
        cx: *mut i32,
        cy: *mut i32,
    ) -> i32;
    fn gtk_cell_renderer_text_new() -> Widget;
    fn gtk_cell_renderer_pixbuf_new() -> Widget;
    fn gtk_tree_view_column_new_with_attributes(title: Text, renderer: Widget, ...) -> Widget;
    fn gtk_tree_view_column_set_sizing(column: Widget, sizing: i32);
    fn gtk_tree_view_column_set_fixed_width(column: Widget, width: i32);
    fn gtk_tree_view_column_set_resizable(column: Widget, enabled: i32);
    fn gtk_tree_view_column_set_expand(column: Widget, enabled: i32);
    fn gtk_tree_view_append_column(view: Widget, column: Widget) -> i32;
    fn g_object_set(obj: Widget, first: Text, ...);
}

pub(super) unsafe fn details_panel(list: Widget, pane: Widget) {
    unsafe extern "C" fn update(selection: Widget, label: Widget) {
        // SAFETY: The model supplies allocated strings in columns 1 and 2.
        unsafe {
            let mut iter = Iter::default();
            let mut model = null_mut();
            if gtk_tree_selection_get_selected(selection, &mut model, &mut iter) == 0 {
                gtk_label_set_text(label, c"No entry selected".as_ptr());
                return;
            }
            let mut title: Text = std::ptr::null();
            let mut group: Text = std::ptr::null();
            gtk_tree_model_get(
                model,
                &mut iter,
                1i32,
                &raw mut title,
                2i32,
                &raw mut group,
                -1i32,
            );
            if !title.is_null() && !group.is_null() {
                let text = format!(
                    "{}  ·  {}",
                    CStr::from_ptr(title).to_string_lossy(),
                    CStr::from_ptr(group).to_string_lossy()
                );
                gtk_label_set_text(label, CString::new(text).unwrap_or_default().as_ptr());
            }
            g_free(title.cast_mut().cast());
            g_free(group.cast_mut().cast());
        }
    }
    // SAFETY: The pane owns the label for the life of the selection callback.
    unsafe {
        let label = gtk_label_new(c"".as_ptr());
        gtk_label_set_xalign(label, 0.);
        gtk_label_set_ellipsize(label, 3);
        gtk_box_pack_start(pane, label, 0, 1, 6);
        let selection = gtk_tree_view_get_selection(list);
        g_signal_connect_data(selection, c"changed".as_ptr(), update, label, None, 0);
        update(selection, label);
    }
}

pub(super) struct Results<'a> {
    pub search: Widget,
    pub list: Widget,
    count: Widget,
    db: &'a Database,
    indices: Vec<usize>,
    due: Option<Instant>,
    pub running: bool,
    stale: bool,
    enter: bool,
}

impl<'a> Results<'a> {
    pub unsafe fn new(
        bar: Widget,
        dialog: Widget,
        db: &'a Database,
        enter: bool,
        show_group: bool,
    ) -> Result<Self> {
        unsafe extern "C" fn edit(_: Widget, _: Widget, _: Widget, dialog: Widget) {
            // SAFETY: GTK disconnects the signal with the dialog.
            unsafe { gtk_dialog_response(dialog, -20) }
        }
        // SAFETY: GTK owns the columns and renderers. The row-activated signal passes path and column.
        unsafe {
            let list = gtk_tree_view_new();
            gtk_tree_view_set_enable_search(list, 0);
            for (i, (name, width)) in [(c"", 32), (c"Title", 240), (c"Group", 190)]
                .into_iter()
                .enumerate()
            {
                let renderer = if i == 0 {
                    gtk_cell_renderer_pixbuf_new()
                } else {
                    let text = gtk_cell_renderer_text_new();
                    g_object_set(
                        text,
                        c"ellipsize".as_ptr(),
                        if i == 1 { 3i32 } else { 1i32 },
                        null_mut::<c_void>(),
                    );
                    text
                };
                let attr = if i == 0 { c"pixbuf" } else { c"text" };
                let col = gtk_tree_view_column_new_with_attributes(
                    name.as_ptr(),
                    renderer,
                    attr.as_ptr(),
                    i as i32,
                    null_mut::<c_void>(),
                );
                if i == 1 {
                    gtk_tree_view_column_add_attribute(col, renderer, c"weight".as_ptr(), 4);
                }
                gtk_tree_view_column_set_sizing(col, 2);
                gtk_tree_view_column_set_fixed_width(col, width);
                gtk_tree_view_column_set_resizable(col, (i != 0).into());
                gtk_tree_view_column_set_expand(col, (i == 1).into());
                if i == 2 {
                    gtk_tree_view_column_set_visible(col, show_group.into());
                }
                gtk_tree_view_append_column(list, col);
            }
            gtk_tree_view_set_fixed_height_mode(list, 1);
            let callback = std::mem::transmute::<
                unsafe extern "C" fn(Widget, Widget, Widget, Widget),
                unsafe extern "C" fn(Widget, Widget, Widget),
            >(edit);
            g_signal_connect_object(list, c"row-activated".as_ptr(), callback, dialog, 0);
            let search = gtk_search_entry_new();
            gtk_entry_set_placeholder_text(
                search,
                if enter {
                    c"Search entries and press Enter"
                } else {
                    c"Search entries (Ctrl+F)"
                }
                .as_ptr(),
            );
            gtk_widget_set_tooltip_text(
                search,
                c"Search titles, groups, usernames, URLs and notes, including subgroups".as_ptr(),
            );
            gtk_entry_set_max_length(search, 512);
            gtk_entry_set_width_chars(search, 26);
            gtk_entry_set_text(search, CString::new(db.query.borrow().as_str())?.as_ptr());
            let count = gtk_label_new(c"".as_ptr());
            gtk_box_pack_start(bar, count, 0, 0, 4);
            gtk_box_pack_start(bar, search, 1, 1, 0);
            connect(search, c"changed", dialog, -23);
            connect(search, c"activate", dialog, -24);
            let mut view = Self {
                list,
                search,
                count,
                db,
                indices: Vec::new(),
                due: None,
                running: false,
                stale: false,
                enter,
            };
            if db.query.borrow().is_empty() {
                view.render(None)?;
            } else {
                view.render(Some(&db.hits.borrow()))?;
            }
            Ok(view)
        }
    }
    pub unsafe fn selected(&self) -> Option<usize> {
        // SAFETY: The current model is a flat list with one index per path.
        unsafe {
            let mut iter = Iter::default();
            let mut model = null_mut();
            if gtk_tree_selection_get_selected(
                gtk_tree_view_get_selection(self.list),
                &mut model,
                &mut iter,
            ) == 0
            {
                return None;
            }
            let path = gtk_tree_model_get_path(model, &mut iter);
            let index = *gtk_tree_path_get_indices(path) as usize;
            gtk_tree_path_free(path);
            self.indices.get(index).copied()
        }
    }
    unsafe fn render(&mut self, bits: Option<&[u8]>) -> Result<()> {
        // SAFETY: GtkListStore copies strings and references each shared icon.
        // G_TYPE_STRING is 16 << 2 and G_TYPE_BOOLEAN is 5 << 2.
        unsafe {
            let key_indices: std::collections::HashSet<_> = super::super::gpg::keys(self.db)
                .unwrap_or_default()
                .into_iter()
                .map(|(index, _)| index)
                .collect();
            let mut types = [gdk_pixbuf_get_type(), 64, 64, 20, 24];
            let query = Zeroizing::new(self.db.query.borrow().trim().to_lowercase());
            let store = gtk_list_store_newv(5, types.as_mut_ptr());
            let mut icons = [null_mut::<c_void>(); icons::DATABASE.len()];
            self.indices.clear();
            let result = (|| -> Result<()> {
                for (id, group, title, icon) in self.db.visible(bits.is_some()) {
                    if let Some(mask) = bits
                        && mask.get(id / 8).is_none_or(|b| b & (1 << (id % 8)) == 0)
                    {
                        continue;
                    }
                    let n = if *icon < icons.len() { *icon } else { 0 };
                    if icons[n].is_null() {
                        icons[n] = pixbuf(icons::DATABASE[n], 18)?;
                    }
                    let matched = bits.is_some()
                        && !query.is_empty()
                        && title.to_lowercase().contains(query.as_str());
                    let title = CString::new(if title.is_empty() {
                        "(no title)"
                    } else {
                        title
                    })?;
                    let group = CString::new(group.as_str())?;
                    let mut iter = Iter::default();
                    gtk_list_store_append(store, &mut iter);
                    gtk_list_store_set(
                        store,
                        &mut iter,
                        0i32,
                        icons[n],
                        1i32,
                        title.as_ptr(),
                        2i32,
                        group.as_ptr(),
                        3i32,
                        i32::from(key_indices.contains(id)),
                        4i32,
                        if matched { 700i32 } else { 400i32 },
                        -1i32,
                    );
                    self.indices.push(*id);
                }
                Ok(())
            })();
            for icon in icons.into_iter().filter(|p| !p.is_null()) {
                g_object_unref(icon);
            }
            if result.is_ok() {
                gtk_tree_view_set_model(self.list, store);
                gtk_widget_set_sensitive(self.list, 1);
            }
            g_object_unref(store);
            result?;
            if !self.indices.is_empty() {
                let index = self
                    .db
                    .selection
                    .get()
                    .and_then(|id| self.indices.iter().position(|n| *n == id))
                    .unwrap_or(0);
                let path = gtk_tree_path_new_from_indices(index as i32, -1i32);
                gtk_tree_view_set_cursor(self.list, path, null_mut(), 0);
                gtk_tree_path_free(path);
            }
            let n = self.indices.len();
            gtk_label_set_text(
                self.count,
                CString::new(if bits.is_some() {
                    let scope = if self.db.group.is_some() {
                        "Group + subgroups"
                    } else {
                        "All groups"
                    };
                    format!("{scope} · {n} found")
                } else if n == 0 {
                    if self.db.group.is_some() {
                        "Empty group".into()
                    } else {
                        "No entries".into()
                    }
                } else if n == 1 {
                    "1 entry".into()
                } else {
                    format!("{n} entries")
                })?
                .as_ptr(),
            );
            Ok(())
        }
    }
    pub unsafe fn changed(&mut self, submit: bool) -> Result<()> {
        // SAFETY: The search entry is live for the whole modal loop.
        unsafe {
            gtk_widget_set_tooltip_text(self.count, std::ptr::null());
            if self.db.query.borrow().is_empty()
                && let Some(selected) = self.selected()
            {
                self.db.selection.set(Some(selected));
            }
            self.stale = self.running;
            self.due = None;
            gtk_widget_set_sensitive(self.list, 0);
            self.indices.clear();
            if CStr::from_ptr(gtk_entry_get_text(self.search))
                .to_bytes()
                .iter()
                .all(u8::is_ascii_whitespace)
            {
                self.db.query.borrow_mut().zeroize();
                self.db.hits.borrow_mut().zeroize();
                return self.render(None);
            }
            let wait = self.enter && !submit;
            if !wait {
                self.due =
                    Some(Instant::now() + Duration::from_millis(if submit { 0 } else { 300 }));
            }
            gtk_label_set_text(
                self.count,
                if wait {
                    c"Press Enter"
                } else {
                    c"Searching…"
                }
                .as_ptr(),
            );
            Ok(())
        }
    }
    pub fn waiting(&self) -> bool {
        self.running || self.due.is_some()
    }
    pub unsafe fn tick(&mut self) -> Result<()> {
        // SAFETY: Only the GTK thread updates the model, and at most one worker request is outstanding.
        unsafe {
            let mut session = self.db.session.borrow_mut();
            let worker = session.as_mut().context("Database session closed")?;
            ensure!(worker.path == self.db.path, "Session path changed");
            if self.running {
                if !worker.ready()? {
                    return Ok(());
                }
                self.running = false;
                let result = worker.receive();
                if !self.stale {
                    let bits = Zeroizing::new(BASE64_STANDARD.decode(&*result?)?);
                    ensure!(
                        bits.len() == self.db.rows.len().div_ceil(8),
                        "Invalid search results"
                    );
                    self.render(Some(&bits))?;
                    let query = CStr::from_ptr(gtk_entry_get_text(self.search)).to_str()?;
                    *self.db.query.borrow_mut() = Zeroizing::new(query.to_owned());
                    *self.db.hits.borrow_mut() = bits;
                }
            }
            if self.due.is_some_and(|due| Instant::now() >= due) {
                self.due = None;
                let query = CStr::from_ptr(gtk_entry_get_text(self.search)).to_str()?;
                let mut payload = Zeroizing::new(BASE64_STANDARD.encode(self.db.fingerprint));
                payload.push('\0');
                payload.push_str(query);
                worker.send("search", self.db.rows.len(), &payload)?;

                self.running = true;
                self.stale = false;
            }
            Ok(())
        }
    }
    pub unsafe fn failed(&mut self, error: &anyhow::Error) {
        // SAFETY: The status label remains owned by the dialog.
        unsafe {
            self.due = None;
            self.running = false;
            gtk_label_set_text(self.count, c"Search failed".as_ptr());
            gtk_widget_set_tooltip_text(
                self.count,
                CString::new(error.to_string()).unwrap_or_default().as_ptr(),
            );
        }
    }
}

#[cfg(test)]
impl Results<'_> {
    pub unsafe fn test_filter(&mut self) -> Result<()> {
        // SAFETY: Test widgets are owned by the active dialog.
        unsafe {
            assert_eq!(self.indices.len(), 10002);
            assert_eq!(self.selected(), Some(3));
            gtk_entry_set_text(self.search, c"no such entry".as_ptr());
            self.changed(false)?;
            assert!(self.selected().is_none());
            assert!(self.due.unwrap() > Instant::now());
            self.enter = true;
            gtk_entry_set_text(self.search, c"CHILD sec".as_ptr());
            self.changed(false)?;
            assert!(!self.waiting());
            self.changed(true)?;
            assert!(self.due.unwrap() <= Instant::now());
            use super::super::SessionWorker;
            use std::os::unix::net::UnixDatagram;
            let (ui, worker) = UnixDatagram::pair()?;
            worker.set_read_timeout(Some(Duration::from_secs(1)))?;
            let pending = yubikey::Pending::new(
                std::process::Command::new("sleep").arg("5").spawn()?,
                ui,
                "",
            );
            *self.db.session.borrow_mut() = Some(SessionWorker {
                path: self.db.path.clone(),
                child: None,
                pending: Some(pending),
                envelope: vault::Locked::new()?,
                env_len: 0,
            });
            self.tick()?;
            assert!(self.running);
            let mut buf = [0; 128];
            let n = worker.recv(&mut buf)?;
            assert!(buf[..n].starts_with(b"search\x0010002\0"));
            let n = worker.recv(&mut buf)?;
            assert!(buf[..n].ends_with(b"\0CHILD sec"));
            self.changed(true)?;
            worker.send(&4u32.to_le_bytes())?;
            worker.send(b"junk")?;
            self.tick()?;
            assert!(self.running);
            assert!(self.selected().is_none());
            worker.recv(&mut buf)?;
            worker.recv(&mut buf)?;
            let mut mask = vec![0; self.db.rows.len().div_ceil(8)];
            mask[1] = 1;
            let body = BASE64_STANDARD.encode(mask);
            worker.send(&(body.len() as u32).to_le_bytes())?;
            worker.send(body.as_bytes())?;
            self.tick()?;
            assert!(!self.waiting());
            self.db.clear_session();
            assert_eq!(self.selected(), Some(8));
            Ok(())
        }
    }
}
