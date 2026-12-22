use super::*;
use std::os::{fd::FromRawFd, unix::fs::FileExt};

#[link(
    name = "libwayland-client.so.0",
    kind = "dylib",
    modifiers = "+verbatim"
)]
unsafe extern "C" {
    static wl_keyboard_interface: u8;
    fn wl_proxy_get_version(proxy: Widget) -> u32;
    fn wl_proxy_marshal_flags(
        proxy: Widget,
        opcode: u32,
        interface: Widget,
        version: u32,
        flags: u32,
        ...
    ) -> Widget;
    fn wl_proxy_add_listener(proxy: Widget, listener: *const Listener, data: Widget) -> i32;
    fn wl_proxy_destroy(proxy: Widget);
}
#[link(name = "libxkbcommon.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn xkb_context_new(flags: u32) -> Widget;
    fn xkb_context_unref(context: Widget);
    fn xkb_keymap_new_from_buffer(
        context: Widget,
        buffer: Text,
        length: usize,
        format: u32,
        flags: u32,
    ) -> Widget;
    fn xkb_keymap_unref(keymap: Widget);
    fn xkb_keymap_num_layouts(keymap: Widget) -> u32;
    fn xkb_keymap_layout_get_name(keymap: Widget, index: u32) -> Text;
}
unsafe extern "C" {
    fn gdk_display_get_default() -> Widget;
    fn gdk_display_get_default_seat(display: Widget) -> Widget;
    fn gdk_wayland_display_get_type() -> usize;
    fn g_type_check_instance_is_a(instance: Widget, ty: usize) -> i32;
    fn gdk_wayland_seat_get_wl_seat(seat: Widget) -> Widget;
    fn gdk_keymap_get_for_display(display: Widget) -> Widget;
    fn gdk_keymap_get_caps_lock_state(keymap: Widget) -> i32;
}

pub(super) fn wayland_display() -> bool {
    // SAFETY: GTK has initialized the default display on this thread.
    unsafe {
        g_type_check_instance_is_a(gdk_display_get_default(), gdk_wayland_display_get_type()) != 0
    }
}

#[repr(C)]
struct Listener {
    keymap: unsafe extern "C" fn(Widget, Widget, u32, i32, u32),
    enter: extern "C" fn(Widget, Widget, u32, Widget, Widget),
    leave: extern "C" fn(Widget, Widget, u32, Widget),
    key: extern "C" fn(Widget, Widget, u32, u32, u32, u32),
    modifiers: unsafe extern "C" fn(Widget, Widget, u32, u32, u32, u32, u32),
    repeat: extern "C" fn(Widget, Widget, i32, i32),
}

pub(super) struct Status {
    label: Widget,
    keymap: Widget,
    signal: u64,
    keyboard: Widget,
    layouts: Vec<String>,
    group: usize,
}

fn add_layout_codes(text: &str, names: &mut [String]) {
    if let Some(symbols) = text.lines().find_map(|line| {
        line.trim()
            .strip_prefix("xkb_symbols \"")?
            .split('"')
            .next()
    }) {
        for component in symbols.split('+') {
            let (component, group) = component
                .rsplit_once(':')
                .map_or((component, 1), |(code, n)| {
                    (code, n.parse::<usize>().unwrap_or(0))
                });
            let code = component.split('(').next().unwrap_or_default();
            if matches!(code.len(), 2 | 3)
                && code != "pc"
                && code.bytes().all(|b| b.is_ascii_lowercase())
                && let Some(name) = group.checked_sub(1).and_then(|i| names.get_mut(i))
                && !name.is_empty()
                && !name.contains(" · ")
            {
                *name = format!("{} · {name}", code.to_ascii_uppercase());
            }
        }
    }
}

impl Status {
    pub(super) unsafe fn attach(label: Widget) -> Box<Self> {
        // SAFETY: GTK owns the default display, seat and keymap on this thread.
        unsafe {
            let display = gdk_display_get_default();
            let keymap = gdk_keymap_get_for_display(display);
            let mut status = Box::new(Self {
                label,
                keymap,
                signal: 0,
                keyboard: null_mut(),
                layouts: Vec::new(),
                group: 0,
            });
            let data = std::ptr::from_mut(status.as_mut()).cast();
            status.signal =
                g_signal_connect_data(keymap, c"state-changed".as_ptr(), changed, data, None, 0);
            if wayland_display() {
                let seat = gdk_display_get_default_seat(display);
                if !seat.is_null() {
                    let seat = gdk_wayland_seat_get_wl_seat(seat);
                    if !seat.is_null() {
                        let keyboard = wl_proxy_marshal_flags(
                            seat,
                            1,
                            (&raw const wl_keyboard_interface).cast_mut().cast(),
                            wl_proxy_get_version(seat),
                            0,
                            null_mut::<c_void>(),
                        );
                        if !keyboard.is_null() {
                            status.keyboard = keyboard;
                            wl_proxy_add_listener(keyboard, &LISTENER, data);
                        }
                    }
                }
            }
            status.update();
            status
        }
    }

    fn update(&self) {
        // SAFETY: Both widgets live until the status disconnects.
        unsafe {
            let caps = if gdk_keymap_get_caps_lock_state(self.keymap) != 0 {
                "Caps Lock on"
            } else {
                "Caps Lock off"
            };
            let layout = self
                .layouts
                .get(self.group)
                .filter(|s| !s.is_empty())
                .map_or("Layout unavailable", String::as_str);
            if let Ok(text) = CString::new(format!("{layout}  ·  {caps}")) {
                gtk_label_set_text(self.label, text.as_ptr());
            }
        }
    }
}

impl Drop for Status {
    fn drop(&mut self) {
        // SAFETY: The status owns the listener and its keyboard proxy.
        unsafe {
            g_signal_handler_disconnect(self.keymap, self.signal);
            if !self.keyboard.is_null() {
                if wl_proxy_get_version(self.keyboard) >= 3 {
                    wl_proxy_marshal_flags(
                        self.keyboard,
                        0,
                        null_mut(),
                        wl_proxy_get_version(self.keyboard),
                        1,
                    );
                } else {
                    wl_proxy_destroy(self.keyboard);
                }
            }
        }
    }
}

unsafe extern "C" fn changed(_: Widget, data: Widget) {
    // SAFETY: The live signal is bound to Status.
    unsafe {
        (&*data.cast::<Status>()).update();
    }
}

fn read_keymap(file: &std::fs::File, size: u32) -> Result<Vec<String>> {
    let mut bytes = vec![0; size as usize];
    file.read_exact_at(&mut bytes, 0)?;
    let bytes = bytes.strip_suffix(&[0]).unwrap_or(&bytes);
    let text = std::str::from_utf8(bytes)?;
    // SAFETY: XKB reads the bounded buffer synchronously. Layout names are copied before freeing the keymap.
    unsafe {
        let context = xkb_context_new(1);
        ensure!(!context.is_null(), "Cannot initialize XKB");
        let keymap = xkb_keymap_new_from_buffer(context, text.as_ptr().cast(), text.len(), 1, 0);
        xkb_context_unref(context);
        ensure!(!keymap.is_null(), "Cannot read the Wayland keymap");
        let mut names = (0..xkb_keymap_num_layouts(keymap).min(32))
            .map(|index| {
                let name = xkb_keymap_layout_get_name(keymap, index);
                if name.is_null() {
                    format!("Layout {}", index + 1)
                } else {
                    CStr::from_ptr(name).to_string_lossy().into_owned()
                }
            })
            .collect::<Vec<_>>();
        xkb_keymap_unref(keymap);
        add_layout_codes(text, &mut names);
        Ok(names)
    }
}

unsafe extern "C" fn keymap(data: Widget, _: Widget, format: u32, fd: i32, size: u32) {
    // SAFETY: Wayland transfers the keymap descriptor and retains the live listener.
    unsafe {
        let file = std::fs::File::from_raw_fd(fd);
        if format == 1 && size <= 4 * 1024 * 1024 {
            match read_keymap(&file, size) {
                Ok(names) => {
                    let status = &mut *data.cast::<Status>();
                    status.layouts = names;
                    status.update();
                }
                Err(error) => eprintln!("KeeRust keyboard layout: {error}"),
            }
        }
    }
}
unsafe extern "C" fn modifiers(
    data: Widget,
    _: Widget,
    _: u32,
    _: u32,
    _: u32,
    _: u32,
    group: u32,
) {
    // SAFETY: The live Wayland listener is bound to Status.
    unsafe {
        let status = &mut *data.cast::<Status>();
        status.group = group as usize;
        status.update();
    }
}
static LISTENER: Listener = Listener {
    keymap,
    enter: ignore_enter,
    leave: ignore_leave,
    key: ignore_key,
    modifiers,
    repeat: ignore_repeat,
};
extern "C" fn ignore_enter(_: Widget, _: Widget, _: u32, _: Widget, _: Widget) {}
extern "C" fn ignore_leave(_: Widget, _: Widget, _: u32, _: Widget) {}
extern "C" fn ignore_key(_: Widget, _: Widget, _: u32, _: u32, _: u32, _: u32) {}
extern "C" fn ignore_repeat(_: Widget, _: Widget, _: i32, _: i32) {}

#[cfg(test)]
#[test]
fn layout_codes_follow_wayland_groups() {
    let keymap = r#"xkb_symbols "pc+us+ru:2+inet(evdev)" {
        name[Group1]= "English (US)";
        name[Group2] = "Russian";
    };"#;
    let mut names = ["English (US)".into(), "Russian".into()];
    add_layout_codes(keymap, &mut names);
    assert_eq!(names, ["US · English (US)", "RU · Russian"]);
}

#[cfg(test)]
#[test]
#[ignore = "requires a Wayland compositor with a keyboard seat"]
fn wayland_layout_is_advertised() -> Result<()> {
    unsafe extern "C" {
        fn g_main_context_iteration(context: Widget, block: i32) -> i32;
    }
    init()?;
    // SAFETY: The test owns the dialog and iterates GTK on the same thread.
    unsafe {
        let dialog = Dialog(gtk_dialog_new());
        let label = gtk_label_new(c"".as_ptr());
        gtk_box_pack_start(gtk_dialog_get_content_area(dialog.0), label, 0, 0, 0);
        let status = Status::attach(label);
        gtk_widget_show_all(dialog.0);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            g_main_context_iteration(null_mut(), 0);
            if !status.layouts.is_empty() {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        anyhow::bail!("No Wayland keyboard layout received");
    }
}
