#include <gio/gio.h>
#include <glib/gstdio.h>

#define BUS "org.freedesktop.portal.Desktop"
#define ROOT "/org/freedesktop/portal/desktop"
#define REMOTE "org.freedesktop.portal.RemoteDesktop"

#define GLOBAL "org.freedesktop.portal.GlobalShortcuts"
#define ACTION "autotype-test"

static const char *interface = REMOTE;
static gboolean activated;
static gboolean clipboard_session, combined;
static GDBusConnection *bus;
static char *session;
static gboolean closed;
static guint session_sub;
static char *restore_file;

static void prepare_restore(void) {
    g_autoptr(GVariant) result = g_dbus_connection_call_sync(bus, BUS, ROOT,
        "org.freedesktop.DBus.Properties", "Get", g_variant_new("(ss)", REMOTE, "version"),
        G_VARIANT_TYPE("(v)"), G_DBUS_CALL_FLAGS_NONE, 3000, NULL, NULL);
    if (!result) return;
    g_autoptr(GVariant) version = NULL;
    g_variant_get(result, "(v)", &version);
    if (!g_variant_is_of_type(version, G_VARIANT_TYPE_UINT32) || g_variant_get_uint32(version) < 2)
        return;
    g_autofree char *dir = g_build_filename(g_get_user_config_dir(), "keerust", NULL);
    if (g_mkdir_with_parents(dir, 0700) == 0)
        restore_file = g_build_filename(dir, combined ? "desktop-restore" : clipboard_session ? "clipboard-restore" : "keyboard-restore", NULL);
}
static GVariant *reply;

static void signal_received(GDBusConnection *conn G_GNUC_UNUSED, const char *sender G_GNUC_UNUSED,
                            const char *path G_GNUC_UNUSED, const char *iface G_GNUC_UNUSED, const char *signal,
                            GVariant *parameters, gpointer data G_GNUC_UNUSED) {
    if (g_str_equal(signal, "Closed"))
        closed = TRUE;
    else if (g_str_equal(signal, "Activated")) {
        if (g_variant_is_of_type(parameters, G_VARIANT_TYPE("(osta{sv})"))) {
            const char *handle, *id;
            g_variant_get_child(parameters, 0, "&o", &handle);
            g_variant_get_child(parameters, 1, "&s", &id);
            if (g_str_equal(handle, session) && g_str_equal(id, ACTION))
                activated = TRUE;
        }
    } else if (!reply && g_variant_is_of_type(parameters, G_VARIANT_TYPE("(ua{sv})")))
        reply = g_variant_ref(parameters);
}

static gboolean expire(gpointer data G_GNUC_UNUSED) {
    closed = TRUE;
    return G_SOURCE_REMOVE;
}

static GVariant *call(const char *method, GVariant *args, const GVariantType *type) {
    return g_dbus_connection_call_sync(bus, BUS, ROOT, interface, method, args,
                                      type, G_DBUS_CALL_FLAGS_NONE, 5000, NULL, NULL);
}

static gboolean request(const char *method) {
    g_autofree char *sender = g_strdup(g_dbus_connection_get_unique_name(bus) + 1);
    g_strdelimit(sender, ".", '_');
    g_autofree char *token = g_strdup_printf("kr%u", g_random_int());
    g_autofree char *path = g_strdup_printf(ROOT "/request/%s/%s", sender, token);
    guint sub = g_dbus_connection_signal_subscribe(bus, BUS,
        "org.freedesktop.portal.Request", "Response", path, NULL,
        G_DBUS_SIGNAL_FLAGS_NONE, signal_received, NULL, NULL);

    GVariantBuilder options;
    g_variant_builder_init(&options, G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&options, "{sv}", "handle_token", g_variant_new_string(token));
    GVariant *args;
    if (!session) {
        g_variant_builder_add(&options, "{sv}", "session_handle_token", g_variant_new_string(token));
        args = g_variant_new("(a{sv})", &options);
    } else if (g_str_equal(method, "BindShortcuts")) {
        GVariantBuilder bindings, props;
        g_variant_builder_init(&bindings, G_VARIANT_TYPE("a(sa{sv})"));
        g_variant_builder_init(&props, G_VARIANT_TYPE_VARDICT);
        g_variant_builder_add(&props, "{sv}", "description", g_variant_new_string("Open KeeRust Auto-Type test"));
        g_variant_builder_add(&props, "{sv}", "preferred_trigger", g_variant_new_string("CTRL+ALT+a"));
        g_variant_builder_add(&bindings, "(sa{sv})", ACTION, &props);
        args = g_variant_new("(oa(sa{sv})sa{sv})", session, &bindings, "", &options);
    } else if (g_str_equal(method, "SelectDevices")) {
        g_variant_builder_add(&options, "{sv}", "types", g_variant_new_uint32(clipboard_session && !combined ? 0 : 1));
        if (restore_file) {
            g_variant_builder_add(&options, "{sv}", "persist_mode", g_variant_new_uint32(2));
            g_autofree char *saved = NULL;
            gsize len = 0;
            if (g_file_get_contents(restore_file, &saved, &len, NULL)) {
                g_unlink(restore_file);
                if (len && len <= 4096 && g_utf8_validate(saved, len, NULL))
                    g_variant_builder_add(&options, "{sv}", "restore_token", g_variant_new_string(saved));
            }
        }
        args = g_variant_new("(oa{sv})", session, &options);
    } else {
        args = g_variant_new("(osa{sv})", session, "", &options);
    }
    g_autoptr(GVariant) ack = call(method, args, G_VARIANT_TYPE("(o)"));
    const char *handle = NULL;
    if (ack)
        g_variant_get(ack, "(&o)", &handle);
    if (g_strcmp0(handle, path) == 0) {
        guint timer = g_timeout_add_seconds(60, expire, NULL);
        while (!closed && !reply)
            g_main_context_iteration(NULL, TRUE);
        if (!closed)
            g_source_remove(timer);
    }
    g_dbus_connection_signal_unsubscribe(bus, sub);
    if (closed || !reply)
        return FALSE;
    guint code;
    g_autoptr(GVariant) results = NULL;
    g_variant_get(reply, "(u@a{sv})", &code, &results);
    g_clear_pointer(&reply, g_variant_unref);
    if (code != 0)
        return FALSE;
    if (!session) {
        if (!g_variant_lookup(results, "session_handle", "s", &session) ||
            !g_variant_is_object_path(session))
            return FALSE;
        session_sub = g_dbus_connection_signal_subscribe(bus, BUS, "org.freedesktop.portal.Session",
            "Closed", session, NULL, G_DBUS_SIGNAL_FLAGS_NONE, signal_received, NULL, NULL);
    }
    if (g_str_equal(method, "BindShortcuts")) {
        g_autoptr(GVariant) bindings = g_variant_lookup_value(results, "shortcuts", G_VARIANT_TYPE("a(sa{sv})"));
        if (!bindings || g_variant_n_children(bindings) != 1)
            return FALSE;
        const char *id;
        g_variant_get_child(bindings, 0, "(&s@a{sv})", &id, NULL);
        return g_str_equal(id, ACTION);
    }
    if (g_str_equal(method, "Start")) {
        guint devices = 0;
        if (clipboard_session) {
            gboolean enabled = FALSE;
            if (!g_variant_lookup(results, "clipboard_enabled", "b", &enabled) || !enabled)
                return FALSE;
            g_variant_lookup(results, "devices", "u", &devices);
            if (devices != (combined ? 1u : 0u))
                return FALSE;
        } else if (!g_variant_lookup(results, "devices", "u", &devices) || devices != 1)
            return FALSE;
        const char *fresh = NULL;
        if (restore_file && g_variant_lookup(results, "restore_token", "&s", &fresh) &&
            *fresh && strlen(fresh) <= 4096)
            g_file_set_contents_full(restore_file, fresh, -1, G_FILE_SET_CONTENTS_CONSISTENT, 0600, NULL);
        return TRUE;
    }
    return TRUE;
}

int kr_shortcut(void) {
    interface = GLOBAL;
    bus = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL);
    if (!bus || !request("CreateSession"))
        return FALSE;
    guint sub = g_dbus_connection_signal_subscribe(bus, BUS, GLOBAL, "Activated",
        ROOT, NULL, G_DBUS_SIGNAL_FLAGS_NONE, signal_received, NULL, NULL);
    gboolean bound = request("BindShortcuts");
    if (bound) {
        guint timer = g_timeout_add_seconds(60, expire, NULL);
        while (!closed && !activated)
            g_main_context_iteration(NULL, TRUE);
        if (!closed)
            g_source_remove(timer);
    }
    g_dbus_connection_signal_unsubscribe(bus, sub);
    return bound && activated && !closed;
}

int kr_connect(void) {
    bus = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL);
    if (!bus) return FALSE;
    prepare_restore();
    return request("CreateSession") && request("SelectDevices") && request("Start");
}

int kr_active(void) {
    while (g_main_context_iteration(NULL, FALSE)) {}
    return !closed && !g_dbus_connection_is_closed(bus);
}

int kr_key(int symbol, guint state) {
    g_autoptr(GVariant) result = call("NotifyKeyboardKeysym",
        g_variant_new("(oa{sv}iu)", session, NULL, symbol, state), G_VARIANT_TYPE_UNIT);
    return result != NULL;
}

void kr_close(void) {
    if (session && g_variant_is_object_path(session)) {
        g_autoptr(GVariant) result = g_dbus_connection_call_sync(bus, BUS, session,
            "org.freedesktop.portal.Session", "Close", NULL, NULL,
            G_DBUS_CALL_FLAGS_NONE, 1000, NULL, NULL);
    }
    if (session_sub) g_dbus_connection_signal_unsubscribe(bus, session_sub);
    session_sub = 0;
    g_clear_pointer(&restore_file, g_free);
    g_clear_pointer(&reply, g_variant_unref);
    closed = activated = clipboard_session = combined = FALSE;
    interface = REMOTE;
    g_clear_pointer(&session, g_free);
    g_clear_object(&bus);
}

int kr_indicator(void) {
    g_autoptr(GDBusConnection) conn = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL);
    if (!conn) return -1;
    g_autoptr(GVariant) result = g_dbus_connection_call_sync(conn,
        "org.gnome.Shell.Extensions", "/org/gnome/Shell/Extensions",
        "org.gnome.Shell.Extensions", "GetExtensionInfo",
        g_variant_new("(s)", "clipboard-indicator@tudmotu.com"),
        G_VARIANT_TYPE("(a{sv})"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
    if (!result) return -1;
    g_autoptr(GVariant) info = g_variant_get_child_value(result, 0);
    if (!g_variant_n_children(info)) return 0;
    double state;
    if (!g_variant_lookup(info, "state", "d", &state)) {
        guint32 numeric_state;
        if (!g_variant_lookup(info, "state", "u", &numeric_state)) return -1;
        state = numeric_state;
    }
    if (state == 1) return 1;
    return state == 2 || state == 3 || state == 4 || state == 6 ? 2 : -1;
}

#include <glib-unix.h>
#include <unistd.h>
#define CLIP "org.freedesktop.portal.Clipboard"
#define HINT "x-kde-passwordManagerHint"
static const guint8 *clip;
static gsize clip_size;
static gint64 deadline;
static gboolean owned;

static void transfer(GDBusConnection *conn, const char *sender G_GNUC_UNUSED,
    const char *path G_GNUC_UNUSED, const char *iface G_GNUC_UNUSED,
    const char *signal, GVariant *args, gpointer data G_GNUC_UNUSED) {
    if (!g_variant_n_children(args)) return;
    if (g_str_equal(signal, "SelectionOwnerChanged") && g_variant_is_of_type(args, G_VARIANT_TYPE("(oa{sv})"))) {
        const char *handle;
        g_autoptr(GVariant) options = NULL;
        g_variant_get(args, "(&o@a{sv})", &handle, &options);
        gboolean is_owner;
        if (g_str_equal(handle, session) && g_variant_lookup(options, "session_is_owner", "b", &is_owner) && !is_owner)
            owned = FALSE;
        return;
    }
    if (!g_str_equal(signal, "SelectionTransfer") || !g_variant_is_of_type(args, G_VARIANT_TYPE("(osu)"))) return;
    const char *handle, *mime;
    guint serial;
    g_variant_get(args, "(&o&su)", &handle, &mime, &serial);
    if (closed || !owned || !g_str_equal(handle, session)) return;
    gboolean hint = g_str_equal(mime, HINT);
    gboolean ok = FALSE;
    if (hint || g_str_equal(mime, "text/plain") || g_str_equal(mime, "text/plain;charset=utf-8")) {
        g_autoptr(GUnixFDList) fds = NULL;
        g_autoptr(GVariant) res = g_dbus_connection_call_with_unix_fd_list_sync(conn, BUS, ROOT, CLIP,
            "SelectionWrite", g_variant_new("(ou)", session, serial), G_VARIANT_TYPE("(h)"),
            G_DBUS_CALL_FLAGS_NONE, 1000, NULL, &fds, NULL, NULL);
        gint idx;
        if (res && fds) {
            g_variant_get(res, "(h)", &idx);
            if (idx >= 0 && idx < g_unix_fd_list_get_length(fds)) {
                int fd = g_unix_fd_list_get(fds, idx, NULL);
                if (fd >= 0) {
                    if (g_unix_set_fd_nonblocking(fd, TRUE, NULL) && g_get_monotonic_time() < deadline) {
                        gsize n = hint ? 6 : clip_size;
                        ok = write(fd, hint ? (const guint8*)"secret" : clip, n) == (ssize_t)n;
                    }
                    close(fd);
                }
            }
        }
    }
    g_autoptr(GVariant) done = call("SelectionWriteDone", g_variant_new("(oub)", session, serial, ok), G_VARIANT_TYPE_UNIT);
}

static gboolean parent_gone(gint fd G_GNUC_UNUSED, GIOCondition condition G_GNUC_UNUSED, gpointer data G_GNUC_UNUSED) {
    closed = TRUE;
    return G_SOURCE_REMOVE;
}

static gboolean copy_pending(gint fd, GIOCondition condition, gpointer data);

int kr_clip_open(int shared) {
    combined = shared != 0;
    clipboard_session = TRUE;
    bus = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL);
    if (!bus) return FALSE;
    g_unix_fd_add(0, G_IO_HUP | G_IO_ERR, parent_gone, NULL);
    if (!request("CreateSession")) return FALSE;
    prepare_restore();
    if ((combined || restore_file) && !request("SelectDevices")) {
        // Some portals reject a zero device mask before showing consent.
        if (combined || closed) return FALSE;
        g_clear_pointer(&restore_file, g_free);
    }
    interface = CLIP;
    g_autoptr(GVariant) res = call("RequestClipboard", g_variant_new("(oa{sv})", session, NULL), G_VARIANT_TYPE_UNIT);
    interface = REMOTE;
    if (!res || !request("Start")) return FALSE;
    if (combined) {
        g_unix_fd_add(0, G_IO_IN, copy_pending, NULL);
        return write(1, "1", 1) == 1;
    }
    return TRUE;
}

static gboolean next_copy, expired;

static gboolean copy_pending(gint fd G_GNUC_UNUSED, GIOCondition condition, gpointer data G_GNUC_UNUSED) {
    if (combined) {
        guint8 command;
        if (closed || read(fd, &command, 1) != 1) goto failed;
        if (command == 'K') {
            guint32 symbol;
            if (read(fd, &symbol, sizeof symbol) != sizeof symbol) goto failed;
            symbol = GUINT32_FROM_LE(symbol);
            if (!(symbol == 0xff09 || (symbol >= 32 && symbol <= 255) ||
                  (symbol >= 0x01000100 && symbol <= 0x0110ffff &&
                   g_unichar_validate(symbol - 0x01000000)))) goto failed;
            interface = REMOTE;
            int pressed = kr_key(symbol, 1);
            int released = kr_key(symbol, 0);
            interface = CLIP;
            if (!pressed || !released || write(1, "1", 1) != 1) goto failed;
            return G_SOURCE_CONTINUE;
        }
        if (command != 'C') goto failed;
    }
    next_copy = (condition & G_IO_IN) != 0;
    if (next_copy) return G_SOURCE_REMOVE;
failed:
    closed = TRUE;
    return G_SOURCE_REMOVE;
}

static gboolean clip_expired(gpointer data G_GNUC_UNUSED) {
    expired = TRUE;
    return G_SOURCE_REMOVE;
}

int kr_clip_wait(void) {
    while (!closed && !next_copy && !g_dbus_connection_is_closed(bus))
        g_main_context_iteration(NULL, TRUE);
    return !closed && next_copy && !g_dbus_connection_is_closed(bus);
}

int kr_clip_run(const guint8 *bytes, gsize len, guint seconds) {
    interface = CLIP;
    const char *types[] = {"text/plain;charset=utf-8", "text/plain", HINT, NULL};
    GVariantBuilder opts;
    g_variant_builder_init(&opts, G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&opts, "{sv}", "mime_types", g_variant_new_strv(types, -1));
    guint sub = g_dbus_connection_signal_subscribe(bus, BUS, CLIP, NULL, ROOT, NULL,
        G_DBUS_SIGNAL_FLAGS_NONE, transfer, NULL, NULL);
    g_autoptr(GVariant) res = call("SetSelection", g_variant_new("(oa{sv})", session, &opts), G_VARIANT_TYPE_UNIT);
    if (!res) return FALSE;
    clip = bytes;
    clip_size = len;
    owned = TRUE;
    deadline = g_get_monotonic_time() + seconds * G_USEC_PER_SEC;
    if (write(1, "1", 1) != 1) closed = TRUE;
    next_copy = expired = FALSE;
    g_unix_fd_add(0, G_IO_IN, copy_pending, NULL);
    guint timer = g_timeout_add(seconds * 1000, clip_expired, NULL);
    while (owned && !closed && !expired && !next_copy && !g_dbus_connection_is_closed(bus))
        g_main_context_iteration(NULL, TRUE);
    if (!expired) g_source_remove(timer);
    clip = NULL;
    clip_size = 0;
    g_dbus_connection_signal_unsubscribe(bus, sub);
    if (owned && !g_dbus_connection_is_closed(bus)) {
        g_variant_builder_init(&opts, G_VARIANT_TYPE_VARDICT);
        g_variant_builder_add(&opts, "{sv}", "mime_types", g_variant_new_strv(NULL, 0));
        g_autoptr(GVariant) cleared = call("SetSelection",
            g_variant_new("(oa{sv})", session, &opts), G_VARIANT_TYPE_UNIT);
    }
    owned = FALSE;
    return TRUE;
}

#define INHIBIT "org.freedesktop.portal.Inhibit"

static void session_state(GDBusConnection *connection, const char *sender G_GNUC_UNUSED,
                          const char *path G_GNUC_UNUSED, const char *iface G_GNUC_UNUSED,
                          const char *signal G_GNUC_UNUSED, GVariant *parameters, gpointer data) {
    if (!g_variant_is_of_type(parameters, G_VARIANT_TYPE("(oa{sv})"))) return;
    const char *handle;
    g_autoptr(GVariant) state = NULL;
    g_variant_get(parameters, "(&o@a{sv})", &handle, &state);
    gboolean active = FALSE;
    guint32 phase = 0;
    g_variant_lookup(state, "screensaver-active", "b", &active);
    g_variant_lookup(state, "session-state", "u", &phase);
    if (active || phase >= 2) ((void (*)(void))data)();
    if (phase == 2)
        g_dbus_connection_call(connection, BUS, ROOT, INHIBIT, "QueryEndResponse",
            g_variant_new("(o)", handle), NULL, G_DBUS_CALL_FLAGS_NONE, 1000, NULL, NULL, NULL);
}

void kr_monitor_session(void (*lock)(void)) {
    static GDBusConnection *monitor;
    if (monitor) return;
    monitor = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL);
    if (!monitor) return;
    g_dbus_connection_signal_subscribe(monitor, BUS, INHIBIT, "StateChanged", ROOT, NULL,
        G_DBUS_SIGNAL_FLAGS_NONE, session_state, lock, NULL);
    GVariantBuilder options;
    g_variant_builder_init(&options, G_VARIANT_TYPE_VARDICT);
    g_autofree char *token = g_strdup_printf("keerust%u", g_random_int());
    g_variant_builder_add(&options, "{sv}", "session_handle_token", g_variant_new_string(token));
    g_dbus_connection_call(monitor, BUS, ROOT, INHIBIT, "CreateMonitor",
        g_variant_new("(sa{sv})", "", &options), NULL, G_DBUS_CALL_FLAGS_NONE, 5000, NULL, NULL, NULL);
}
