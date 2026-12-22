#include <gio/gio.h>
#include <glib/gstdio.h>

#define ROOT "/org/freedesktop/portal/desktop"
#define GLOBAL "org.freedesktop.portal.GlobalShortcuts"
#define REMOTE "org.freedesktop.portal.RemoteDesktop"
#define OPTIONS "<arg type='a{sv}'/>"
#define HANDLE "<arg type='o' direction='out'/></method>"

static const char xml[] =
    "<node><interface name='" REMOTE "'>"
    "<property name='version' type='u' access='read'/>"
    "<method name='CreateSession'>" OPTIONS HANDLE
    "<method name='SelectDevices'><arg type='o'/>" OPTIONS HANDLE
    "<method name='Start'><arg type='o'/><arg type='s'/>" OPTIONS HANDLE
    "<method name='NotifyKeyboardKeysym'><arg type='o'/>" OPTIONS
    "<arg type='i'/><arg type='u'/></method></interface>"
    "<interface name='" GLOBAL "'><method name='CreateSession'>" OPTIONS HANDLE
    "<method name='BindShortcuts'><arg type='o'/><arg type='a(sa{sv})'/><arg type='s'/>"
    OPTIONS HANDLE "</interface></node>";

static GMainLoop *loop;
static unsigned stage, keys;
static gboolean deny, shortcut, cancel, login, selected;

static GVariant *version(GDBusConnection *conn, const char *sender, const char *path,
    const char *iface, const char *property, GError **error, gpointer data) {
    return g_variant_new_uint32(selected ? 2 : 1);
}

static void handle(GDBusConnection *bus, const char *sender, const char *path,
                   const char *iface, const char *method, GVariant *args,
                   GDBusMethodInvocation *inv, gpointer data) {
    if (g_str_equal(method, "NotifyKeyboardKeysym")) {
        int symbol;
        unsigned state;
        g_assert((!deny || (login && cancel)) && stage == 3 && keys < (selected ? 18 : login ? 28 : 14));
        g_variant_get_child(args, 2, "i", &symbol);
        g_variant_get_child(args, 3, "u", &state);
        unsigned index = keys / 2;
        const int symbols[] = { 0xff09, 'T', 0xe9, 's', 't', 0x101f511, 0xff09, 0x1005408, 0x101f642 };
        int expected = selected ? symbols[index] : index == 7 ? 0xff09 : "keerust sample"[index];
        g_assert_cmpint(symbol, ==, expected);
        g_assert_cmpuint(state, ==, 1 - keys % 2);
        keys++;
        if (cancel && keys == 16)
            g_assert(g_dbus_connection_emit_signal(bus, sender, ROOT "/session/test",
                "org.freedesktop.portal.Session", "Closed", g_variant_new("(a{sv})", NULL), NULL));
        g_dbus_method_invocation_return_value(inv, NULL);
        return;
    }
    const char *order[] = {"CreateSession", "SelectDevices", "Start"};
    if (shortcut) order[1]="BindShortcuts";
    g_assert(stage < 3);
    g_assert_cmpstr(method, ==, order[stage]);
    g_autoptr(GVariant) opts = g_variant_get_child_value(args, shortcut && stage ? 3 : stage);
    const char *token;
    g_assert(g_variant_lookup(opts, "handle_token", "&s", &token));
    g_autofree char *id = g_strdup(sender + 1);
    g_autofree char *request = g_strdup_printf(ROOT "/request/%s/%s", g_strdelimit(id, ".", '_'), token);
    GVariantBuilder results;
    g_variant_builder_init(&results, G_VARIANT_TYPE_VARDICT);
    if (stage == 0)
        g_variant_builder_add(&results, "{sv}", "session_handle", g_variant_new_string(ROOT "/session/test"));
    if (shortcut && stage == 1) {
        g_autoptr(GVariant) bindings = g_variant_get_child_value(args, 1);
        const char *id, *trigger;
        g_autoptr(GVariant) opts = NULL;
        g_variant_get_child(bindings, 0, "(&s@a{sv})", &id, &opts);
        g_assert_cmpstr(id, ==, "autotype-test");
        g_assert(g_variant_lookup(opts, "preferred_trigger", "&s", &trigger));
        g_assert_cmpstr(trigger, ==, "CTRL+ALT+a");
        if (deny && !cancel)
            g_variant_builder_add(&results, "{sv}", "shortcuts", g_variant_new_array(G_VARIANT_TYPE("(sa{sv})"), NULL, 0));
        else
            g_variant_builder_add(&results, "{sv}", "shortcuts", bindings);
    } else if (stage == 1) {
        guint types, mode;
        const char *old;
        g_assert(g_variant_lookup(opts, "persist_mode", "u", &mode) == selected);
        if (selected) {
            g_assert_cmpuint(mode, ==, 2);
            g_assert(g_variant_lookup(opts, "restore_token", "&s", &old));
            g_assert_cmpstr(old, ==, "previous");
        }
        g_assert(g_variant_lookup(opts, "types", "u", &types) && types == 1);
    }
    if (selected && stage == 2)
        g_variant_builder_add(&results, "{sv}", "restore_token", g_variant_new_string("renewed"));
    if (stage == 2)
        g_variant_builder_add(&results, "{sv}", "devices", g_variant_new_uint32(deny && !cancel ? 0 : 1));
    stage++;
    g_dbus_method_invocation_return_value(inv, g_variant_new("(o)", request));
    g_assert(g_dbus_connection_emit_signal(bus, sender, request, "org.freedesktop.portal.Request",
        "Response", g_variant_new("(ua{sv})", 0, &results), NULL));
    if (shortcut && stage == 2 && (!deny || cancel)) {
        g_assert(g_dbus_connection_emit_signal(bus, sender, ROOT, GLOBAL, "Activated",
            g_variant_new("(osta{sv})", ROOT "/session/test", cancel ? "other" : "autotype-test",
                          (guint64)1, NULL), NULL));
        if (cancel)
            g_assert(g_dbus_connection_emit_signal(bus, sender, ROOT "/session/test",
                "org.freedesktop.portal.Session", "Closed", g_variant_new("(a{sv})", NULL), NULL));
    }
}

static void exited(GObject *child, GAsyncResult *result, gpointer data) {
    g_assert(g_subprocess_wait_finish(G_SUBPROCESS(child), result, NULL));
    g_assert(g_subprocess_get_successful(G_SUBPROCESS(child)) == !deny);
    g_assert_cmpuint(stage, ==, shortcut ? 2 : 3);
    g_assert_cmpuint(keys, ==, login ? (cancel ? 16 : selected ? 18 : 28) : (deny || shortcut ? 0 : 14));
    g_main_loop_quit(loop);
}

int main(int argc, char **argv) {
    g_assert(argc == 3);
    selected = g_str_equal(argv[2], "login-selected");
    login = g_str_has_prefix(argv[2], "login");
    shortcut = g_str_has_prefix(argv[2], "shortcut");
    cancel = g_str_has_suffix(argv[2], "cancel");
    deny = cancel || g_str_has_suffix(argv[2], "deny");
    g_autofree char *dir = g_dir_make_tmp("kr-portal-XXXXXX",NULL);
    g_assert(dir);
    g_setenv("XDG_CONFIG_HOME",dir,TRUE);
    g_autofree char *sub = g_build_filename(dir,"keerust",NULL);
    g_autofree char *file = g_build_filename(sub,"keyboard-restore",NULL);
    if (selected) {
        g_assert(g_mkdir(sub,0700)==0);
        g_assert(g_file_set_contents(file,"previous",-1,NULL));
    }
    GTestDBus *server = g_test_dbus_new(G_TEST_DBUS_NONE);
    g_test_dbus_up(server);
    g_setenv("WAYLAND_DISPLAY", "test-only", TRUE);
    GDBusConnection *bus = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL);
    GDBusNodeInfo *info = g_dbus_node_info_new_for_xml(xml, NULL);
    const GDBusInterfaceVTable table = {.method_call = handle, .get_property = version};
    g_assert(g_dbus_connection_register_object(bus, ROOT, info->interfaces[shortcut], &table, NULL, NULL, NULL));
    g_assert(g_dbus_connection_call_sync(bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
        "org.freedesktop.DBus", "RequestName", g_variant_new("(su)", "org.freedesktop.portal.Desktop", 0),
        NULL, G_DBUS_CALL_FLAGS_NONE, 2000, NULL, NULL));
    loop = g_main_loop_new(NULL, FALSE);
    GSubprocess *child;
    if (selected) {
        child = g_subprocess_new(G_SUBPROCESS_FLAGS_STDIN_PIPE,NULL,argv[1],"--desktop","database","type-login","tests/data/Login.rqdbx","1",NULL);
        const char input[] = "1\0masterpw\0\0\0";
        GOutputStream *pipe = g_subprocess_get_stdin_pipe(child);
        g_assert(g_output_stream_write_all(pipe,input,sizeof(input)-1,NULL,NULL,NULL));
        g_assert(g_output_stream_close(pipe,NULL,NULL));
    } else child = g_subprocess_new(G_SUBPROCESS_FLAGS_NONE, NULL, argv[1], "--desktop", shortcut ? "shortcut" : login ? "login" : "portal", NULL);
    g_assert(child);
    g_subprocess_wait_async(child, NULL, exited, NULL);
    g_main_loop_run(loop);
    g_object_unref(child);
    g_object_unref(bus);
    g_test_dbus_down(server);
    g_object_unref(server);
    if (selected) {
        g_autofree char *fresh = NULL;
        g_assert(g_file_get_contents(file,&fresh,NULL,NULL));
        g_assert_cmpstr(fresh, ==, "renewed");
        GStatBuf st;
        g_assert(g_stat(file,&st)==0 && (st.st_mode & 077)==0);
        g_unlink(file);
        g_rmdir(sub);
    }
    g_rmdir(dir);
}
