#include <gio/gio.h>

#define NAME "org.gnome.Shell.Extensions"
static const char xml[] =
    "<node><interface name='" NAME "'><method name='GetExtensionInfo'>"
    "<arg type='s'/><arg type='a{sv}' direction='out'/></method></interface></node>";
static GMainLoop *loop;
static unsigned calls;
int kr_indicator(void);

static void handle(GDBusConnection *bus, const char *sender, const char *path,
                   const char *iface, const char *method, GVariant *args,
                   GDBusMethodInvocation *inv, gpointer data) {
    const char *uuid;
    g_variant_get(args, "(&s)", &uuid);
    g_assert_cmpstr(uuid, ==, "clipboard-indicator@tudmotu.com");
    GVariantBuilder results;
    g_variant_builder_init(&results, G_VARIANT_TYPE_VARDICT);
    if (calls)
        g_variant_builder_add(&results, "{sv}", "state", calls == 2 ? g_variant_new_uint32(2) : g_variant_new_double(calls == 3 ? 42 : calls));
    calls++;
    g_dbus_method_invocation_return_value(inv, g_variant_new("(a{sv})", &results));
}

static void exited(GObject *child, GAsyncResult *result, gpointer data) {
    g_assert(g_subprocess_wait_finish(G_SUBPROCESS(child), result, NULL));
    g_assert(g_subprocess_get_successful(G_SUBPROCESS(child)));
    g_assert_cmpuint(calls, ==, 4);
    g_main_loop_quit(loop);
}

int main(int argc, char **argv) {
    if (argc == 2) {
        g_assert_cmpint(kr_indicator(), ==, 0);
        g_assert_cmpint(kr_indicator(), ==, 1);
        g_assert_cmpint(kr_indicator(), ==, 2);
        g_assert_cmpint(kr_indicator(), ==, -1);
        return 0;
    }
    g_autoptr(GTestDBus) server = g_test_dbus_new(G_TEST_DBUS_NONE);
    g_test_dbus_up(server);
    GDBusConnection *bus = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL);
    g_autoptr(GDBusNodeInfo) info = g_dbus_node_info_new_for_xml(xml, NULL);
    const GDBusInterfaceVTable table = {.method_call = handle};
    g_assert(g_dbus_connection_register_object(bus, "/org/gnome/Shell/Extensions",
        info->interfaces[0], &table, NULL, NULL, NULL));
    g_autoptr(GVariant) name = g_dbus_connection_call_sync(bus, "org.freedesktop.DBus",
        "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
        g_variant_new("(su)", NAME, 0), NULL, G_DBUS_CALL_FLAGS_NONE, 2000, NULL, NULL);
    g_assert(name);
    loop = g_main_loop_new(NULL, FALSE);
    g_autoptr(GSubprocess) child = g_subprocess_new(G_SUBPROCESS_FLAGS_NONE, NULL, argv[0], "query", NULL);
    g_subprocess_wait_async(child, NULL, exited, NULL);
    g_main_loop_run(loop);
    g_main_loop_unref(loop);
    g_object_unref(bus);
    g_test_dbus_down(server);
}
