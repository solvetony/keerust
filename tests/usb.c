#include <gio/gio.h>
#include <libusb-1.0/libusb.h>
static int active, attaches, detaches;
static int mock_active(libusb_device_handle *key G_GNUC_UNUSED, int i) {
    g_assert_cmpint(i, ==, 0);
    return active;
}
static int mock_detach(libusb_device_handle *key, int i) {
    ++detaches;
    return mock_active(key, i) == 1 ? 0 : -1;
}
static int mock_attach(libusb_device_handle *key, int i) {
    ++attaches;
    g_assert_cmpint(mock_active(key, i), ==, 1);
    return 0;
}
#define libusb_kernel_driver_active mock_active
#define libusb_detach_kernel_driver mock_detach
#define libusb_attach_kernel_driver mock_attach
#include "../src/desktop/usb.c"

static GMainLoop *loop;
static int stage;
enum { GRANT, DENY, OPEN_DENIED };
static int scenario;
static const char xml[] =
    "<node><interface name='" USB "'>"
    "<method name='EnumerateDevices'><arg type='a{sv}'/><arg type='a(sa{sv})' direction='out'/></method>"
    "<method name='AcquireDevices'><arg type='s'/><arg type='a(sa{sv})'/><arg type='a{sv}'/>"
    "<arg type='o' direction='out'/></method>"
    "<method name='FinishAcquireDevices'><arg type='o'/><arg type='a{sv}'/>"
    "<arg type='a(sa{sv})' direction='out'/><arg type='b' direction='out'/></method>"
    "<method name='ReleaseDevices'><arg type='as'/><arg type='a{sv}'/></method>"
    "</interface></node>";

static void handle(GDBusConnection *bus, const char *sender, const char *path G_GNUC_UNUSED,
                   const char *iface G_GNUC_UNUSED, const char *method, GVariant *args,
                   GDBusMethodInvocation *inv, gpointer data G_GNUC_UNUSED) {
    ++stage;
    if (stage==1) {
        g_assert_cmpstr(method,==,"EnumerateDevices");
        g_dbus_method_invocation_return_value(inv,g_variant_new_parsed("([('mock', @a{sv} {})],)"));
    } else if (stage==2) {
        g_assert_cmpstr(method,==,"AcquireDevices");
        const char *parent;
        g_variant_get_child(args,0,"&s",&parent);
        g_assert_cmpstr(parent,==,"wayland:fixture");
        g_autoptr(GVariant) opts=g_variant_get_child_value(args,2);
        const char *token;
        g_assert(g_variant_lookup(opts,"handle_token","&s",&token));
        g_autofree char *name=g_strdup(sender+1);
        g_strdelimit(name,".",'_');
        g_autofree char *req=g_strdup_printf(ROOT "/request/%s/%s",name,token);
        g_dbus_method_invocation_return_value(inv,g_variant_new("(o)",req));
        g_assert(g_dbus_connection_emit_signal(bus,sender,req,"org.freedesktop.portal.Request",
            "Response",g_variant_new("(ua{sv})",(guint)(scenario==DENY),NULL),NULL));
    } else if (stage==3) {
        g_assert_cmpstr(method,==,"FinishAcquireDevices");
        if (scenario==OPEN_DENIED) {
            g_dbus_method_invocation_return_value(inv,g_variant_new_parsed(
                "([('mock', {'success': <false>, 'error': <'Permission denied'>})], true)"));
            return;
        }
        g_autoptr(GUnixFDList) fds=g_unix_fd_list_new();
        g_assert_cmpint(g_unix_fd_list_append(fds,STDOUT_FILENO,NULL),==,0);
        g_dbus_method_invocation_return_value_with_unix_fd_list(inv,g_variant_new_parsed(
            "([('mock', {'success': <true>, 'fd': <handle 0>})], true)"),fds);
    } else {
        g_assert_cmpstr(method,==,"ReleaseDevices");
        g_dbus_method_invocation_return_value(inv,NULL);
    }
}

static void done(GObject *child,GAsyncResult *res,gpointer data G_GNUC_UNUSED){
    g_assert(g_subprocess_wait_check_finish(G_SUBPROCESS(child),res,NULL));
    g_assert_cmpint(stage,==,scenario==GRANT?4:scenario==DENY?2:3);
    g_main_loop_quit(loop);
}

static int removals;
static void removed(void) { ++removals; }
static int changes;
static void event(void) { ++changes; }

int main(int argc,char **argv){
    monitor_path = g_strdup("/watch");
    device_added = event;
    device_removed = removed;
    g_autoptr(GVariant) events = g_variant_ref_sink(g_variant_new_parsed(
        "(objectpath '/watch', [('add','id',@a{sv} {}), ('change','id',@a{sv} {}), ('add','other',@a{sv} {}), ('remove','other',@a{sv} {}), ('remove','id',@a{sv} {})])"));
    devices_changed(NULL,NULL,NULL,NULL,NULL,events,NULL);
    g_assert_cmpint(changes,==,1);
    g_assert_cmpint(removals,==,1);
    g_assert_null(monitored_id);
    int channel[2], usb_pipe[2];
    g_assert(pipe(channel)==0 && pipe(usb_pipe)==0);
    Usb live = {.fd=usb_pipe[0]};
    g_assert(write(channel[1],"x",1)==1);
    g_assert(kr_usb_wait(&live,channel[0]));
    close(usb_pipe[1]);
    g_assert(!kr_usb_wait(&live,channel[0]));
    close(usb_pipe[0]);close(channel[0]);close(channel[1]);
    g_clear_pointer(&monitor_path,g_free);
    Usb device = {0};
    active = -1;
    g_assert(!kr_usb_begin(&device));
    active = 0;
    g_assert(kr_usb_begin(&device));
    kr_usb_end(&device);
    active = 1;
    g_assert(kr_usb_begin(&device));
    g_assert(device.detached);
    kr_usb_end(&device);
    kr_usb_end(&device);
    g_assert(!device.detached && attaches == 1 && detaches == 1);
    if(argc==2){
        g_setenv("KEERUST_USB_PARENT","wayland:fixture",TRUE);
        Usb *usb=g_new0(Usb,1);
        usb->bus=g_bus_get_sync(G_BUS_TYPE_SESSION,NULL,NULL);
        usb->fd=acquire(usb);
        g_assert((usb->fd<0)==!g_str_equal(argv[1],"grant"));
        kr_usb_close(usb);
        return 0;
    }
    g_autoptr(GTestDBus) test=g_test_dbus_new(G_TEST_DBUS_NONE);
    g_test_dbus_up(test);
    g_autoptr(GDBusConnection) bus=g_bus_get_sync(G_BUS_TYPE_SESSION,NULL,NULL);
    g_autoptr(GDBusNodeInfo) node=g_dbus_node_info_new_for_xml(xml,NULL);
    const GDBusInterfaceVTable table={.method_call=handle};
    g_assert(g_dbus_connection_register_object(bus,ROOT,node->interfaces[0],&table,NULL,NULL,NULL));
    g_autoptr(GVariant) name=g_dbus_connection_call_sync(bus,"org.freedesktop.DBus","/org/freedesktop/DBus",
        "org.freedesktop.DBus","RequestName",g_variant_new("(su)",BUS,0),NULL,G_DBUS_CALL_FLAGS_NONE,2000,NULL,NULL);
    g_assert(name);
    loop=g_main_loop_new(NULL,FALSE);
    const char *modes[] = {"grant", "deny", "open-denied"};
    for(scenario=GRANT;scenario<=OPEN_DENIED;scenario++){
        stage=0;
        g_autoptr(GSubprocess) child=g_subprocess_new(G_SUBPROCESS_FLAGS_NONE,NULL,argv[0],modes[scenario],NULL);
        g_subprocess_wait_check_async(child,NULL,done,NULL);
        g_main_loop_run(loop);
    }
    g_main_loop_unref(loop);
    g_clear_object(&bus);
    g_test_dbus_down(test);
}
