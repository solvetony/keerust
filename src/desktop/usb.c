#include <gio/gio.h>
#include <libusb-1.0/libusb.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>

#define BUS "org.freedesktop.portal.Desktop"
#define ROOT "/org/freedesktop/portal/desktop"
#define USB "org.freedesktop.portal.Usb"

typedef struct {
    GDBusConnection *bus;
    char *id;
    libusb_context *ctx;
    libusb_device_handle *key;
    gboolean detached;
    int fd;
} Usb;

static void response(GDBusConnection *bus G_GNUC_UNUSED, const char *sender G_GNUC_UNUSED,
                     const char *path G_GNUC_UNUSED, const char *iface G_GNUC_UNUSED,
                     const char *signal G_GNUC_UNUSED, GVariant *args, gpointer data) {
    if (g_variant_is_of_type(args, G_VARIANT_TYPE("(ua{sv})")))
        g_variant_get_child(args, 0, "u", (guint *)data);
}

static gboolean timeout(gpointer data) {
    *(guint *)data = 2;
    return G_SOURCE_REMOVE;
}

static int acquire(Usb *usb) {
    const char *parent = g_getenv("KEERUST_USB_PARENT");
    g_autoptr(GError) error = NULL;
    g_autoptr(GVariant) devices = g_dbus_connection_call_sync(usb->bus, BUS, ROOT, USB,
        "EnumerateDevices", g_variant_new("(a{sv})", NULL), G_VARIANT_TYPE("(a(sa{sv}))"),
        G_DBUS_CALL_FLAGS_NONE, 5000, NULL, &error);
    if (!devices) {
        g_printerr("YubiKey USB enumeration failed: %s\n", error->message);
        return -1;
    }
    g_autoptr(GVariant) list = g_variant_get_child_value(devices, 0);
    if (!g_variant_n_children(list)) {
        g_printerr("No supported YubiKey visible to the USB portal; check that the key is connected and its USB OTP interface is enabled.\n");
        return -1;
    }
    g_variant_get_child(list, 0, "(s@a{sv})", &usb->id, NULL);
    g_autofree char *sender = g_strdup(g_dbus_connection_get_unique_name(usb->bus) + 1);
    g_strdelimit(sender, ".", '_');
    g_autofree char *token = g_strdup_printf("krusb%u", g_random_int());
    g_autofree char *path = g_strdup_printf(ROOT "/request/%s/%s", sender, token);
    guint result = G_MAXUINT;
    guint sub = g_dbus_connection_signal_subscribe(usb->bus, BUS, "org.freedesktop.portal.Request",
        "Response", path, NULL, G_DBUS_SIGNAL_FLAGS_NONE, response, &result, NULL);
    GVariantBuilder request, options, devices_arg;
    g_variant_builder_init(&request, G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&request, "{sv}", "writable", g_variant_new_boolean(TRUE));
    g_variant_builder_init(&devices_arg, G_VARIANT_TYPE("a(sa{sv})"));
    g_variant_builder_add(&devices_arg, "(sa{sv})", usb->id, &request);
    g_variant_builder_init(&options, G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&options, "{sv}", "handle_token", g_variant_new_string(token));
    g_autoptr(GVariant) ack = g_dbus_connection_call_sync(usb->bus, BUS, ROOT, USB,
        "AcquireDevices", g_variant_new("(sa(sa{sv})a{sv})", parent ? parent : "", &devices_arg, &options),
        G_VARIANT_TYPE("(o)"), G_DBUS_CALL_FLAGS_NONE, 5000, NULL, &error);
    const char *handle = NULL;
    if (ack) g_variant_get(ack, "(&o)", &handle);
    if (!g_strcmp0(handle, path)) {
        guint timer = g_timeout_add_seconds(60, timeout, &result);
        while (result == G_MAXUINT) g_main_context_iteration(NULL, TRUE);
        if (g_main_context_find_source_by_id(NULL, timer)) g_source_remove(timer);
    }
    g_dbus_connection_signal_unsubscribe(usb->bus, sub);
    if (result != 0) {
        g_printerr("YubiKey USB approval failed: %s\n", error ? error->message :
            result == 1 ? "cancelled or denied" : "portal request failed or timed out");
        return -1;
    }
    g_autoptr(GUnixFDList) fds = NULL;
    g_autoptr(GVariant) answer = g_dbus_connection_call_with_unix_fd_list_sync(usb->bus, BUS,
        ROOT, USB, "FinishAcquireDevices", g_variant_new("(oa{sv})", handle, NULL),
        G_VARIANT_TYPE("(a(sa{sv})b)"), G_DBUS_CALL_FLAGS_NONE, 5000, NULL, &fds, NULL, &error);
    if (!answer) {
        g_printerr("YubiKey USB open failed after approval: %s\n", error->message);
        return -1;
    }
    gboolean done, ok;
    int index;
    g_autoptr(GVariant) results = NULL;
    g_variant_get(answer, "(@a(sa{sv})b)", &results, &done);
    if (!done || g_variant_n_children(results) != 1) return -1;
    const char *id;
    g_autoptr(GVariant) props = NULL;
    g_variant_get_child(results, 0, "(&s@a{sv})", &id, &props);
    if (g_strcmp0(id, usb->id) || !g_variant_lookup(props,"success","b",&ok)) return -1;
    if (!ok) {
        const char *reason = "unknown error";
        g_variant_lookup(props, "error", "&s", &reason);
        g_printerr("YubiKey USB open failed after approval: %s\n", reason);
        return -1;
    }
    if (!fds || !g_variant_lookup(props,"fd","h",&index) || index < 0 || index >= g_unix_fd_list_get_length(fds)) return -1;
    return g_unix_fd_list_get(fds, index, NULL);
}

// libykpers releases interface 0 after each packet. Keep HID off it until the reply.
int kr_usb_begin(Usb *usb) {
    if (usb->detached) return 1;
    int active = libusb_kernel_driver_active(usb->key, 0);
    if (active == 0) return 1;
    if (active != 1 || libusb_detach_kernel_driver(usb->key, 0) != 0) return 0;
    usb->detached = TRUE;
    return 1;
}

void kr_usb_end(Usb *usb) {
    if (usb->detached && libusb_attach_kernel_driver(usb->key, 0) == 0)
        usb->detached = FALSE;
}

void kr_usb_close(Usb *usb) {
    kr_usb_end(usb);
    if (usb->key) libusb_close(usb->key);
    if (usb->ctx) libusb_exit(usb->ctx);
    if (usb->fd >= 0) {
        close(usb->fd);
        const char *ids[] = {usb->id, NULL};
        g_autoptr(GVariant) release = g_dbus_connection_call_sync(usb->bus, BUS, ROOT, USB,
            "ReleaseDevices", g_variant_new("(^asa{sv})", ids, NULL), NULL,
            G_DBUS_CALL_FLAGS_NONE, 5000, NULL, NULL);
    }
    g_clear_object(&usb->bus);
    g_free(usb->id);
    g_free(usb);
}

void *kr_usb_open(Usb **owner) {
    Usb *usb = g_new0(Usb, 1);
    g_autoptr(GError) error = NULL;
    usb->bus = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, &error);
    if (!usb->bus) g_printerr("YubiKey USB portal needs a desktop session bus: %s\n", error->message);
    usb->fd = usb->bus ? acquire(usb) : -1;
    const struct libusb_init_option opt = {.option = LIBUSB_OPTION_NO_DEVICE_DISCOVERY};
    struct libusb_device_descriptor desc;
    if (usb->fd < 0) goto fail;
    int status = libusb_init_context(&usb->ctx, &opt, 1);
    if (!status) status = libusb_wrap_sys_device(usb->ctx, usb->fd, &usb->key);
    if (!status) status = libusb_get_device_descriptor(libusb_get_device(usb->key), &desc);
    if (status) {
        g_printerr("YubiKey USB descriptor could not be used: %s\n", libusb_error_name(status));
        goto fail;
    }
    if (desc.idVendor != 0x1050) {
        g_printerr("USB portal returned a device that is not a Yubico key. Disconnect other USB security keys and retry.\n");
        goto fail;
    }
    *owner = usb;
    return usb->key;
fail:
    kr_usb_close(usb);
    return NULL;
}

// Driver rebinding can change portal visibility while the usbfs handle remains valid.
int kr_usb_wait(Usb *usb, int channel) {
    struct pollfd fds[] = {{.fd = channel, .events = POLLIN}, {.fd = usb->fd}};
    int count;
    do {
        count = poll(fds, 2, -1);
    } while (count < 0 && errno == EINTR);
    return count > 0 && !fds[1].revents && (fds[0].revents & POLLIN);
}

static GDBusConnection *monitor;
static char *monitor_path, *monitored_id;
static guint events_id;
static void (*device_added)(void);
static void (*device_removed)(void);

static void devices_changed(GDBusConnection *bus G_GNUC_UNUSED, const char *sender G_GNUC_UNUSED,
    const char *path G_GNUC_UNUSED, const char *iface G_GNUC_UNUSED,
    const char *signal G_GNUC_UNUSED, GVariant *args, gpointer data G_GNUC_UNUSED) {
    if (!monitor_path || !g_variant_is_of_type(args, G_VARIANT_TYPE("(oa(ssa{sv}))"))) return;
    const char *handle, *action, *id;
    g_variant_get_child(args, 0, "&o", &handle);
    if (!g_str_equal(handle, monitor_path)) return;
    g_autoptr(GVariant) events = g_variant_get_child_value(args, 1);
    for (gsize i = 0; i < g_variant_n_children(events); i++) {
        g_autoptr(GVariant) event = g_variant_get_child_value(events, i);
        g_variant_get_child(event, 0, "&s", &action);
        g_variant_get_child(event, 1, "&s", &id);
        if (g_str_equal(action, "add") && !monitored_id) {
            monitored_id = g_strdup(id);
            device_added();
        } else if (g_str_equal(action, "remove") && !g_strcmp0(id, monitored_id)) {
            g_clear_pointer(&monitored_id, g_free);
            if (device_removed) device_removed();
        }
    }
}

void kr_usb_stop(void) {
    if (!monitor) return;
    if (events_id) g_dbus_connection_signal_unsubscribe(monitor, events_id);
    if (monitor_path)
        g_dbus_connection_call(monitor, BUS, monitor_path, "org.freedesktop.portal.Session",
            "Close", NULL, NULL, G_DBUS_CALL_FLAGS_NONE, 1000, NULL, NULL, NULL);
    g_clear_pointer(&monitor_path, g_free);
    g_clear_pointer(&monitored_id, g_free);
    g_clear_object(&monitor);
    events_id = 0;
}

int kr_usb_monitor(void (*added)(void), void (*removed)(void)) {
    device_removed = removed;
    if (monitor) return 1;
    monitor = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL);
    if (!monitor) return 0;
    device_added = added;
    events_id = g_dbus_connection_signal_subscribe(monitor, BUS, USB, "DeviceEvents",
        ROOT, NULL, G_DBUS_SIGNAL_FLAGS_NONE, devices_changed, NULL, NULL);
    g_autofree char *token = g_strdup_printf("krwatch%u", g_random_int());
    GVariantBuilder options;
    g_variant_builder_init(&options, G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&options, "{sv}", "session_handle_token", g_variant_new_string(token));
    g_autoptr(GVariant) result = g_dbus_connection_call_sync(monitor, BUS, ROOT, USB,
        "CreateSession", g_variant_new("(a{sv})", &options), G_VARIANT_TYPE("(o)"),
        G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
    if (!result) {
        kr_usb_stop();
        return 0;
    }
    g_variant_get(result, "(o)", &monitor_path);
    g_autoptr(GVariant) devices = g_dbus_connection_call_sync(monitor, BUS, ROOT, USB,
        "EnumerateDevices", g_variant_new("(a{sv})", NULL), G_VARIANT_TYPE("(a(sa{sv}))"),
        G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
    if (devices) {
        g_autoptr(GVariant) list = g_variant_get_child_value(devices, 0);
        if (g_variant_n_children(list)) {
            g_autoptr(GVariant) first = g_variant_get_child_value(list, 0);
            g_variant_get_child(first, 0, "s", &monitored_id);
            added();
        }
    }
    return 1;
}
