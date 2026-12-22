#include <gio/gio.h>
#include <unistd.h>
#include <glib/gstdio.h>
#include <string.h>
#define ROOT "/org/freedesktop/portal/desktop"
#define SESSION ROOT "/session/test"
#define REMOTE "org.freedesktop.portal.RemoteDesktop"
#define CLIP "org.freedesktop.portal.Clipboard"
#define A "<arg type='a{sv}'/>"
#define O "<arg type='o'/>"
#define H "<arg type='o' direction='out'/></method>"
#define U "<arg type='u'/>"
#define S "<arg type='s'/>"
static const char xml[]="<node><interface name='" REMOTE "'>"
"<property name='version' type='u' access='read'/>"
"<method name='NotifyKeyboardKeysym'>" O A "<arg type='i'/>" U "</method>"
"<method name='SelectDevices'>" O A H
"<method name='CreateSession'>" A H "<method name='Start'>" O S A H "</interface>"
"<interface name='" CLIP "'><method name='RequestClipboard'>" O A "</method>"
"<method name='SetSelection'>" O A "</method>"
"<method name='SelectionWrite'>" O U "<arg type='h' direction='out'/></method>"
"<method name='SelectionWriteDone'>" O U "<arg type='b'/></method></interface></node>";
static int reader;
static gboolean expiry, cleared, shared, extra;
static guint keys;
static guint transfers, starts;
static GOutputStream *input_pipe;
static gboolean disconnect_worker(gpointer unused){
    g_assert(g_output_stream_close(input_pipe,NULL,NULL));
    return G_SOURCE_REMOVE;
}
static gboolean next_field(gpointer unused){
    if(shared)g_assert(g_output_stream_write_all(input_pipe,"K\011\377\0\0C",6,NULL,NULL,NULL));
    const char value[]="\036\0\0\0\006\0\0\0second";
    g_assert(g_output_stream_write_all(input_pipe,value,sizeof(value)-1,NULL,NULL,NULL));
    return G_SOURCE_REMOVE;
}
static GMainLoop *loop;
static GVariant *version(GDBusConnection *conn,const char *sender,const char *path,
 const char *iface,const char *property,GError **error,gpointer data){
 return g_variant_new_uint32(expiry ? 1 : 2);
}
static void handle(GDBusConnection *bus, const char *sender, const char *path, const char *iface,
 const char *method,GVariant *args,GDBusMethodInvocation *inv,gpointer data){
 if(g_str_equal(iface,REMOTE)){
    if(g_str_equal(method,"NotifyKeyboardKeysym")){
        guint state;gint symbol;
        g_variant_get_child(args,2,"i",&symbol);
        g_variant_get_child(args,3,"u",&state);
        g_assert(shared && symbol==0xff09 && state==1-keys);
        keys++;
        g_dbus_method_invocation_return_value(inv,NULL);
        return;
    }
    gboolean start=g_str_equal(method,"Start");
    if(start)g_assert_cmpuint(++starts,==,1);
    g_autoptr(GVariant) opts=g_variant_get_child_value(args,start?2:g_str_equal(method,"SelectDevices")?1:0);
    if(g_str_equal(method,"SelectDevices")){
        guint types,mode;
        const char *saved;
        g_assert(g_variant_lookup(opts,"types","u",&types) && types==(guint)shared);
        g_assert(g_variant_lookup(opts,"persist_mode","u",&mode) && mode==2);
        g_assert(g_variant_lookup(opts,"restore_token","&s",&saved) && g_str_equal(saved,"previous"));
    }
    const char *token;
    g_assert(g_variant_lookup(opts,"handle_token","&s",&token));
    g_autofree char *id=g_strdup(sender+1);
    g_autofree char *request=g_strdup_printf(ROOT "/request/%s/%s",g_strdelimit(id,".",'_'),token);
    GVariantBuilder results;
    g_variant_builder_init(&results,G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&results,"{sv}","session_handle",g_variant_new_string(SESSION));
    g_variant_builder_add(&results,"{sv}","clipboard_enabled",g_variant_new_boolean(TRUE));
    if(shared && start)g_variant_builder_add(&results,"{sv}","devices",g_variant_new_uint32(extra?3:1));
    if(start)g_variant_builder_add(&results,"{sv}","restore_token",g_variant_new_string("renewed"));
    g_dbus_method_invocation_return_value(inv,g_variant_new("(o)",request));
    g_assert(g_dbus_connection_emit_signal(bus,sender,request,"org.freedesktop.portal.Request","Response",g_variant_new("(ua{sv})",0,&results),NULL));
    return;
 }
 if(g_str_equal(method,"SelectionWrite")){
    int p[2];g_assert(pipe(p)==0);
    reader=p[0];
    g_autoptr(GUnixFDList) list=g_unix_fd_list_new_from_array(&p[1],1);
    g_dbus_method_invocation_return_value_with_unix_fd_list(inv,g_variant_new("(h)",0),list);
    return;
 }
 g_dbus_method_invocation_return_value(inv,NULL);
 if(g_str_equal(method,"RequestClipboard"))return;
 if(g_str_equal(method,"SelectionWriteDone")){
    gboolean ok;
    g_variant_get_child(args,2,"b",&ok);g_assert(ok);
    char buf[16]={0};g_assert(read(reader,buf,15)==6);close(reader);
    g_assert_cmpstr(buf,==,transfers%2==0?"secret":transfers==1?"sample":"second");
    transfers++;
    if(transfers==2){
        if(!expiry)g_timeout_add(10,next_field,NULL);
        return;
    }
    if(transfers==4){
        if(!expiry){
            GVariantBuilder options;g_variant_builder_init(&options,G_VARIANT_TYPE_VARDICT);
            g_variant_builder_add(&options,"{sv}","session_is_owner",g_variant_new_boolean(FALSE));
            g_assert(g_dbus_connection_emit_signal(bus,sender,ROOT,CLIP,"SelectionOwnerChanged",g_variant_new("(oa{sv})",SESSION,&options),NULL));
        }
        g_timeout_add(100,disconnect_worker,NULL);
        return;
    }
 }else if(g_str_equal(method,"SetSelection")){
    g_autoptr(GVariant) opts=g_variant_get_child_value(args,1);
    g_autoptr(GVariant) types=g_variant_lookup_value(opts,"mime_types",G_VARIANT_TYPE("as"));
    g_assert(types);
    if(g_variant_n_children(types)==0){
        if(transfers==4)g_assert(expiry);
        if(transfers==2){
            cleared=TRUE;
            if(expiry)g_timeout_add(10,next_field,NULL);
        }
        return;
    }
 }
 g_assert(g_dbus_connection_emit_signal(bus,sender,ROOT,CLIP,"SelectionTransfer",g_variant_new("(osu)",SESSION,transfers%2?"text/plain":"x-kde-passwordManagerHint",transfers),NULL));
}
static void exited(GObject *child,GAsyncResult *result,gpointer data){
 g_assert(g_subprocess_wait_finish(G_SUBPROCESS(child),result,NULL));
 if(extra){
    g_assert(!g_subprocess_get_successful(G_SUBPROCESS(child)));
    g_assert(!transfers && !keys && starts==1);
    g_main_loop_quit(loop);
    return;
 }
 g_assert(g_subprocess_get_successful(G_SUBPROCESS(child)));
 g_assert_cmpuint(keys,==,shared?2:0);g_assert(cleared);g_assert_cmpuint(transfers,==,4);g_assert_cmpuint(starts,==,1);g_main_loop_quit(loop);
}
int main(int argc,char **argv){
 extra=argc==3 && g_str_equal(argv[2],"extra");
 shared=extra || (argc==3 && g_str_equal(argv[2],"shared"));
 g_autofree char *dir=g_dir_make_tmp("kr-clip-XXXXXX",NULL);
 g_setenv("XDG_CONFIG_HOME",dir,TRUE);
 g_autofree char *sub=g_build_filename(dir,"keerust",NULL);
 g_autofree char *file=g_build_filename(sub,shared?"desktop-restore":"clipboard-restore",NULL);
 g_assert(g_mkdir(sub,0700)==0);
 g_assert(g_file_set_contents(file,"previous",-1,NULL));
 g_autoptr(GTestDBus) server=g_test_dbus_new(G_TEST_DBUS_NONE);
 g_test_dbus_up(server);
 GDBusConnection *bus=g_bus_get_sync(G_BUS_TYPE_SESSION,NULL,NULL);
 g_autoptr(GDBusNodeInfo) info=g_dbus_node_info_new_for_xml(xml,NULL);
 const GDBusInterfaceVTable table={.method_call=handle,.get_property=version};
 for(int i=0;i<2;i++)g_assert(g_dbus_connection_register_object(bus,ROOT,info->interfaces[i],&table,NULL,NULL,NULL));
 g_autoptr(GVariant) name=g_dbus_connection_call_sync(bus,"org.freedesktop.DBus","/org/freedesktop/DBus","org.freedesktop.DBus","RequestName",g_variant_new("(su)","org.freedesktop.portal.Desktop",0),NULL,G_DBUS_CALL_FLAGS_NONE,2000,NULL,NULL);
 g_assert(name);loop=g_main_loop_new(NULL,FALSE);
 g_autoptr(GSubprocess) child=g_subprocess_new(G_SUBPROCESS_FLAGS_STDIN_PIPE|G_SUBPROCESS_FLAGS_STDOUT_SILENCE,NULL,argv[1],"--desktop",shared?"permissions":"clipboard",NULL);
 input_pipe=g_subprocess_get_stdin_pipe(child);
 expiry=argc==3 && !shared;
 if(shared)g_assert(g_output_stream_write_all(input_pipe,"C",1,NULL,NULL,NULL));
 char input[]="\036\0\0\0\006\0\0\0sample";
 if(expiry)input[0]=1;
 g_assert(g_output_stream_write_all(g_subprocess_get_stdin_pipe(child),input,sizeof(input)-1,NULL,NULL,NULL));
 g_subprocess_wait_async(child,NULL,exited,NULL);g_main_loop_run(loop);
 g_autofree char *saved=NULL;
 if(extra)g_assert(!g_file_test(file,G_FILE_TEST_EXISTS));
 else {
    g_assert(g_file_get_contents(file,&saved,NULL,NULL));
    g_assert_cmpstr(saved,==,expiry?"previous":"renewed");
    GStatBuf statbuf;
    g_assert(g_stat(file,&statbuf)==0);
    if(!expiry)g_assert_cmpuint(statbuf.st_mode & 0777,==,0600);
 }
 g_unlink(file);g_rmdir(sub);g_rmdir(dir);
 g_main_loop_unref(loop);g_object_unref(bus);g_test_dbus_down(server);
}
