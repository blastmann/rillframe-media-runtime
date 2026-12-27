/* Same-run representative dynamic libmpv replacement smoke; no user media. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <mpv/client.h>

#define MARKER "rillframe-relink-smoke-v1"
#define BIND(fn) __typeof__(&fn) p_##fn=(__typeof__(&fn))GetProcAddress(dll,#fn); if (!p_##fn) return 10

int main(int argc,char **argv) {
    if (argc != 2 || (strcmp(argv[1],"0") && strcmp(argv[1],"1"))) return 2;
    int expected=atoi(argv[1]);
    HMODULE dll=LoadLibraryA(".\\libmpv-2.dll");
    if (!dll) return 3;
    char actual[MAX_PATH], wanted[MAX_PATH];
    DWORD an=GetModuleFileNameA(dll,actual,sizeof(actual)),wn=GetFullPathNameA(".\\libmpv-2.dll",sizeof(wanted),wanted,NULL);
    if (!an || an>=sizeof(actual) || !wn || wn>=sizeof(wanted) || _stricmp(actual,wanted)) return 4;
    BIND(mpv_client_api_version); BIND(mpv_create); BIND(mpv_initialize);
    BIND(mpv_set_option_string); BIND(mpv_get_property_string); BIND(mpv_get_property);
    BIND(mpv_free); BIND(mpv_command); BIND(mpv_wait_event); BIND(mpv_terminate_destroy);
    unsigned long api=p_mpv_client_api_version();
    mpv_handle *ctx=p_mpv_create();
    if (!ctx) return 11;
    const char *options[][2]={{"config","no"},{"vo","null"},{"ao","null"},{"terminal","no"},{"idle","yes"},{"keep-open","no"}};
    for (size_t i=0;i<sizeof(options)/sizeof(options[0]);i++)
        if (p_mpv_set_option_string(ctx,options[i][0],options[i][1])<0) return 12;
    if (p_mpv_initialize(ctx)<0) return 13;
    char *ver=p_mpv_get_property_string(ctx,"ffmpeg-version");
    if (!ver) return 14;
    int marker=strstr(ver,MARKER)!=NULL; p_mpv_free(ver);
    if (marker!=expected) return 15;
    const char *cmd[]={"loadfile","synthetic.wav","replace",NULL};
    if (p_mpv_command(ctx,cmd)<0) return 16;
    int loaded=0,decoded=0,eof=0;
    ULONGLONG deadline=GetTickCount64()+30000;
    while (GetTickCount64()<deadline && !eof) {
        mpv_event *ev=p_mpv_wait_event(ctx,.05);
        if (ev->event_id==MPV_EVENT_FILE_LOADED) loaded=1;
        double pts=0;
        if (loaded && p_mpv_get_property(ctx,"audio-pts",MPV_FORMAT_DOUBLE,&pts)>=0 && pts>0.01) {
            char *codec=p_mpv_get_property_string(ctx,"audio-codec-name");
            if (codec && !strcmp(codec,"pcm_s16le")) decoded=1;
            if (codec) p_mpv_free(codec);
        }
        if (ev->event_id==MPV_EVENT_END_FILE) {
            mpv_event_end_file *end=ev->data;
            if (!end || end->reason!=MPV_END_FILE_REASON_EOF) return 17;
            eof=1;
        }
    }
    p_mpv_terminate_destroy(ctx); FreeLibrary(dll);
    if (!(loaded && decoded && eof)) return 18;
    printf("api=%lu marker=%d decode=%d eof=%d\n",api,marker,decoded,eof);
    return 0;
}
