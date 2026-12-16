#include "runtime-v1.h"
#include "lease.hpp"
#include "canvas.hpp"
#include "transport-v1.hpp"
#include "sealed-reader.hpp"
#ifdef RILLFRAME_QUALIFIED_EVAL
#include "../ffmpeg-sdr-admission/admission-v1.h"
#include "qualified-v1.h"
#include "qualified-callback-v1.hpp"
#ifndef RILLFRAME_EXTERNAL_STRUCTURE
#include "structure-v1.h"
#endif
#endif
#include <android/log.h>
#include <android/native_window.h>
#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <mpv/client.h>
#include <mpv/render.h>
#include <mpv/stream_cb.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <memory>
#include <new>
#include <set>
#include <thread>
extern "C" {
struct AVSHA;
AVSHA* av_sha_alloc();
int av_sha_init(AVSHA*, int);
void av_sha_update(AVSHA*, const std::uint8_t*, std::size_t);
void av_sha_final(AVSHA*, std::uint8_t*);
void av_free(void*);
}

namespace {
using namespace rillframe::single_output;
constexpr auto tag="RF-Single-Output-V1";
constexpr ClearAsset fixture{{0x1c,0xe1,0x05,0x43,0x32,0xe5,0xb6,0x6d,0x1e,0xe8,0x8f,0xe0,0x70,0x51,0x4b,0x3d,
    0x86,0x93,0x28,0x99,0x60,0x48,0x13,0x96,0x3e,0xe6,0xf7,0xbe,0xae,0xb2,0x9d,0x77},826604};
std::mutex windows_mutex;
std::set<ANativeWindow*> windows;
Key key_from(rillframe_single_output_key_v1 k){return {k.owner,k.load,k.surface};}
bool sha_fd(int fd,std::uint64_t bytes,Digest& out) {
    std::unique_ptr<AVSHA,decltype(&av_free)> sha(av_sha_alloc(),av_free);
    if(!sha || av_sha_init(sha.get(),256)<0)return false;
    std::uint8_t buf[4096];
    std::uint64_t off=0;
    while(off<bytes) {
        const auto left=bytes-off;
        const auto n=pread(fd,buf,left<sizeof(buf)?left:sizeof(buf),static_cast<off_t>(off));
        if(n<0 && errno==EINTR)continue;
        if(n<=0)return false;
        av_sha_update(sha.get(),buf,static_cast<std::size_t>(n));off+=static_cast<std::uint64_t>(n);
    }
    av_sha_final(sha.get(),out.data());
    return true;
}
struct Mpv {
    mpv_handle* h=nullptr;
    mpv_render_context* ctx=nullptr;
    std::atomic<bool> dirt{true};
    SealedReader reader;
    static int open_stream(void* data,char* uri,mpv_stream_cb_info* info){
        auto* p=static_cast<SealedReader*>(data);
        if(!uri||std::strcmp(uri,"rillframefixture://verified.mp4")!=0||!p->open())
            return MPV_ERROR_LOADING_FAILED;
        info->cookie=p;
        info->read_fn=[](void* raw,char* buf,std::uint64_t n){return static_cast<SealedReader*>(raw)->read(buf,n);};
        info->seek_fn=[](void* raw,std::int64_t n) -> std::int64_t {
            const auto offset=static_cast<SealedReader*>(raw)->seek(n);
            return offset<0?static_cast<std::int64_t>(MPV_ERROR_GENERIC):offset;
        };
        info->size_fn=[](void* raw){return static_cast<SealedReader*>(raw)->bytes;};
        info->close_fn=[](void* raw){static_cast<SealedReader*>(raw)->cancel();};
        info->cancel_fn=[](void* raw){static_cast<SealedReader*>(raw)->cancel();};
        return 0;
    }
    ~Mpv(){stop();}
    bool stop(){
        if(ctx)mpv_render_context_free(std::exchange(ctx,nullptr));
        if(h)mpv_terminate_destroy(std::exchange(h,nullptr));
        return true;
    }
    bool start(int sealed,std::uint64_t bytes) {
        h=mpv_create();
        if(!h)return false;
        const char* opts[][2]={{"config","no"},{"load-scripts","no"},{"autoload-files","no"},
            {"load-unsafe-playlists","no"},{"hwdec","no"},{"vo","libmpv"},{"aid","no"},
            {"keepaspect","yes"},{"keep-open","yes"},{"loop-file","no"},{"input-default-bindings","no"}};
        for(const auto& p:opts) if(mpv_set_option_string(h,p[0],p[1])<0)return false;
        if(mpv_initialize(h)<0)return false;
        reader.fd=sealed;
        reader.bytes=static_cast<std::int64_t>(bytes);
        if(mpv_stream_cb_add_ro(h,"rillframefixture",&reader,open_stream)<0)return false;
        mpv_render_param p[]={{MPV_RENDER_PARAM_API_TYPE,const_cast<char*>(MPV_RENDER_API_TYPE_SW)},{}};
        if(mpv_render_context_create(&ctx,h,p)<0)return false;
        mpv_render_context_set_update_callback(ctx,[](void* x){static_cast<Mpv*>(x)->dirt.store(true);},this);
        const char* argv[]={"loadfile","rillframefixture://verified.mp4","replace",nullptr};
        return mpv_command_async(h,1,argv)>=0;
    }
    bool draw(void* bytes,Canvas canvas) {
        int size[2]={canvas.width,canvas.height};
        std::size_t stride=canvas.pitch*4;
        mpv_render_param p[]={{MPV_RENDER_PARAM_SW_SIZE,size},{MPV_RENDER_PARAM_SW_FORMAT,const_cast<char*>("rgb0")},
          {MPV_RENDER_PARAM_SW_STRIDE,&stride},{MPV_RENDER_PARAM_SW_POINTER,bytes},{}};
        return mpv_render_context_render(ctx,p)>=0;
    }
};
struct Output {
    EGLDisplay display=EGL_NO_DISPLAY;
    EGLContext context=EGL_NO_CONTEXT;
    EGLSurface surface=EGL_NO_SURFACE;
    GLuint program=0,texture=0;
    GLint position=-1,optics=-1,rect=-1,radius=-1,ratio=-1;
    EGLint w=0,h=0;
    ~Output(){release();}
    bool release(){
        if(display==EGL_NO_DISPLAY)return true;
        bool ok=eglMakeCurrent(display,EGL_NO_SURFACE,EGL_NO_SURFACE,EGL_NO_CONTEXT)==EGL_TRUE;
        if(surface!=EGL_NO_SURFACE)ok=(eglDestroySurface(display,surface)==EGL_TRUE)&&ok;
        if(context!=EGL_NO_CONTEXT)ok=(eglDestroyContext(display,context)==EGL_TRUE)&&ok;
        ok=(eglTerminate(display)==EGL_TRUE)&&ok;
        display=EGL_NO_DISPLAY;
        return ok;
    }
    static GLuint compile(GLenum type,const char* text) {
        GLuint s=glCreateShader(type);glShaderSource(s,1,&text,nullptr);glCompileShader(s);
        GLint ok=0;glGetShaderiv(s,GL_COMPILE_STATUS,&ok);
        if(!ok){char log[512]{};glGetShaderInfoLog(s,sizeof(log),nullptr,log);__android_log_print(6,tag,"shader: %s",log);glDeleteShader(s);return 0;}
        return s;
    }
    bool init(ANativeWindow* window) {
        display=eglGetDisplay(EGL_DEFAULT_DISPLAY);
        if(display==EGL_NO_DISPLAY || !eglInitialize(display,nullptr,nullptr))return false;
        const EGLint config_attrs[]={EGL_SURFACE_TYPE,EGL_WINDOW_BIT,EGL_RENDERABLE_TYPE,EGL_OPENGL_ES2_BIT,
            EGL_RED_SIZE,8,EGL_GREEN_SIZE,8,EGL_BLUE_SIZE,8,EGL_ALPHA_SIZE,8,EGL_NONE};
        EGLConfig config{};EGLint count=0;
        if(!eglChooseConfig(display,config_attrs,&config,1,&count)||!count)return false;
        const EGLint ctx[]={EGL_CONTEXT_CLIENT_VERSION,2,EGL_NONE};
        context=eglCreateContext(display,config,EGL_NO_CONTEXT,ctx);
        surface=eglCreateWindowSurface(display,config,window,nullptr);
        if(context==EGL_NO_CONTEXT||surface==EGL_NO_SURFACE||
           !eglMakeCurrent(display,surface,surface,context))return false;
        if(!eglQuerySurface(display,surface,EGL_WIDTH,&w)||!eglQuerySurface(display,surface,EGL_HEIGHT,&h)||w<=0||h<=0)return false;
        const auto vs=compile(GL_VERTEX_SHADER,"attribute vec2 p; varying vec2 uv; void main(){ uv=p*0.5+0.5; gl_Position=vec4(p,0.,1.); }");
        const auto fs=compile(GL_FRAGMENT_SHADER,R"GL(precision mediump float;
varying vec2 uv; uniform sampler2D tex; uniform int lens; uniform vec4 rect; uniform float radius; uniform float ratio; uniform vec3 sampleLayout;
vec3 stageSample(vec2 a){
 vec2 p=clamp(a,sampleLayout.yz,vec2(1.)-sampleLayout.yz);
 return texture2D(tex,vec2(p.x*sampleLayout.x,p.y)).rgb;
}
void main(){
 vec2 a=vec2(uv.x,1.0-uv.y);
 vec2 scale=vec2(1.,ratio);
 vec2 q=a-rect.xy;
 vec2 t=(abs(q)-rect.zw)*scale+vec2(radius);
 float d=length(max(t,0.))+min(max(t.x,t.y),0.)-radius;
 vec3 untouched=stageSample(a);
 if(lens==0||d>=0.) {gl_FragColor=vec4(untouched,1.); return;}
 float weight=clamp((-d)/.018,0.,1.);
 vec2 off=vec2(q.x,q.y*1.9)*(-.096+.055*weight);
 vec3 refracted=stageSample(a+off);
 gl_FragColor=vec4(mix(untouched,refracted,weight),1.);
})GL");
        if(!vs||!fs)return false;
        program=glCreateProgram();glAttachShader(program,vs);glAttachShader(program,fs);glLinkProgram(program);
        GLint ok=0;glGetProgramiv(program,GL_LINK_STATUS,&ok);glDeleteShader(vs);glDeleteShader(fs);
        if(!ok)return false;
        glUseProgram(program);
        position=glGetAttribLocation(program,"p");optics=glGetUniformLocation(program,"lens");
        const auto uniform=glGetUniformLocation(program,"tex");
        rect=glGetUniformLocation(program,"rect");radius=glGetUniformLocation(program,"radius");ratio=glGetUniformLocation(program,"ratio");
        if(position<0||optics<0||uniform<0||rect<0||radius<0||ratio<0)return false;
        glUniform1f(ratio,static_cast<float>(h)/w);
        glGenTextures(1,&texture);glBindTexture(GL_TEXTURE_2D,texture);
        glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_MIN_FILTER,GL_LINEAR);glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_MAG_FILTER,GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_WRAP_S,GL_CLAMP_TO_EDGE);glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_WRAP_T,GL_CLAMP_TO_EDGE);
        glUniform1i(uniform,0);glViewport(0,0,w,h);eglSwapInterval(display,1);return glGetError()==GL_NO_ERROR;
    }
    Canvas canvas() const{return canvas_for(w,h);}
    int refresh(){
        EGLint nw=0,nh=0;
        if(!eglQuerySurface(display,surface,EGL_WIDTH,&nw)||!eglQuerySurface(display,surface,EGL_HEIGHT,&nh)||
           nw<=0||nh<=0)return -1;
        if(nw==w&&nh==h)return 0;
        w=nw;h=nh;glViewport(0,0,w,h);glUniform1f(ratio,static_cast<float>(h)/w);
        return 1;
    }
    bool draw(const void* bytes,bool filtered,bool clear,rillframe_single_output_geometry_v1 geo={}) {
        if(clear){glClearColor(0,0,0,1);glClear(GL_COLOR_BUFFER_BIT);}
        else {
            static constexpr GLfloat vertices[]={-1,-1,1,-1,-1,1,1,1};
            glBindTexture(GL_TEXTURE_2D,texture);
            const auto frame=canvas();
            glUniform3f(glGetUniformLocation(program,"sampleLayout"),static_cast<float>(frame.width)/frame.pitch,
                .5f/frame.width,.5f/frame.height);
            glTexImage2D(GL_TEXTURE_2D,0,GL_RGBA,frame.pitch,frame.height,0,GL_RGBA,GL_UNSIGNED_BYTE,bytes);
            glUniform1i(optics,filtered?1:0);
            glUniform4f(rect,geo.x+geo.width*.5f,geo.y+geo.height*.5f,geo.width*.5f,geo.height*.5f);
            glUniform1f(radius,std::min(geo.radius,std::min(geo.width*.5f,geo.height*.5f*static_cast<float>(h)/w)));
            glVertexAttribPointer(position,2,GL_FLOAT,GL_FALSE,0,vertices);
            glEnableVertexAttribArray(position);glDrawArrays(GL_TRIANGLE_STRIP,0,4);
        }
        return glGetError()==GL_NO_ERROR && eglSwapBuffers(display,surface)==EGL_TRUE;
    }
};
}

struct rillframe_single_output_v1 {
    ANativeWindow* window;
    int ingress;
    bool registered=false;
    const Key key;
    const ClearAsset authorized;
    Lease lease;
    Transport transport;
    std::mutex gate;
    rillframe_single_output_receipt_v1 receipt;
    rillframe_single_output_geometry_v1 geometry{};
    bool stop=false;
    std::thread worker;
    rillframe_single_output_v1(ANativeWindow* w,int source,rillframe_single_output_key_v1 k,const ClearAsset& asset)
        :window(w),ingress(source),key(key_from(k)),authorized(asset),lease(k.owner,k.surface),transport(k),receipt{k,0,0,0}{
        ANativeWindow_acquire(w);
    }
    ~rillframe_single_output_v1(){
        cancel();
        if(worker.joinable())worker.join();
        if(registered){
            std::lock_guard access(windows_mutex);
            windows.erase(window);
        }
        if(ingress>=0)close(ingress);
        ANativeWindow_release(window);
    }
    bool cancel(){
        std::lock_guard guard(gate);
        if(stop || receipt.state<0)return false;
        lease.request_retire(key);
        stop=true;
        receipt.state=2;
        return true;
    }
    void run() {
        Output output;Mpv mpv;
        const bool output_ready=output.init(window);
        bool admitted=false;
        {
            std::lock_guard guard(gate);
            if(!stop&&output_ready){
                admitted=lease.begin(key,ingress,authorized,sha_fd,[&](int fd){return mpv.start(fd,authorized.bytes);})==Result::lease;
                if(admitted)receipt.state=1; // admitted, not first video frame
            }
            close(std::exchange(ingress,-1));
            if(!admitted){
                receipt.state=stop?2:-1;
                transport.retired(false);
                return;
            }
        }
        bool loaded=false,have=false,ok=true;
        auto pixels=std::make_unique<std::uint8_t[]>(canvas_limit*canvas_limit*4+64);
        auto* rgb=reinterpret_cast<void*>((reinterpret_cast<std::uintptr_t>(pixels.get())+63)&~std::uintptr_t{63});
        using Clock=std::chrono::steady_clock;
        auto issued=Clock::time_point::min();
        auto next_sample=Clock::time_point::min();
        for(;;){
            for(;;){
                const auto* e=mpv_wait_event(mpv.h,0);
                if(!e||e->event_id==MPV_EVENT_NONE)break;
                if(e->event_id==MPV_EVENT_FILE_LOADED)loaded=true;
                if(e->event_id==MPV_EVENT_END_FILE&&e->data){
                    const auto reason=static_cast<const mpv_event_end_file*>(e->data)->reason;
                    if(reason!=MPV_END_FILE_REASON_EOF){ok=false;break;}
                }
                {
                    std::lock_guard guard(gate);
                    if(e->event_id==MPV_EVENT_COMMAND_REPLY||e->event_id==MPV_EVENT_SET_PROPERTY_REPLY)
                        transport.reply(e->reply_userdata,e->error);
                    if(e->event_id==MPV_EVENT_SEEK)transport.seek_event();
                    if(e->event_id==MPV_EVENT_PLAYBACK_RESTART)transport.restart_event();
                }
                if(e->event_id==MPV_EVENT_QUEUE_OVERFLOW || e->event_id==MPV_EVENT_SHUTDOWN ||
                   (e->event_id==MPV_EVENT_COMMAND_REPLY&&e->reply_userdata==1&&e->error<0)){
                    ok=false;break;
                }
            }
            {
                std::lock_guard guard(gate);
                if(stop||!ok)break;
                if(loaded){
                    if(const auto cmd=transport.take()){
                        issued=Clock::now();
                        int rc=0;
                        const auto id=Transport::tag(*cmd);
                        switch(cmd->operation){
                        case 1:case 2:{int flag=cmd->operation==1;rc=mpv_set_property_async(mpv.h,id,"pause",MPV_FORMAT_FLAG,&flag);break;}
                        case 3:{char target[48]{}; const auto length=std::snprintf(target,sizeof(target),"%lld.%09lld",
                              static_cast<long long>(cmd->position_ns/1000000000),static_cast<long long>(cmd->position_ns%1000000000));
                              const char* args[]={"seek",target,"absolute+exact",nullptr};
                              rc=length>0&&static_cast<std::size_t>(length)<sizeof(target)?mpv_command_async(mpv.h,id,args):-1;break;}
                        case 4:{auto speed=cmd->value;rc=mpv_set_property_async(mpv.h,id,"speed",MPV_FORMAT_DOUBLE,&speed);break;}
                        }
                        if(rc<0)transport.reject(-1);
                    }
                    const auto now=Clock::now();
                    if(now>=next_sample||transport.awaiting()){
                        double seconds=-1,speed=0,duration=-1; int paused=-1,eof=0;
                        if(mpv_get_property(mpv.h,"time-pos",MPV_FORMAT_DOUBLE,&seconds)<0)seconds=-1;
                        if(mpv_get_property(mpv.h,"pause",MPV_FORMAT_FLAG,&paused)<0)paused=-1;
                        if(mpv_get_property(mpv.h,"speed",MPV_FORMAT_DOUBLE,&speed)<0)speed=0;
                        if(mpv_get_property(mpv.h,"duration",MPV_FORMAT_DOUBLE,&duration)<0)duration=-1;
                        if(mpv_get_property(mpv.h,"eof-reached",MPV_FORMAT_FLAG,&eof)<0)eof=0;
                        const auto ns=[](double t){return std::isfinite(t)&&t>=0&&t<9223372036.0
                            ? static_cast<std::int64_t>(t*1000000000.0):-1;};
                        transport.property(ns(seconds),paused,speed,ns(duration),eof!=0);
                        transport.reconcile();
                        if(issued!=Clock::time_point::min()&&now-issued>std::chrono::seconds(5))transport.reject(-1);
                        next_sample=now+std::chrono::milliseconds(100);
                    }
                }
                const int resized=output.refresh();
                if(resized<0){ok=false;break;}
                const bool update=loaded&&mpv.dirt.exchange(false)&&
                    (mpv_render_context_update(mpv.ctx)&MPV_RENDER_UPDATE_FRAME);
                if(update||(resized&&have)){
                    if(!mpv.draw(rgb,output.canvas())){ok=false;break;}
                    if(update)++receipt.decoded_frames;
                    have=true;
                }
                // Repaint while active; each submit records a new buffer
                // serial and uses only RGB belonging to this decoder.
                if(have){
                    const auto serial=receipt.last_submitted_serial+1;
                    const auto result=lease.submit(key,serial,[&](bool optics){return output.draw(rgb,optics,false,geometry);});
                    if(result!=Result::submitted){ok=false;break;}
                    receipt.last_submitted_serial=serial;
                    mpv_render_context_report_swap(mpv.ctx);
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        {
            std::lock_guard guard(gate);
            stop=true;lease.request_retire(key);
        }
        // No visible acknowledgement: this runs on renderer, not host UI.
        const auto result=lease.retire(key,[&](){return mpv.stop();},[&](){return output.draw(nullptr,false,true);});
        const bool released=output.release();
        {
            std::lock_guard guard(gate);
            const bool retired=ok&&released&&result==Result::retired;
            receipt.state=retired?3:-1;
            transport.retired(retired);
        }
    }
};

namespace {
// Takes over exactly one reference, including on failure.
rillframe_single_output_v1* start_authorized(ANativeWindow* window,int native_fd,
    rillframe_single_output_key_v1 k,const ClearAsset& asset){
    std::unique_ptr<rillframe_single_output_v1> runtime;
    try {
        runtime=std::make_unique<rillframe_single_output_v1>(window,native_fd,k,asset);
        {
            std::lock_guard guard(windows_mutex);
            if(!windows.insert(window).second)return nullptr;
            runtime->registered=true;
        }
        runtime->worker=std::thread([raw=runtime.get()](){
            try {raw->run();}
            catch (...) {
                std::lock_guard guard(raw->gate);
                raw->lease.request_retire(raw->key);
                raw->stop=true; raw->receipt.state=-1; raw->transport.retired(false);
            }
        });
        return runtime.release();
    } catch (...) {
        if(!runtime)close(native_fd);
        return nullptr;
    }
}
}
extern "C" rillframe_single_output_v1* rillframe_single_output_v1_start(
    ANativeWindow* window,int fd,std::uint64_t bytes,const std::uint8_t digest[32],rillframe_single_output_key_v1 k){
    if(!window||fd<0||!k.owner||!k.load||!k.surface||!digest||bytes!=fixture.bytes||
       !std::equal(fixture.sha256.begin(),fixture.sha256.end(),digest))return nullptr;
    // Obtain a native reference without reopening memfd (blocked under app
    // SELinux). Hash and stream reads use pread and an independent cursor.
    const auto native_fd=fcntl(fd,F_DUPFD_CLOEXEC,0);
    if(native_fd<0)return nullptr;
    return start_authorized(window,native_fd,k,fixture);
}
extern "C" std::int32_t rillframe_single_output_transport_v1_submit(rillframe_single_output_v1* r,
    rillframe_single_output_key_v1 k,rillframe_single_output_transport_command_v1 c){
    if(!r||!(r->key==key_from(k)))return 0;
    std::lock_guard guard(r->gate);
    if(r->stop||r->receipt.state!=1||!r->transport.enqueue(c))return 0;
    if(c.operation==5)r->transport.reject(-2); // aid=no, never fake audio/volume.
    if(c.operation==6){
        r->lease.request_retire(r->key);
        r->stop=true;
        r->receipt.state=2;
    }
    return 1;
}
extern "C" std::int32_t rillframe_single_output_transport_v1_status(rillframe_single_output_v1* r,
    rillframe_single_output_key_v1 k,rillframe_single_output_transport_status_v1* out){
    if(!r||!out||!(r->key==key_from(k)))return 0;
    std::lock_guard guard(r->gate);
    *out=r->transport.status();
    return 1;
}
extern "C" std::int32_t rillframe_single_output_v1_set_optics(rillframe_single_output_v1* r,
    rillframe_single_output_key_v1 k,rillframe_single_output_geometry_v1 g){
    if(!r||!(r->key==key_from(k))||(g.enabled!=0&&g.enabled!=1))return 0;
    if(g.enabled&&(!std::isfinite(g.x)||!std::isfinite(g.y)||!std::isfinite(g.width)||
       !std::isfinite(g.height)||!std::isfinite(g.radius)||g.x<0||g.y<0||g.width<=0||g.height<=0||
       g.x+g.width>1.0f||g.y+g.height>1.0f||g.radius<0||g.radius>.5f))return 0;
    std::lock_guard guard(r->gate);
    if(r->stop||!r->lease.set_optics(r->key,g.enabled!=0))return 0;
    r->geometry=g.enabled?g:rillframe_single_output_geometry_v1{};
    return 1;
}
extern "C" std::int32_t rillframe_single_output_v1_request_revoke(
    rillframe_single_output_v1* r,rillframe_single_output_key_v1 k){
    return r&&r->key==key_from(k)&&r->cancel()?1:0;
}
extern "C" std::int32_t rillframe_single_output_v1_status(
    rillframe_single_output_v1* r,rillframe_single_output_receipt_v1* receipt){
    if(!r||!receipt)return 0;
    std::lock_guard guard(r->gate);
    *receipt=r->receipt;
    return 1;
}
extern "C" void rillframe_single_output_v1_destroy(rillframe_single_output_v1* r){delete r;}

#ifdef RILLFRAME_QUALIFIED_EVAL
struct rillframe_single_output_prepared_v1 {
    int fd;
    Key key;
    ClearAsset asset;
    std::chrono::steady_clock::time_point deadline;
    ~rillframe_single_output_prepared_v1(){if(fd>=0)close(fd);}
};

static rillframe_single_output_prepared_v1* qualified_prepare(
    int fd,rillframe_single_output_key_v1 k,std::uint32_t budget_ms,
    rillframe_structure_verify_callback_v1 verifier){
    // No caller-asserted metadata/receipt/authority enters this path. A
    // separate compile-only evaluator opt-in is required to export it.
    if(fd<0||!k.owner||!k.load||!k.surface||!budget_ms||budget_ms>10000||
       gettid()==getpid())return nullptr;
    static std::mutex admission;
    std::unique_lock busy(admission,std::try_to_lock);
    if(!busy.owns_lock())return nullptr;
    const auto owned=fcntl(fd,F_DUPFD_CLOEXEC,0);
    if(owned<0)return nullptr;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(budget_ms);
    auto remaining=[&]() -> std::uint32_t {
        const auto room=std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline-std::chrono::steady_clock::now()).count();
        return room>0?static_cast<std::uint32_t>(room):0;
    };
    rillframe_structure_receipt_v1 structure{};
    if(!rillframe::verify_structure(owned,remaining,verifier,structure)){
        close(owned);return nullptr;
    }
    rillframe_ff_admission_input_v1 expected{structure.bytes,structure.width,structure.height,structure.samples,{}};
    std::copy_n(structure.sha256,32,expected.structural_sha256);
    rillframe_ff_admission_receipt_v1 proof{};
    const auto decode_budget=remaining();
    if(!decode_budget||rillframe_ff_admit_v1(owned,&expected,decode_budget,nullptr,nullptr,&proof)!=RF_FF_QUALIFIED||
       !remaining()||proof.bytes!=structure.bytes||proof.packets!=structure.samples||proof.frames!=structure.samples||
       !std::equal(proof.sha256,proof.sha256+32,structure.sha256)){
        close(owned);return nullptr;
    }
    ClearAsset asset{{},proof.bytes};
    std::copy_n(proof.sha256,32,asset.sha256.begin());
    __android_log_print(4,tag,"qualified sealed video-only source bytes=%llu packets=%u frames=%u",
        static_cast<unsigned long long>(proof.bytes),proof.packets,proof.frames);
    auto* prepared=new (std::nothrow) rillframe_single_output_prepared_v1{owned,key_from(k),asset,deadline};
    if(!prepared)close(owned);
    return prepared;
}
extern "C" rillframe_single_output_prepared_v1* rillframe_single_output_v1_qualified_prepare(
    int fd,rillframe_single_output_key_v1 k,std::uint32_t budget_ms){
#ifdef RILLFRAME_EXTERNAL_STRUCTURE
    (void)fd;(void)k;(void)budget_ms;
    return nullptr;
#else
    return qualified_prepare(fd,k,budget_ms,[](int source,uint32_t budget,rillframe_structure_receipt_v1* out) -> int32_t {
        rillframe_structure_input_v1 old{};
        if(rillframe_structure_v1(source,budget,&old)!=1)return 0;
        *out={old.bytes,old.width,old.height,old.samples,{}};
        std::copy_n(old.sha256,32,out->sha256);
        return 1;
    });
#endif
}
#ifdef RILLFRAME_EXTERNAL_STRUCTURE
extern "C" rillframe_single_output_prepared_v1* rillframe_single_output_v1_prepare_with_verifier(
    int fd,rillframe_single_output_key_v1 k,std::uint32_t budget_ms,
    rillframe_structure_verify_callback_v1 verifier){
    return qualified_prepare(fd,k,budget_ms,verifier);
}
#endif
extern "C" rillframe_single_output_v1* rillframe_single_output_v1_qualified_start(
    ANativeWindow* window,rillframe_single_output_prepared_v1* token,rillframe_single_output_key_v1 k){
    const std::unique_ptr<rillframe_single_output_prepared_v1> prepared(token);
    if(!window||!prepared||!(prepared->key==key_from(k))||
       std::chrono::steady_clock::now()>=prepared->deadline)return nullptr;
    // The host rechecks the current attachment before this quick consuming call.
    // Worker receives the same owned sealed fd and rechecks its digest at lease.
    return start_authorized(window,std::exchange(prepared->fd,-1),k,prepared->asset);
}
extern "C" void rillframe_single_output_v1_prepared_drop(rillframe_single_output_prepared_v1* token){delete token;}
#endif
