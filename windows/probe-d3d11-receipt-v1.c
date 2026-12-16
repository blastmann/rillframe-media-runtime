/* No window, no audio, no readback: exercise the actual libmpv D3D11 target.
 * argv[1] = exact DLL, argv[2] = isolated synthetic clip, argv[3] =
 * "stock", "clear-sdr", "clear-hdr" (both audited fixtures only), or "unknown".
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d11.h>
#include <stdio.h>
#include <string.h>
#include <mpv/client.h>
#include <mpv/render.h>
#include <mpv/render_d3d11.h>
#include "render-receipt-v1.h"

#define LOAD(return_type, id, args) \
    return_type (*id) args = (return_type (*) args)GetProcAddress(lib, #id); \
    if (!id) return 2

int main(int argc, char **argv)
{
    if (argc != 4 || (strcmp(argv[3], "stock") && strcmp(argv[3], "clear-sdr") &&
        strcmp(argv[3], "clear-hdr") && strcmp(argv[3], "unknown"))) return 1;
    HMODULE lib = LoadLibraryExA(argv[1], NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!lib) return 2;
    LOAD(mpv_handle *, mpv_create, (void));
    LOAD(int, mpv_initialize, (mpv_handle *));
    LOAD(int, mpv_set_option_string, (mpv_handle *, const char *, const char *));
    LOAD(int, mpv_command, (mpv_handle *, const char **));
    LOAD(int, mpv_get_property, (mpv_handle *, const char *, mpv_format, void *));
    LOAD(void, mpv_terminate_destroy, (mpv_handle *));
    LOAD(int, mpv_render_context_create, (mpv_render_context **, mpv_handle *, mpv_render_param *));
    LOAD(int, mpv_render_context_render, (mpv_render_context *, mpv_render_param *));
    LOAD(uint64_t, mpv_render_context_update, (mpv_render_context *));
    LOAD(void, mpv_render_context_free, (mpv_render_context *));

    ID3D11Device *device = NULL;
    HRESULT hr = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION,
        &device, NULL, NULL);
    const char *driver = "hardware";
    if (FAILED(hr)) { driver = "warp"; hr = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_WARP, NULL,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION,
        &device, NULL, NULL); }
    if (FAILED(hr)) return 3;
    printf("d3d_driver=%s\n", driver);
    D3D11_TEXTURE2D_DESC desc = {
        .Width = 640, .Height = 360, .MipLevels = 1, .ArraySize = 1,
        .Format = DXGI_FORMAT_B8G8R8A8_UNORM, .SampleDesc = {1,0},
        .Usage = D3D11_USAGE_DEFAULT,
        .BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE,
    };
    ID3D11Texture2D *tex = NULL;
    if (FAILED(ID3D11Device_CreateTexture2D(device, &desc, NULL, &tex))) return 4;
    mpv_handle *player = mpv_create();
    if (!player || mpv_set_option_string(player,"config","no") < 0 ||
        mpv_set_option_string(player,"vo","libmpv") < 0 ||
        mpv_set_option_string(player,"ao","null") < 0 ||
        mpv_set_option_string(player,"hwdec","no") < 0 ||
        mpv_initialize(player) < 0) return 5;
    int advanced = 0;
    mpv_d3d11_init_params d3d = { .device = device };
    mpv_render_param init[] = {
        {MPV_RENDER_PARAM_API_TYPE, (void *)MPV_RENDER_API_TYPE_D3D11},
        {MPV_RENDER_PARAM_D3D11_INIT_PARAMS, &d3d},
        {MPV_RENDER_PARAM_ADVANCED_CONTROL, &advanced}, {0},
    };
    mpv_render_context *ctx = NULL;
    if (mpv_render_context_create(&ctx, player, init) < 0) return 6;
    const char *load[] = {"loadfile", argv[2], "replace", NULL};
    /* Avoid normal mpv API calls on the render thread while advanced
       render control is enabled. This probe uses normal-control defaults. */
    if (mpv_command(player, load) < 0) return 7;
    mpv_d3d11_fbo fbo = { .tex = tex };
    int no_block = 0;
    rillframe_render_receipt_v1 r = {
        .size = sizeof(r), .request_version = 1, .source_generation = 1,
        .clear_input = strcmp(argv[3], "unknown") != 0,
    };
    uint32_t diagnostic = 0;
    mpv_render_param draw[] = {
        {MPV_RENDER_PARAM_D3D11_FBO, &fbo},
        {MPV_RENDER_PARAM_BLOCK_FOR_TARGET_TIME, &no_block},
        {(mpv_render_param_type)RILLFRAME_RENDER_RECEIPT_PARAM, &r},
        {(mpv_render_param_type)0x52460002, &diagnostic},
        {0},
    };
    unsigned int draws = 0, eligible = 0;
    uint64_t last_frame = 0;
    uint32_t diagnostic_any = 0, diagnostic_all = UINT32_MAX;
    double position = 0;
    ULONGLONG until = GetTickCount64() + 4000;
    while (GetTickCount64() < until) {
        if (mpv_render_context_update(ctx) & MPV_RENDER_UPDATE_FRAME) {
            r.render_nonce = ++draws;
            r.receipt_version = 0;
            r.frame_id = r.target_identity = 0;
            if (mpv_render_context_render(ctx, draw) < 0) return 8;
            if (diagnostic) printf("draw=%u mask=0x%04x receipt=%u\n", draws, diagnostic, r.receipt_version);
            diagnostic_any |= diagnostic;
            diagnostic_all &= diagnostic;
            if (r.receipt_version) {
                if (r.receipt_version != 1 || r.frame_id <= last_frame ||
                    r.target_identity != (uint64_t)(uintptr_t)tex ||
                    r.source_generation != 1 || r.render_nonce != draws) return 9;
                last_frame = r.frame_id;
                ++eligible;
            }
        }
        if (draws > 15) {
            if (mpv_get_property(player,"time-pos",MPV_FORMAT_DOUBLE,&position)>=0 && position>0.5) break;
        }
        Sleep(2);
    }
    const char *pause[] = {"set", "pause", "yes", NULL};
    if (mpv_command(player, pause) < 0) return 12;
    // Settle in-flight VO updates, then explicitly redraw a paused frame.
    r.render_nonce++;
    mpv_render_context_update(ctx);
    if (mpv_render_context_render(ctx, draw) < 0) return 13;
    Sleep(100);
    r.render_nonce++;
    r.receipt_version = 0;
    r.frame_id = r.target_identity = 0;
    if (mpv_render_context_render(ctx, draw) < 0 || r.receipt_version ||
        r.frame_id || r.target_identity) return 14;
    printf("paused_redraw_denied=1 mask=0x%04x\n", diagnostic);

    // No draw can mint a receipt on an invalid target, even for an SDR fixture.
    r.render_nonce++;
    r.receipt_version = 0;
    r.frame_id = r.target_identity = 0;
    fbo.tex = NULL;
    int invalid_target = mpv_render_context_render(ctx, draw);
    if (invalid_target >= 0 || r.receipt_version || r.frame_id || r.target_identity) return 11;
    int expected = strcmp(argv[3], "clear-sdr") == 0;
    printf("draws=%u eligible=%u last_frame=%llu time=%.3f expected=%d\n",
           draws, eligible, (unsigned long long)last_frame, position, expected);
    printf("receipt_diag_all=0x%04x any=0x%04x\n", diagnostic_all, diagnostic_any);
    mpv_render_context_free(ctx);
    mpv_terminate_destroy(player);
    ID3D11Texture2D_Release(tex);
    ID3D11Device_Release(device);
    FreeLibrary(lib);
    return draws > 15 && position > 0.5 && (expected ? eligible > 0 : eligible == 0) ? 0 : 10;
}
