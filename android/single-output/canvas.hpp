#pragma once
#include <algorithm>

namespace rillframe::single_output {
struct Canvas { int width, height, pitch; };
inline constexpr int canvas_limit=512;
inline constexpr Canvas canvas_for(int w,int h){
    if(w<=0||h<=0)return {};
    const int longest=std::max(w,h);
    const auto scale=[longest](int v){
        return std::max(1,static_cast<int>((1LL*v*canvas_limit+longest/2)/longest));
    };
    const int width=scale(w);
    return {width,scale(h),((width+15)/16)*16}; // 64-byte rgb0 row stride
}
}
