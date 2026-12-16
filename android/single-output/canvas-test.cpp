#include "canvas.hpp"
#include <cassert>
#include <cmath>
using namespace rillframe::single_output;
static void shape(int w,int h,int sw,int sh){
    const auto c=canvas_for(w,h);
    assert(c.width>0&&c.height>0&&c.pitch<=canvas_limit&&c.pitch%16==0);
    const double fit=std::min(double(c.width)/sw,double(c.height)/sh);
    const double displayed=(fit*sw*w/c.width)/(fit*sh*h/c.height);
    assert(std::abs(displayed/(double(sw)/sh)-1)<0.005);
    const double last=(1-.5/c.width)*c.width/c.pitch;
    assert(std::abs(last*c.pitch-(c.width-.5))<1e-9);
}
int main(){
    static_assert(canvas_for(1920,1080).width==512&&canvas_for(1920,1080).height==288);
    static_assert(canvas_for(1080,1920).width==288&&canvas_for(1080,1920).height==512);
    assert(canvas_for(0,720).width==0);
    for (const int shapeStage : {0,1,2,3}){
        const int widths[]={1080,2400,1920,929},heights[]={2400,1080,1080,743};
        shape(widths[shapeStage],heights[shapeStage],1920,1080);
        shape(widths[shapeStage],heights[shapeStage],1440,1080);
        shape(widths[shapeStage],heights[shapeStage],1080,1920);
        shape(widths[shapeStage],heights[shapeStage],2048,858);
    }
}
