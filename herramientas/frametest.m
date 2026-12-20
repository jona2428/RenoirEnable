// frametest — mide fps de una ventana animada real (render + present + compositor) y separa
// dónde se va el tiempo: espera de drawable (back-pressure del compositor) vs espera de GPU.
// Mismo binario en los dos boots: linea base en el disco interno, comparacion en el USB.
//
// Build: tools/build-frametest.sh    Run: tools/frametest [segundos]
// Salida: fps, y promedios de nextDrawable / GPU wait. No necesita root.
#import <AppKit/AppKit.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#include <mach/mach_time.h>
#include <stdio.h>

static double msSince(uint64_t t0) { return (double)(mach_absolute_time() - t0) / 1e6; }

int main(int argc, char** argv) {
    @autoreleasepool {
        double secs = (argc > 1) ? atof(argv[1]) : 4.0;
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (!dev) { printf("no_metal_device\n"); return 2; }
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];

        NSRect r = NSMakeRect(120, 120, 640, 480);
        NSWindow* w = [[NSWindow alloc] initWithContentRect:r
                                                  styleMask:NSWindowStyleMaskBorderless
                                                    backing:NSBackingStoreBuffered
                                                      defer:NO];
        NSView* v = [[NSView alloc] initWithFrame:r];
        v.wantsLayer = YES;
        CAMetalLayer* layer = [CAMetalLayer layer];
        layer.device = dev;
        layer.pixelFormat = MTLPixelFormatBGRA8Unorm;
        layer.framebufferOnly = YES;
        layer.frame = r;
        layer.drawableSize = CGSizeMake(640, 480);
        v.layer = layer;
        w.contentView = v;
        [w makeKeyAndOrderFront:nil];
        [w orderFrontRegardless];
        [NSApp nextEventMatchingMask:NSEventMaskAny untilDate:[NSDate dateWithTimeIntervalSinceNow:0.2]
                               inMode:NSDefaultRunLoopMode dequeue:YES];

        id<MTLCommandQueue> q = [dev newCommandQueue];
        uint32_t frames = 0, starved = 0;
        double dlSum = 0, gpuSum = 0, dlMax = 0, gpuMax = 0;
        uint64_t t0 = mach_absolute_time();
        uint64_t deadline = t0 + (uint64_t)(secs * 1e9);
        while (mach_absolute_time() < deadline) {
            uint64_t a = mach_absolute_time();
            id<CAMetalDrawable> d = [layer nextDrawable];
            uint64_t b = mach_absolute_time();
            if (!d) { starved++; [NSThread sleepForTimeInterval:0.005]; continue; }
            double dl = msSince(a);
            dlSum += dl; if (dl > dlMax) dlMax = dl;
            MTLRenderPassDescriptor* rp = [MTLRenderPassDescriptor renderPassDescriptor];
            rp.colorAttachments[0].texture = d.texture;
            rp.colorAttachments[0].loadAction = MTLLoadActionClear;
            rp.colorAttachments[0].storeAction = MTLStoreActionStore;
            float f = (frames % 75) / 75.0f;
            rp.colorAttachments[0].clearColor = MTLClearColorMake(f, 0.2, 1.0 - f, 1.0);
            id<MTLCommandBuffer> cb = [q commandBuffer];
            id<MTLRenderCommandEncoder> e = [cb renderCommandEncoderWithDescriptor:rp];
            [e endEncoding];
            [cb presentDrawable:d];
            [cb commit];
            [cb waitUntilCompleted];
            uint64_t c = mach_absolute_time();
            double g = msSince(b);
            gpuSum += g; if (g > gpuMax) gpuMax = g;
            frames++;
        }
        double total = msSince(t0);
        printf("window=640x480 device=%s\n", [[dev name] UTF8String]);
        printf("seconds=%.2f frames=%u fps=%.2f\n", total / 1000.0, frames,
               frames / (total / 1000.0));
        if (frames) {
            printf("nextDrawable_wait_ms_avg=%.2f max=%.2f\n", dlSum / frames, dlMax);
            printf("gpu_wait_ms_avg=%.2f max=%.2f\n", gpuSum / frames, gpuMax);
        }
        printf("starved=%u\n", starved);
        return 0;
    }
}
