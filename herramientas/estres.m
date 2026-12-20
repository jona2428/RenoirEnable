// estres — test de estres de Metal (ficha 0055). Comprueba que la GPU devuelve datos correctos
// y que no hay errores de command buffer, aun pidiendo mucha VRAM.
// Fases: 1 Calculo (16M enteros, hash conocido), 2 VRAM (buffers privados de 32 MiB, patron por
// buffer, 3 pasadas de verificacion), 3 Dibujo (1920x1080 con patron exacto por pixel).
//
// Build: clang -fobjc-arc -framework Metal -framework Foundation -O2 estres.m -o estres
// Run:   estres [--vram-mib N] [--render-s S] [--compute-iters K]
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// ---- utilidades ----
static double nowS(void) { return (double)clock_gettime_nsec_np(CLOCK_MONOTONIC) / 1e9; }

// hash entero identico en CPU y en el shader
static inline uint32_t hsh(uint32_t i, uint32_t k) {
    uint32_t x = (i * 2654435761u) ^ (k * 0x9E3779B9u + 0x7F4A7C15u);
    x ^= x >> 16; x *= 0x85ebca6bu; x ^= x >> 13; x *= 0xc2b2ae35u; x ^= x >> 16;
    return x;
}

#define MSL(...) @#__VA_ARGS__
static NSString* shaderSource(void) {
    return [@"#include <metal_stdlib>\nusing namespace metal;\n" stringByAppendingString:
    MSL(
    inline uint hsh(uint i, uint k) {
        uint x = (i * 2654435761u) ^ (k * 0x9E3779B9u + 0x7F4A7C15u);
        x ^= x >> 16; x *= 0x85ebca6bu; x ^= x >> 13; x *= 0xc2b2ae35u; x ^= x >> 16;
        return x;
    }
    kernel void k_calc(device uint* out [[buffer(0)]], constant uint& iter [[buffer(1)]],
                       uint i [[thread_position_in_grid]]) {
        out[i] = hsh(i, iter);
    }
    kernel void k_fill(device uint* buf [[buffer(0)]], constant uint& idx [[buffer(1)]],
                       uint i [[thread_position_in_grid]]) {
        buf[i] = hsh(i, 0x10000u + idx);
    }
    kernel void k_check(device const uint* buf [[buffer(0)]], constant uint& idx [[buffer(1)]],
                        device atomic_uint* bad [[buffer(2)]], uint i [[thread_position_in_grid]]) {
        if (buf[i] != hsh(i, 0x10000u + idx)) atomic_fetch_add_explicit(bad, 1u, memory_order_relaxed);
    }
    struct VOut { float4 pos [[position]]; };
    vertex VOut vs(uint vid [[vertex_id]]) {
        float2 p = float2(float((vid << 1) & 2u), float(vid & 2u));
        VOut o; o.pos = float4(p * 2.0 - 1.0, 0.0, 1.0); return o;
    }
    fragment float4 fs(VOut in [[stage_in]], constant uint& fr [[buffer(0)]]) {
        uint2 p = uint2(in.pos.xy);
        uint r = (p.x + fr) & 255u;
        uint g = (p.y * 3u + fr) & 255u;
        uint b = (p.x ^ p.y ^ fr) & 255u;
        return float4(float(r), float(g), float(b), 255.0) / 255.0;
    }
    )];
}

// ---- contabilidad por fase ----
@interface Phase : NSObject
@property NSString* name;
@property uint64_t cbs, cbErrors, bad, allocFail;
@property NSMutableDictionary<NSNumber*, NSString*>* codes;
@property NSString* extra;
@end
@implementation Phase
- (instancetype)initWithName:(NSString*)n {
    if ((self = [super init])) { _name = n; _codes = [NSMutableDictionary new]; _extra = @""; }
    return self;
}
@end

// Espera el command buffer y registra el error si lo hay. Devuelve YES si fue bien.
static BOOL waitCheck(Phase* ph, id<MTLCommandBuffer> cb) {
    [cb waitUntilCompleted];
    ph.cbs++;
    if (cb.status == MTLCommandBufferStatusError || cb.error != nil) {
        ph.cbErrors++;
        NSNumber* code = @(cb.error ? cb.error.code : -1);
        if (!ph.codes[code]) {
            ph.codes[code] = cb.error ? [cb.error description] : @"status=Error sin NSError";
            printf("[%s] ERROR de command buffer, codigo %ld: %s\n", [ph.name UTF8String],
                   (long)[code integerValue], [ph.codes[code] UTF8String]);
        }
        return NO;
    }
    return YES;
}

static void showMem(id<MTLDevice> dev, const char* when) {
    printf("[mem %s] currentAllocatedSize=%.1f MiB  recommendedMaxWorkingSetSize=%.1f MiB\n", when,
           dev.currentAllocatedSize / 1048576.0, dev.recommendedMaxWorkingSetSize / 1048576.0);
}

static void dispatch1D(id<MTLComputeCommandEncoder> e, NSUInteger n) {
    [e dispatchThreadgroups:MTLSizeMake(n / 256, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
}

int main(int argc, char** argv) {
    @autoreleasepool {
        long vramMiB = 1536; double renderS = 120; long iters = 200;
        for (int a = 1; a < argc; a++) {
            if (!strcmp(argv[a], "--vram-mib") && a + 1 < argc) vramMiB = atol(argv[++a]);
            else if (!strcmp(argv[a], "--render-s") && a + 1 < argc) renderS = atof(argv[++a]);
            else if (!strcmp(argv[a], "--compute-iters") && a + 1 < argc) iters = atol(argv[++a]);
            else { fprintf(stderr, "uso: estres [--vram-mib N] [--render-s S] [--compute-iters K]\n"); return 2; }
        }
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (!dev) { printf("no_metal_device\n"); return 2; }
        printf("device=%s vram-mib=%ld render-s=%.0f compute-iters=%ld\n", [[dev name] UTF8String],
               vramMiB, renderS, iters);
        showMem(dev, "inicio");

        NSError* err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:shaderSource() options:nil error:&err];
        if (!lib) { printf("no se pudo compilar el shader: %s\n", [[err description] UTF8String]); return 2; }
        id<MTLCommandQueue> q = [dev newCommandQueue];
        if (!q) { printf("no se pudo crear la cola\n"); return 2; }
        id<MTLComputePipelineState> pCalc = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k_calc"] error:&err];
        id<MTLComputePipelineState> pFill = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k_fill"] error:&err];
        id<MTLComputePipelineState> pCheck = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"k_check"] error:&err];
        if (!pCalc || !pFill || !pCheck) { printf("pipeline de calculo fallo: %s\n", [[err description] UTF8String]); return 2; }

        Phase* p1 = [[Phase alloc] initWithName:@"Calculo"];
        Phase* p2 = [[Phase alloc] initWithName:@"VRAM"];
        Phase* p3 = [[Phase alloc] initWithName:@"Dibujo"];

        // ================= Fase 1: Calculo =================
        printf("\n== Fase 1: Calculo (%ld iteraciones x 16M enteros) ==\n", iters);
        {
            const NSUInteger N = 16u * 1024 * 1024;
            id<MTLBuffer> out = [dev newBufferWithLength:N * 4 options:MTLResourceStorageModeShared];
            if (!out) { p1.allocFail++; printf("[Calculo] newBuffer devolvio nil\n"); }
            else {
                uint32_t* data = (uint32_t*)out.contents;
                double t0 = nowS(), lastP = t0;
                for (long it = 0; it < iters; it++) {
                    memset(data, 0xFF, N * 4);
                    uint32_t k = (uint32_t)it;
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
                    [e setComputePipelineState:pCalc];
                    [e setBuffer:out offset:0 atIndex:0];
                    [e setBytes:&k length:4 atIndex:1];
                    dispatch1D(e, N);
                    [e endEncoding];
                    [cb commit];
                    waitCheck(p1, cb);
                    uint64_t bad = 0;
                    for (NSUInteger i = 0; i < N; i++) bad += (data[i] != hsh((uint32_t)i, k));
                    p1.bad += bad;
                    if (bad) printf("[Calculo] iter %ld: %llu datos distintos\n", it, bad);
                    if (nowS() - lastP > 5) { lastP = nowS();
                        printf("[Calculo] %ld/%ld  errores=%llu distintos=%llu\n", it + 1, iters, p1.cbErrors, p1.bad); }
                }
                p1.extra = [NSString stringWithFormat:@"%.1f s", nowS() - t0];
            }
        }
        printf("[Calculo] fin: cbs=%llu errores=%llu distintos=%llu\n", p1.cbs, p1.cbErrors, p1.bad);

        // ================= Fase 2: VRAM =================
        printf("\n== Fase 2: VRAM (buffers privados de 32 MiB hasta %ld MiB) ==\n", vramMiB);
        {
            const NSUInteger BUFB = 32u * 1048576, BUFN = BUFB / 4;
            long want = vramMiB / 32;
            NSMutableArray<id<MTLBuffer>>* bufs = [NSMutableArray new];
            NSMutableArray<NSNumber*>* ids = [NSMutableArray new];
            for (long b = 0; b < want; b++) {
                id<MTLBuffer> m = [dev newBufferWithLength:BUFB options:MTLResourceStorageModePrivate];
                if (!m) { p2.allocFail++; continue; }
                [bufs addObject:m]; [ids addObject:@(b)];
            }
            printf("[VRAM] pedidos=%ld creados=%lu nil=%llu\n", want, (unsigned long)bufs.count, p2.allocFail);
            showMem(dev, "tras crear buffers");
            id<MTLBuffer> cnt = [dev newBufferWithLength:4 options:MTLResourceStorageModeShared];
            NSUInteger n = bufs.count;
            double t0 = nowS(), lastP = t0;
            for (NSUInteger j = 0; j < n; j++) {
                uint32_t idx = (uint32_t)[ids[j] unsignedIntValue];
                id<MTLCommandBuffer> cb = [q commandBuffer];
                id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
                [e setComputePipelineState:pFill];
                [e setBuffer:bufs[j] offset:0 atIndex:0];
                [e setBytes:&idx length:4 atIndex:1];
                dispatch1D(e, BUFN);
                [e endEncoding];
                [cb commit];
                waitCheck(p2, cb);
                if (nowS() - lastP > 5) { lastP = nowS();
                    printf("[VRAM] escritura %lu/%lu  errores=%llu\n", (unsigned long)j + 1, (unsigned long)n, p2.cbErrors); }
            }
            // salto coprimo con n para la tercera pasada
            NSUInteger stride = 1;
            if (n > 1) { NSUInteger cands[] = {7, 11, 13, 17, 19, 23};
                for (int c = 0; c < 6; c++) { NSUInteger s = cands[c], a = s, bb = n;
                    while (bb) { NSUInteger t = a % bb; a = bb; bb = t; }
                    if (a == 1) { stride = s % n ? s : 1; break; } } }
            const char* names[3] = {"normal", "inversa", "salteada"};
            for (int pass = 0; pass < 3; pass++) {
                uint64_t badPass = 0;
                for (NSUInteger k = 0; k < n; k++) {
                    NSUInteger j = (pass == 0) ? k : (pass == 1) ? (n - 1 - k) : ((k * stride) % n);
                    uint32_t idx = (uint32_t)[ids[j] unsignedIntValue];
                    *(uint32_t*)cnt.contents = 0;
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
                    [e setComputePipelineState:pCheck];
                    [e setBuffer:bufs[j] offset:0 atIndex:0];
                    [e setBytes:&idx length:4 atIndex:1];
                    [e setBuffer:cnt offset:0 atIndex:2];
                    dispatch1D(e, BUFN);
                    [e endEncoding];
                    [cb commit];
                    waitCheck(p2, cb);
                    uint32_t d = *(uint32_t*)cnt.contents;
                    if (d) printf("[VRAM] pasada %s buffer %u: %u datos distintos\n", names[pass], idx, d);
                    badPass += d;
                    if (nowS() - lastP > 5) { lastP = nowS();
                        printf("[VRAM] pasada %s %lu/%lu  errores=%llu distintos=%llu\n", names[pass],
                               (unsigned long)k + 1, (unsigned long)n, p2.cbErrors, p2.bad + badPass); }
                }
                p2.bad += badPass;
                printf("[VRAM] pasada %s: distintos=%llu\n", names[pass], badPass);
            }
            showMem(dev, "fin fase 2");
            p2.extra = [NSString stringWithFormat:@"creados=%lu/%ld nil=%llu, %.1f s", (unsigned long)n, want, p2.allocFail, nowS() - t0];
            // bufs se liberan al salir del bloque
        }
        printf("[VRAM] fin: cbs=%llu errores=%llu distintos=%llu nil=%llu\n", p2.cbs, p2.cbErrors, p2.bad, p2.allocFail);

        // ================= Fase 3: Dibujo =================
        printf("\n== Fase 3: Dibujo 1920x1080 durante %.0f s ==\n", renderS);
        {
            const NSUInteger W = 1920, H = 1080;
            MTLTextureDescriptor* td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm
                                                                                          width:W height:H mipmapped:NO];
            td.storageMode = MTLStorageModePrivate;
            td.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
            id<MTLTexture> tex = [dev newTextureWithDescriptor:td];
            MTLRenderPipelineDescriptor* rd = [MTLRenderPipelineDescriptor new];
            rd.vertexFunction = [lib newFunctionWithName:@"vs"];
            rd.fragmentFunction = [lib newFunctionWithName:@"fs"];
            rd.colorAttachments[0].pixelFormat = MTLPixelFormatRGBA8Unorm;
            id<MTLRenderPipelineState> rps = [dev newRenderPipelineStateWithDescriptor:rd error:&err];
            id<MTLBuffer> rb = [dev newBufferWithLength:W * H * 4 options:MTLResourceStorageModeShared];
            if (!tex || !rps || !rb) {
                p3.allocFail++;
                printf("[Dibujo] no se pudo crear textura/pipeline/buffer: %s\n", err ? [[err description] UTF8String] : "nil");
            } else {
                uint64_t frames = 0, checks = 0; double gpuSum = 0;
                double t0 = nowS(), deadline = t0 + renderS, nextCheck = t0 + 1, lastP = t0;
                while (YES) {
                    uint32_t fr = (uint32_t)frames;
                    MTLRenderPassDescriptor* rp = [MTLRenderPassDescriptor renderPassDescriptor];
                    rp.colorAttachments[0].texture = tex;
                    rp.colorAttachments[0].loadAction = MTLLoadActionDontCare;
                    rp.colorAttachments[0].storeAction = MTLStoreActionStore;
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    id<MTLRenderCommandEncoder> e = [cb renderCommandEncoderWithDescriptor:rp];
                    [e setRenderPipelineState:rps];
                    [e setFragmentBytes:&fr length:4 atIndex:0];
                    [e drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
                    [e endEncoding];
                    [cb commit];
                    waitCheck(p3, cb);
                    gpuSum += (cb.GPUEndTime - cb.GPUStartTime);
                    frames++;
                    double t = nowS();
                    BOOL last = (t >= deadline);
                    if (last || t >= nextCheck) {
                        nextCheck = t + 1;
                        memset(rb.contents, 0, W * H * 4);
                        id<MTLCommandBuffer> cb2 = [q commandBuffer];
                        id<MTLBlitCommandEncoder> be = [cb2 blitCommandEncoder];
                        [be copyFromTexture:tex sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0, 0, 0)
                                 sourceSize:MTLSizeMake(W, H, 1) toBuffer:rb destinationOffset:0
                           destinationBytesPerRow:W * 4 destinationBytesPerImage:W * H * 4];
                        [be endEncoding];
                        [cb2 commit];
                        waitCheck(p3, cb2);
                        const uint8_t* px = (const uint8_t*)rb.contents;
                        uint64_t bad = 0;
                        for (uint32_t y = 0; y < H; y++)
                            for (uint32_t x = 0; x < W; x++) {
                                const uint8_t* s = px + ((size_t)y * W + x) * 4;
                                if (s[0] != ((x + fr) & 255u) || s[1] != ((y * 3u + fr) & 255u) ||
                                    s[2] != ((x ^ y ^ fr) & 255u) || s[3] != 255) bad++;
                            }
                        checks++; p3.bad += bad;
                        if (bad) printf("[Dibujo] cuadro %u: %llu pixeles distintos\n", fr, bad);
                    }
                    if (t - lastP > 5) { lastP = t;
                        printf("[Dibujo] %.0f/%.0f s  cuadros=%llu comprobaciones=%llu errores=%llu distintos=%llu\n",
                               t - t0, renderS, frames, checks, p3.cbErrors, p3.bad); }
                    if (last) break;
                }
                p3.extra = [NSString stringWithFormat:@"cuadros=%llu comprobaciones=%llu GPU medio=%.3f ms/cuadro",
                            frames, checks, frames ? gpuSum / frames * 1000.0 : 0.0];
            }
        }
        printf("[Dibujo] fin: cbs=%llu errores=%llu distintos=%llu\n", p3.cbs, p3.cbErrors, p3.bad);

        // ================= Resumen =================
        showMem(dev, "final");
        printf("\n%-8s %6s %8s %10s %10s  %s\n", "Fase", "CBs", "ErrCB", "Distintos", "NoCreados", "Detalle");
        NSArray* all = @[p1, p2, p3];
        for (Phase* ph in all)
            printf("%-8s %6llu %8llu %10llu %10llu  %s\n", [ph.name UTF8String], ph.cbs, ph.cbErrors, ph.bad,
                   ph.allocFail, [ph.extra UTF8String]);
        for (Phase* ph in all)
            for (NSNumber* c in ph.codes)
                printf("codigo de error [%s] %ld: %s\n", [ph.name UTF8String], (long)c.integerValue, [ph.codes[c] UTF8String]);
        // Un buffer no creado (nil) es informacion (se pide mas VRAM de la que hay); fallan los errores
        // de command buffer, los datos distintos y los fallos de creacion en las fases 1 y 3.
        NSMutableArray* failed = [NSMutableArray new];
        for (Phase* ph in all) {
            uint64_t af = (ph == p2) ? 0 : ph.allocFail;
            if (ph.cbErrors || ph.bad || af) [failed addObject:ph.name];
        }
        if (failed.count == 0) printf("RESULTADO: APROBADO\n");
        else printf("RESULTADO: SUSPENDIDO (fase: %s)\n", [[failed componentsJoinedByString:@", "] UTF8String]);
        return failed.count ? 1 : 0;
    }
}
