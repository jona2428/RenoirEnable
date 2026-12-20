// latbench — per-command-buffer fixed-cost breakdown for the Renoir lab.
//
// Measures where the fixed latency of a minimal command buffer goes (CPU commit ->
// kernel start -> kernel end -> GPU start -> GPU end -> wait return) and several variants
// (pipelining, batching, polling, idle gaps, blit, busy GPU). Output: readable text plus
// key=value lines (units: us) to diff between boots.
//
// Build: ./tools/build-latbench.sh
// Run:   ./tools/latbench            (no root needed; ~10-20 s worst case)
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <stdatomic.h>

static mach_timebase_info_data_t gTb;
static double nowS(void) { return (double)mach_absolute_time() * gTb.numer / gTb.denom / 1e9; }
static double gT0;
static const double kTotalBudget = 19.0;  // seconds, whole program
static double remaining(void) { return kTotalBudget - (nowS() - gT0); }
static double phaseDeadline(double limit) { double r = remaining(); return nowS() + (r < limit ? (r > 0 ? r : 0) : limit); }

static int cmpd(const void *a, const void *b) { double x = *(double *)a, y = *(double *)b; return x < y ? -1 : x > y; }
static void sleepUs(double us) { struct timespec ts = {(time_t)(us / 1e6), (long)(fmod(us, 1e6) * 1e3)}; nanosleep(&ts, NULL); }

// Prints key_{median,p10,p90,max,n} in us from samples in seconds.
static void stats(const char *key, double *v, int n, int invalid) {
    if (n <= 0) { printf("%s_n=0 %s_invalid=%d  (NO VALID SAMPLES)\n", key, key, invalid); return; }
    qsort(v, n, sizeof(double), cmpd);
    printf("%-34s median=%9.1f p10=%9.1f p90=%9.1f max=%9.1f n=%d invalid=%d\n", key,
           v[n / 2] * 1e6, v[n / 10] * 1e6, v[(n * 9) / 10] * 1e6, v[n - 1] * 1e6, n, invalid);
    printf("%s_median_us=%.1f\n%s_p10_us=%.1f\n%s_p90_us=%.1f\n%s_max_us=%.1f\n%s_n=%d\n%s_invalid=%d\n",
           key, v[n / 2] * 1e6, key, v[n / 10] * 1e6, key, v[(n * 9) / 10] * 1e6, key, v[n - 1] * 1e6, key, n, key, invalid);
}

static NSString *const kSrc =
    @"#include <metal_stdlib>\nusing namespace metal;\n"
    @"kernel void tick(device float *out [[buffer(0)]], uint gid [[thread_position_in_grid]]) { out[gid] = float(gid); }\n"
    @"kernel void burn(device float *out [[buffer(0)]], constant uint &iters [[buffer(1)]], uint gid [[thread_position_in_grid]]) {\n"
    @"  float acc = float(gid); for (uint i = 0; i < iters; i++) { acc = fma(acc, 0.9999999f, 1.0f); } out[gid] = acc; }\n";

static id<MTLDevice> dev;
static id<MTLCommandQueue> q;
static id<MTLComputePipelineState> tickPso, burnPso;
static id<MTLBuffer> buf, itersBuf;

static id<MTLCommandBuffer> makeCompute(id<MTLCommandQueue> queue, int dispatches) {
    id<MTLCommandBuffer> cb = [queue commandBuffer];
    id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
    [e setComputePipelineState:tickPso];
    [e setBuffer:buf offset:0 atIndex:0];
    for (int i = 0; i < dispatches; i++)
        [e dispatchThreads:MTLSizeMake(64, 1, 1) threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
    [e endEncoding];
    return cb;
}
static id<MTLCommandBuffer> makeBlit(void) {
    id<MTLCommandBuffer> cb = [q commandBuffer];
    id<MTLBlitCommandEncoder> e = [cb blitCommandEncoder];
    [e fillBuffer:buf range:NSMakeRange(0, 256) value:0];
    [e endEncoding];
    return cb;
}
static void waitPoll(id<MTLCommandBuffer> cb) {
    while ([cb status] < MTLCommandBufferStatusCompleted) { }
}

// serial submit+wait, returns count; fills lat (seconds) per job
static int serial(int n, double limit, double gapUs, int blit, int poll, double *lat) {
    double dl = phaseDeadline(limit); int k = 0;
    for (; k < n && nowS() < dl; k++) {
        if (gapUs > 0) sleepUs(gapUs);
        id<MTLCommandBuffer> cb = blit ? makeBlit() : makeCompute(q, 1);
        double t0 = nowS();
        [cb commit];
        if (poll) waitPoll(cb); else [cb waitUntilCompleted];
        lat[k] = nowS() - t0;
    }
    return k;
}

static void phaseSerial(const char *key, int n, double limit, double gapUs, int blit, int poll) {
    double *lat = calloc(n, sizeof(double));
    int k = serial(n, limit, gapUs, blit, poll, lat);
    stats(key, lat, k, 0);
    free(lat);
}

// ---- G: background load ----
static atomic_int gStop;
static id<MTLCommandQueue> bgQ;
static void *bgThread(void *a) {
    @autoreleasepool {
        id<MTLCommandBuffer> prev = nil;
        while (!atomic_load(&gStop)) {
            id<MTLCommandBuffer> cb = [bgQ commandBuffer];
            id<MTLComputeCommandEncoder> e = [cb computeCommandEncoder];
            [e setComputePipelineState:burnPso];
            [e setBuffer:buf offset:0 atIndex:0];
            [e setBuffer:itersBuf offset:0 atIndex:1];
            [e dispatchThreads:MTLSizeMake(4096, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
            [e endEncoding];
            [cb commit];
            if (prev) [prev waitUntilCompleted];
            prev = cb;
        }
        [prev waitUntilCompleted];
    }
    return NULL;
}

int main(void) {
    @autoreleasepool {
        mach_timebase_info(&gTb);
        gT0 = nowS();
        dev = MTLCreateSystemDefaultDevice();
        if (!dev) { printf("NO_METAL_DEVICE\n"); return 2; }
        printf("device=%s\nregistry_id=%llu\ntimebase=%u/%u\n", [[dev name] UTF8String],
               (unsigned long long)[dev registryID], gTb.numer, gTb.denom);
        NSError *err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:kSrc options:nil error:&err];
        if (!lib) { printf("COMPILE_FAILED=%s\n", [[err description] UTF8String]); return 3; }
        tickPso = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"tick"] error:&err];
        burnPso = [dev newComputePipelineStateWithFunction:[lib newFunctionWithName:@"burn"] error:&err];
        if (!tickPso || !burnPso) { printf("PSO_FAILED\n"); return 4; }
        buf = [dev newBufferWithLength:4096 * sizeof(float) options:MTLResourceStorageModeShared];
        itersBuf = [dev newBufferWithLength:4 options:MTLResourceStorageModeShared];
        uint32_t it = 20000; memcpy([itersBuf contents], &it, 4);
        q = [dev newCommandQueue];

        // warmup
        { double w[200]; serial(200, 1.5, 0, 0, 0, w); }
        printf("warmup_done_s=%.2f\n", nowS() - gT0);

        // ---- 1. breakdown ----
        printf("\n== 1. breakdown (serial compute, us) ==\n");
        const int N = 600;
        enum { S_COMMIT_KS, S_KS_KE, S_KE_GS, S_GS_GE, S_GE_RET, S_NSEG };
        const char *segName[S_NSEG] = {"commit_to_kernelStart", "kernelStart_to_kernelEnd", "kernelEnd_to_GPUStart",
                                       "GPUStart_to_GPUEnd", "GPUEnd_to_waitReturn"};
        double *seg[S_NSEG]; int segN[S_NSEG] = {0}, segBad[S_NSEG] = {0};
        for (int s = 0; s < S_NSEG; s++) seg[s] = calloc(N, sizeof(double));
        double *tot = calloc(N, sizeof(double));
        double clkDelta = 0; int clkN = 0, zeroKS = 0, zeroGS = 0;
        double dl = phaseDeadline(3.0); int k = 0;
        for (; k < N && nowS() < dl; k++) {
            id<MTLCommandBuffer> cb = makeCompute(q, 1);
            double tc = nowS();
            [cb commit];
            [cb waitUntilCompleted];
            double tr = nowS();
            tot[k] = tr - tc;
            double ks = [cb kernelStartTime], ke = [cb kernelEndTime], gs = [cb GPUStartTime], ge = [cb GPUEndTime];
            if (ks == 0) zeroKS++;
            if (gs == 0) zeroGS++;
            if (ks > 0) { clkDelta += ks - tc; clkN++; }
            double a[S_NSEG + 1] = {tc, ks, ke, gs, ge, tr};
            // pairs: (tc,ks) (ks,ke) (ke,gs) (gs,ge) (ge,tr)
            for (int s = 0; s < S_NSEG; s++) {
                double x = a[s], y = a[s + 1];
                int okx = (s == 0) || x > 0, oky = (s == S_NSEG - 1) || y > 0;
                if (okx && oky && y - x >= 0) seg[s][segN[s]++] = y - x; else segBad[s]++;
            }
        }
        printf("breakdown_samples=%d\n", k);
        printf("clock_check_kernelStart_minus_commit_mean_us=%.1f (n=%d; should be small, positive => same clock)\n",
               clkN ? clkDelta / clkN * 1e6 : 0.0, clkN);
        printf("kernelStartTime_zero_count=%d\nGPUStartTime_zero_count=%d\n", zeroKS, zeroGS);
        for (int s = 0; s < S_NSEG; s++) stats(segName[s], seg[s], segN[s], segBad[s]);
        stats("total_commit_to_return", tot, k, 0);
        for (int s = 0; s < S_NSEG; s++) free(seg[s]);
        free(tot);

        // ---- 2a ----
        printf("\n== 2a. serial submit+wait ==\n");
        phaseSerial("A_serial", 500, 2.0, 0, 0, 0);

        // ---- 2b ----
        printf("\n== 2b. in-flight depth (mean cost per job = wall/N) ==\n");
        int depths[3] = {2, 4, 8};
        for (int di = 0; di < 3; di++) {
            int depth = depths[di], n = 800;
            double d2 = phaseDeadline(1.5);
            id<MTLCommandBuffer> ring[8] = {0};
            double t0 = nowS(); int done = 0, sub = 0;
            while (sub < n && nowS() < d2) {
                int slot = sub % depth;
                if (ring[slot]) { [ring[slot] waitUntilCompleted]; done++; }
                ring[slot] = makeCompute(q, 1);
                [ring[slot] commit]; sub++;
            }
            for (int i = 0; i < depth; i++) if (ring[i]) { [ring[i] waitUntilCompleted]; done++; ring[i] = nil; }
            double wall = nowS() - t0;
            printf("B_inflight%d_per_job_us=%.1f\nB_inflight%d_n=%d\n", depth, sub ? wall / sub * 1e6 : 0.0, depth, sub);
        }

        // ---- 2c ----
        printf("\n== 2c. one command buffer with 200 dispatches ==\n");
        {
            const int reps = 100; double *v = calloc(reps, sizeof(double)); int kk = 0;
            double d2 = phaseDeadline(2.0);
            for (; kk < reps && nowS() < d2; kk++) {
                id<MTLCommandBuffer> cb = makeCompute(q, 200);
                double t0 = nowS(); [cb commit]; [cb waitUntilCompleted];
                v[kk] = nowS() - t0;
            }
            stats("C_cb200_total", v, kk, 0);
            for (int i = 0; i < kk; i++) v[i] /= 200.0;
            stats("C_per_dispatch", v, kk, 0);
            free(v);
        }

        // ---- 2d ----
        printf("\n== 2d. busy-poll status instead of waitUntilCompleted ==\n");
        phaseSerial("D_poll", 500, 2.0, 0, 0, 1);

        // ---- 2e ----
        printf("\n== 2e. gap between jobs (latency excludes the gap) ==\n");
        phaseSerial("E_gap0ms", 300, 1.5, 0, 0, 0);
        phaseSerial("E_gap1ms", 300, 1.5, 1000, 0, 0);
        phaseSerial("E_gap5ms", 200, 1.5, 5000, 0, 0);
        phaseSerial("E_gap20ms", 100, 2.5, 20000, 0, 0);

        // ---- 2f ----
        printf("\n== 2f. minimal blit (fillBuffer) ==\n");
        phaseSerial("F_blit", 500, 2.0, 0, 1, 0);

        // ---- 2g ----
        printf("\n== 2g. GPU kept busy by another queue ==\n");
        bgQ = [dev newCommandQueue];
        atomic_store(&gStop, 0);
        pthread_t th; pthread_create(&th, NULL, bgThread, NULL);
        sleepUs(200000);
        phaseSerial("G_busy_compute", 500, 2.0, 0, 0, 0);
        atomic_store(&gStop, 1);
        pthread_join(th, NULL);
        printf("\ntotal_runtime_s=%.2f\n", nowS() - gT0);
    }
    return 0;
}
