// gltest2.c — bisect del hang de GPU: pasos por argv
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <OpenGL/OpenGL.h>
#include <OpenGL/gl3.h>
#define STEP(n) do { if (g_step >= (n)) { fprintf(stderr, "[gltest] step %d\n", (n)); fflush(stderr); } } while (0)

int main(int argc, char** argv) {
    int g_step = argc > 1 ? atoi(argv[1]) : 4;
    fprintf(stderr, "[gltest] mode=%d\n", g_step);
    CGLPixelFormatAttribute attrs[] = {
        kCGLPFAAccelerated, kCGLPFADoubleBuffer,
        kCGLPFAColorSize, (CGLPixelFormatAttribute)24,
        kCGLPFADepthSize, (CGLPixelFormatAttribute)24,
        kCGLPFAOpenGLProfile, (CGLPixelFormatAttribute)kCGLOGLPVersion_3_2_Core,
        (CGLPixelFormatAttribute)0
    };
    CGLPixelFormatObj pix = NULL; GLint npix = 0;
    if (CGLChoosePixelFormat(attrs, &pix, &npix) || !pix) { fprintf(stderr, "pixfmt fail\n"); return 2; }
    CGLContextObj ctx = NULL;
    if (CGLCreateContext(pix, NULL, &ctx) || !ctx) { fprintf(stderr, "ctx fail\n"); return 2; }
    CGLSetCurrentContext(ctx);
    fprintf(stderr, "renderer=%s\n", glGetString(GL_RENDERER));
    if (g_step >= 4) { printf("renderer=%s version=%s\n", glGetString(GL_RENDERER), glGetString(GL_VERSION)); }
    STEP(1);
    if (g_step < 1) { sleep(1); return 0; }
    if (g_step == 6) { fprintf(stderr, "mode6: sin fbo ni clear\n"); goto tail; }
    tail: ;

    GLuint fbo = 0, tex = 0;
    if (g_step >= 2) {
        glGenTextures(1, &tex); glBindTexture(GL_TEXTURE_2D, tex);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, 640, 480, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
        glGenFramebuffers(1, &fbo); glBindFramebuffer(GL_FRAMEBUFFER, fbo);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex, 0);
        glViewport(0, 0, 640, 480);
        fprintf(stderr, "fbo=0x%x err=0x%x\n", glCheckFramebufferStatus(GL_FRAMEBUFFER), glGetError());
        STEP(2);
    }
    if (g_step >= 3) {
        glClearColor(0.2f, 0.4f, 0.9f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);
        fprintf(stderr, "cleared err=0x%x\n", glGetError());
        STEP(3);
    }
    if (g_step >= 4) {
        glFinish();
        fprintf(stderr, "finished err=0x%x\n", glGetError());
        unsigned char px[4] = {1,2,3,4};
        glReadPixels(0,0,1,1,GL_RGBA,GL_UNSIGNED_BYTE,px);
        fprintf(stderr, "readback %02x%02x%02x%02x err=0x%x\n", px[0],px[1],px[2],px[3], glGetError());
        STEP(4);
    }
    if (g_step >= 5) { CGLFlushDrawable(ctx); fprintf(stderr, "flushed\n"); STEP(5); }
    if (g_step == 6) { glFinish(); fprintf(stderr, "empty finish err=0x%x\n", glGetError()); }
    usleep(700000);
    if (g_step >= 2) { glDeleteFramebuffers(1,&fbo); glDeleteTextures(1,&tex); }
    CGLSetCurrentContext(NULL); CGLDestroyContext(ctx); CGLDestroyPixelFormat(pix);
    fprintf(stderr, "[gltest] done\n");
    return 0;
}