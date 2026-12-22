/* Owned freestanding AArch64 GLES test, compiled with the normal C ABI. */
extern void glGenTextures(int count, unsigned *names);
extern void glDeleteTextures(int count, const unsigned *names);
extern void glBindTexture(unsigned target, unsigned texture);
extern void glTexImage2D(unsigned target, int level, int internal_format, int width,
                         int height, int border, unsigned format, unsigned type,
                         const void *pixels);
extern void glTexParameterf(unsigned target, unsigned pname, float param);
extern void glTexParameteri(unsigned target, unsigned pname, int param);
extern void glPixelStorei(unsigned pname, int param);
extern void glGenerateMipmap(unsigned target);
extern void glGenFramebuffers(int count, unsigned *names);
extern void glBindFramebuffer(unsigned target, unsigned name);
extern void glFramebufferTexture2D(unsigned target, unsigned attachment,
                                   unsigned tex_target, unsigned name, int level);
extern unsigned glCheckFramebufferStatus(unsigned target);
extern unsigned glGetError(void);
extern void glReadPixels(int x, int y, int width, int height, unsigned format,
                         unsigned type, void *out);

enum {
    TEX_2D = 0x0DE1, RGBA = 0x1908, RGBA8 = 0x8058, UNSIGNED_BYTE = 0x1401,
    FRAMEBUFFER = 0x8D40, COLOR0 = 0x8CE0, UNPACK_ALIGNMENT = 0x0CF5
};

unsigned fx_create_texture(int width, int height, const void *data) {
    unsigned name = 0;
    glGenTextures(1, &name);
    glBindTexture(TEX_2D, name);
    glTexImage2D(TEX_2D, 0, RGBA, width, height, 0, RGBA, UNSIGNED_BYTE, data);
    return name;
}

void fx_bind_texture(unsigned name) { glBindTexture(TEX_2D, name); }
void fx_delete_texture(unsigned name) { glDeleteTextures(1, &name); }
void fx_set_lod(unsigned pname, const volatile float *value) {
    glTexParameterf(TEX_2D, pname, *value);
}
void fx_set_filter_and_wrap(void) {
    glTexParameteri(TEX_2D, 0x2801, 0x2601); /* linear minification */
    glTexParameteri(TEX_2D, 0x2800, 0x2601); /* linear magnification */
    glTexParameteri(TEX_2D, 0x2802, 0x2901); /* repeat S */
    glTexParameteri(TEX_2D, 0x2803, 0x2901); /* repeat T */
}

void fx_redefine(int width, int height, const void *data) {
    glTexImage2D(TEX_2D, 0, RGBA8, width, height, 0, RGBA, UNSIGNED_BYTE, data);
}
void fx_bad_border(int width, int height, const void *data) {
    glTexImage2D(TEX_2D, 0, RGBA8, width, height, 1, RGBA, UNSIGNED_BYTE, data);
}
void fx_unpack(int alignment) { glPixelStorei(UNPACK_ALIGNMENT, alignment); }
void fx_generate(void) { glGenerateMipmap(TEX_2D); }
unsigned fx_error(void) { return glGetError(); }

unsigned fx_attach_new_fbo(unsigned name) {
    unsigned fbo = 0;
    glGenFramebuffers(1, &fbo);
    glBindFramebuffer(FRAMEBUFFER, fbo);
    glFramebufferTexture2D(FRAMEBUFFER, COLOR0, TEX_2D, name, 0);
    return fbo;
}
unsigned fx_fbo_status(void) { return glCheckFramebufferStatus(FRAMEBUFFER); }
unsigned fx_read_fbo(int width, int height, void *pixels) {
    glReadPixels(0, 0, width, height, RGBA, UNSIGNED_BYTE, pixels);
    return glGetError();
}
