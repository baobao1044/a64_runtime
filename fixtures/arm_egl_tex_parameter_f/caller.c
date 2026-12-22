/* Owned freestanding AArch64 interoperability fixture, no SDK dependency. */
extern void glGenTextures(int count, unsigned *textures);
extern void glBindTexture(unsigned target, unsigned texture);
extern void glTexImage2D(unsigned target, int level, int internal_format, int width,
                         int height, int border, unsigned format, unsigned type,
                         const void *pixels);
extern void glTexParameterf(unsigned target, unsigned pname, float param);
extern void glTexParameterfv(unsigned target, unsigned pname, const float *params);
extern unsigned glGetError(void);

enum { TEX_2D = 0x0DE1, RGBA = 0x1908, UNSIGNED_BYTE = 0x1401 };

unsigned fixture_create_texture(const void *pixel) {
    unsigned name = 0;
    glGenTextures(1, &name);
    glBindTexture(TEX_2D, name);
    glTexImage2D(TEX_2D, 0, RGBA, 1, 1, 0, RGBA, UNSIGNED_BYTE, pixel);
    return name;
}

void fixture_bind_texture(unsigned name) {
    glBindTexture(TEX_2D, name);
}

void fixture_set_lod(unsigned target, unsigned pname, unsigned legacy_w2,
                     const volatile float *value) {
    (void)legacy_w2;
    glTexParameterf(target, pname, *value);
}

void fixture_set_lod_vector(unsigned pname, const float *value) {
    glTexParameterfv(TEX_2D, pname, value);
}

unsigned fixture_take_error(void) {
    return glGetError();
}
