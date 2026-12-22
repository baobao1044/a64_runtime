/* Owned freestanding AArch64 GLES ABI fixture; no SDK or vendor headers. */
extern void glClearColor(float red, float green, float blue, float alpha);
extern void glClear(unsigned mask);
extern void glReadPixels(int x, int y, int width, int height, unsigned format,
                         unsigned type, void *pixels);
extern unsigned glGetError(void);

void fixture_set_asymmetric(void) {
    glClearColor(0.25f, 0.75f, 1.25f, -0.5f);
}

void fixture_set_zero(void) {
    glClearColor(0.0f, 0.0f, 0.0f, 0.0f);
}

void fixture_set_across_trap(const volatile float *colors) {
    float red = colors[0], green = colors[1], blue = colors[2], alpha = colors[3];
    (void)glGetError();
    glClearColor(red, green, blue, alpha);
}

unsigned fixture_clear_read_rgba8(void *pixels) {
    glClear(0x4000);
    glReadPixels(0, 0, 2, 2, 0x1908, 0x1401, pixels);
    return glGetError();
}
