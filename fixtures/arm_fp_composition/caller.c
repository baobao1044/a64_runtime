/* Owned freestanding ordinary AArch64 ABI caller. No SDK or platform hooks. */
extern float sinf(float);
extern float fmodf(float, float);
extern void glClearColor(float, float, float, float);
extern void glClear(unsigned);
extern void glReadPixels(int, int, int, int, unsigned, unsigned, void *);
extern unsigned glGetError(void);

struct DrawCase {
    float phase, divisor, green, blue, alpha;
    float observed_sin, observed_remainder;
};

/* The integer arguments are not used by C, but occupy W0/W1/W3 on entry.
   The fixture driver inspects the actual compiler lowering independently. */
unsigned paint_one_frame(unsigned shadow_zero, unsigned shadow_one,
                         volatile struct DrawCase *input, unsigned shadow_three,
                         void *pixels) {
    (void)shadow_zero;
    (void)shadow_one;
    (void)shadow_three;
    float wave = sinf(input->phase);
    input->observed_sin = wave;
    float repeating_color = fmodf(wave, input->divisor);
    input->observed_remainder = repeating_color;
    glClearColor(repeating_color, input->green, input->blue, input->alpha);
    glClear(0x4000);
    glReadPixels(0, 0, 2, 2, 0x1908, 0x1401, pixels);
    return glGetError();
}

extern void glTexImage2D(unsigned, int, int, int, int, int, unsigned, unsigned,
                         const void *);
void seed_one_texture(const void *pixel) {
    glTexImage2D(0x0de1, 0, 0x1908, 1, 1, 0, 0x1908, 0x1401, pixel);
}
