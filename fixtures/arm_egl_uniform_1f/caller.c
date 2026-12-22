/* Owned freestanding AArch64 EGL/GLES caller, no SDK/runtime dependencies. */
typedef void *Handle;
extern Handle eglGetDisplay(void *display);
extern unsigned eglInitialize(Handle display, int *major, int *minor);
extern unsigned eglChooseConfig(Handle display, const int *attrs, Handle *config, int capacity, int *count);
extern Handle eglCreateContext(Handle display, Handle config, Handle share, const int *attrs);
extern Handle eglCreatePbufferSurface(Handle display, Handle config, const int *attrs);
extern unsigned eglMakeCurrent(Handle display, Handle draw, Handle read, Handle context);
extern Handle eglGetProcAddress(const char *name);

extern unsigned glCreateShader(unsigned type);
extern void glShaderSource(unsigned shader, int count, const char *const *sources, const int *lengths);
extern void glCompileShader(unsigned shader);
extern unsigned glCreateProgram(void);
extern void glAttachShader(unsigned program, unsigned shader);
extern void glLinkProgram(unsigned program);
extern void glUseProgram(unsigned program);
extern void glDeleteProgram(unsigned program);
extern int glGetUniformLocation(unsigned program, const char *name);
extern void glUniform1f(int location, float v0);
extern unsigned glGetError(void);

static const char vert[] =
    "#version 300 es\nvoid main() { gl_Position = vec4(0.0, 0.0, 0.0, 1.0); }\n";
static const char frag[] =
    "#version 300 es\nprecision highp float;\n"
    "uniform int u_count;\nuniform float u_scale;\nuniform float u_array[1];\n"
    "out vec4 out_color;\n"
    "void main() { out_color = vec4(u_scale + float(u_count) + u_array[0]); }\n";

unsigned owned_make_current(void) {
    Handle display = eglGetDisplay(0);
    Handle config = 0;
    int count = 0;
    if (!display || !eglInitialize(display, 0, 0) || !eglChooseConfig(display, 0, &config, 1, &count)
        || !config || count != 1) {
        return 0;
    }
    const int size[] = {0x3057, 2, 0x3056, 2, 0x3038};
    Handle context = eglCreateContext(display, config, 0, 0);
    Handle surface = eglCreatePbufferSurface(display, config, size);
    if (!context || !surface) {
        return 0;
    }
    return eglMakeCurrent(display, surface, surface, context);
}

static unsigned shader(unsigned kind, const char *source) {
    unsigned h = glCreateShader(kind);
    glShaderSource(h, 1, &source, 0);
    glCompileShader(h);
    return h;
}

unsigned owned_program(void) {
    unsigned vs = shader(0x8b31, vert);
    unsigned fs = shader(0x8b30, frag);
    unsigned program = glCreateProgram();
    glAttachShader(program, vs);
    glAttachShader(program, fs);
    glLinkProgram(program);
    return program;
}

int owned_location(unsigned program, unsigned which) {
    const char *name = which == 0 ? "u_scale" : which == 1 ? "u_count" :
                       which == 2 ? "u_array" : "u_missing";
    return glGetUniformLocation(program, name);
}

void owned_use(unsigned program) { glUseProgram(program); }
void owned_relink(unsigned program) { glLinkProgram(program); }
void owned_delete(unsigned program) { glDeleteProgram(program); }
unsigned owned_gl_error(void) { return glGetError(); }
Handle owned_uniform_lookup(void) { return eglGetProcAddress("glUniform1f"); }

void owned_set_scalar(int location, unsigned unrelated_w1, const volatile float *input) {
    (void)unrelated_w1;
    glUniform1f(location, *input);
}
