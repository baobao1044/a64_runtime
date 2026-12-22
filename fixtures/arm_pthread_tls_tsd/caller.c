/* Own freestanding AArch64 DSO: real PT_TLS template and Bionic PLT imports. */
typedef unsigned long Word;
typedef unsigned int Key;
typedef Word Thread;

extern int pthread_create(Thread *, const void *, void *(*)(void *), void *);
extern int pthread_join(Thread, void **);
extern Thread pthread_self(void);
extern int pthread_key_create(Key *, void (*)(void *));
extern int pthread_key_delete(Key);
extern void *pthread_getspecific(Key);
extern int pthread_setspecific(Key, const void *);

static __thread volatile Word initial_data __attribute__((used, aligned(32))) = 0x41u;
static __thread volatile Word zero_data __attribute__((used, aligned(16)));

/*
 * The bridge supplies one Variant I static TLS template. The probe checks
 * the linked PT_TLS and both Clang-emitted sections before running this DSO:
 * TCB 16 rounded to alignment 32, .tdata at relative 0, .tbss at relative 16.
 * Access the live architecture TP, not an injected address or TLS resolver.
 */
enum { TDATA_FROM_TP = 32, TBSS_FROM_TP = 48 };

struct Probe {
    volatile Word rows[16][5]; /* TID, TP, tdata, tbss, key marker ID */
    Thread failed;
    Key key;
    unsigned char markers[8];
    volatile Word spin;
};

static volatile Word *tls_cell(Word offset) {
    return (volatile Word *)((Word)__builtin_thread_pointer() + offset);
}

static Word marker(struct Probe *p) {
    const void *value = pthread_getspecific(p->key);
    if (!value) return 0;
    for (Word i = 0; i < 8; ++i) {
        if (value == &p->markers[i]) return i + 1;
    }
    return 99;
}

/* Re-read TP on every observation, including after a nested pthread. */
static __attribute__((noinline)) void capture(struct Probe *p, Word row) {
    p->rows[row][0] = pthread_self();
    p->rows[row][1] = (Word)__builtin_thread_pointer();
    p->rows[row][2] = *tls_cell(TDATA_FROM_TP);
    p->rows[row][3] = *tls_cell(TBSS_FROM_TP);
    p->rows[row][4] = marker(p);
}

static int set_values(struct Probe *p, Word id) {
    *tls_cell(TDATA_FROM_TP) = 0x50u + id;
    *tls_cell(TBSS_FROM_TP) = 0x60u + id;
    return pthread_setspecific(p->key, &p->markers[id - 1]);
}

struct Task {
    struct Probe *volatile probe;
    volatile Word row;
    volatile Word id;
    volatile unsigned nested;
};

static void *visit(void *arg);

static int spawn(struct Task *task) {
    Thread tid;
    void *result = 0;
    if (pthread_create(&tid, 0, visit, task) || pthread_join(tid, &result)) return 0;
    return tid == task->probe->rows[task->row][0]
        && result == &task->probe->markers[task->id - 1];
}

static void *visit(void *arg) {
    struct Task *task = arg;
    struct Probe *p = task->probe;
    const Word row = task->row, id = task->id;
    capture(p, row);
    if (set_values(p, id)) return 0;
    capture(p, row + 1);
    if (task->nested) {
        struct Task inner = {p, 3, 3, 0};
        if (!spawn(&inner)) return 0;
        capture(p, 5);
    }
    return &p->markers[id - 1];
}

unsigned owned_combined_story(struct Probe *p) {
    if (pthread_key_create(&p->key, 0)) return 1;
    capture(p, 0);
    if (set_values(p, 1)) return 2;
    struct Task outer = {p, 1, 2, 1};
    if (!spawn(&outer)) return 3;
    capture(p, 6);
    struct Task later = {p, 7, 4, 0};
    if (!spawn(&later)) return 4;
    capture(p, 9);
    return 0;
}

static void *fuel_child(void *arg) {
    struct Probe *p = arg;
    capture(p, 10);
    if (set_values(p, 5)) return 0;
    capture(p, 11);
    for (Word i = 1; i <= 8192; ++i) p->spin += i;
    return &p->markers[4];
}

unsigned owned_combined_interrupt(struct Probe *p) {
    return (unsigned)pthread_create(&p->failed, 0, fuel_child, p);
}

unsigned owned_combined_recover(struct Probe *p) {
    if (p->failed != p->rows[10][0]) return 1;
    if (pthread_join(p->failed, 0) != 3) return 2; /* ESRCH: no completed result. */
    capture(p, 12);
    struct Task fresh = {p, 13, 6, 0};
    if (!spawn(&fresh)) return 3;
    capture(p, 15);
    return (unsigned)pthread_key_delete(p->key);
}

Word owned_combined_work_done(struct Probe *p) {
    return p->spin;
}
