/* Owned freestanding AArch64 caller using the Android LP64 pthread shapes. */
typedef unsigned long Word;
typedef int Once;
typedef void (*Init)(void);
typedef Word Thread;

extern int pthread_once(Once *, Init);
extern int pthread_create(Thread *, const void *, void *(*)(void *), void *);
extern int pthread_join(Thread, void **);
extern Thread pthread_self(void);

static Once once_a, once_b, once_retry;
static volatile Word a_runs, b_runs, a_mark, b_mark, a_tid, b_tid, recursion;
static volatile Word attempts, effect, completed, retry_tid, spin;
static volatile unsigned stall;

static void init_a(void) {
    ++a_runs;
    a_tid = pthread_self();
    /* The modeled same-token recursion error must not consume another init. */
    recursion = (unsigned)pthread_once(&once_a, init_a);
    a_mark = 0x1234u;
}

static void init_b(void) {
    ++b_runs;
    b_tid = pthread_self();
    b_mark = 0x5678u;
}

static void take_row(volatile Word *out, unsigned with_b) {
    out[0] = pthread_self();
    out[1] = (unsigned)pthread_once(&once_a, init_a);
    out[2] = with_b ? (unsigned)pthread_once(&once_b, init_b) : 0xffu;
    out[3] = a_mark;
    out[4] = b_mark;
}

struct Task {
    volatile Word *volatile out;
    /* Use LP64 offsets for integer-only portable guest address arithmetic. */
    volatile Word row;
    volatile unsigned nest;
};

static void *visit(void *arg);

static int spawn(struct Task *task) {
    Thread id;
    void *value = 0;
    if (pthread_create(&id, 0, visit, task) || pthread_join(id, &value)) return 0;
    return value == task && id == task->out[5 * task->row];
}

static void *visit(void *arg) {
    struct Task *t = arg;
    if (t->nest) {
        struct Task inner = {t->out, 2, 0};
        if (!spawn(&inner)) return 0;
    }
    take_row(t->out + 5 * t->row, 1);
    return t;
}

unsigned owned_once_story(volatile Word *out) {
    take_row(out, 0);
    struct Task first = {out, 1, 1};
    struct Task second = {out, 3, 0};
    if (!spawn(&first) || !spawn(&second)) return 1;
    take_row(out + 20, 1);
    out[25] = a_tid;
    out[26] = b_tid;
    out[27] = recursion;
    out[28] = a_runs;
    out[29] = b_runs;
    out[30] = (unsigned)pthread_once(0, init_a);
    out[31] = (unsigned)pthread_once(&once_retry, 0);
    out[32] = (unsigned)once_a;
    out[33] = (unsigned)once_b;
    out[34] = (unsigned)once_retry;
    return 0;
}

static void init_retry(void) {
    ++attempts;
    retry_tid = pthread_self();
    effect = 0x9abcu;
    if (stall) {
        /* A finite workload that exceeds the explicitly small guest budget. */
        for (Word i = 0; i < 2048; ++i) spin += i;
    }
    completed = 0xdef0u;
}

static void *budget_leaf(void *unused) {
    (void)unused;
    (void)pthread_once(&once_retry, init_retry);
    return 0;
}

unsigned owned_once_interrupt(void) {
    Thread child;
    stall = 1;
    return (unsigned)pthread_create(&child, 0, budget_leaf, 0);
}

void owned_once_retry_probe(volatile Word *out) {
    out[40] = (unsigned)once_retry;
    out[41] = attempts;
    out[42] = effect;
    out[43] = completed;
    out[44] = retry_tid;
    out[45] = spin;
}

unsigned owned_once_finish(void) {
    stall = 0;
    if (pthread_once(&once_retry, init_retry)) return 1;
    return (unsigned)pthread_once(&once_retry, init_retry);
}
