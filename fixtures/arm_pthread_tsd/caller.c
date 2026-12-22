/* Owned freestanding AArch64 logical pthread test, with no ELF TLS section. */
typedef unsigned int Key;
typedef unsigned long Thread;
typedef unsigned long U64;

extern int pthread_key_create(Key *, void (*)(void *));
extern int pthread_key_delete(Key);
extern void *pthread_getspecific(Key);
extern int pthread_setspecific(Key, const void *);
extern int pthread_create(Thread *, const void *, void *(*)(void *), void *);
extern int pthread_join(Thread, void **);
extern Thread pthread_self(void);

struct Probe {
    U64 seen[32];
    Key key;
    Key secondary;
    unsigned char markers[8];
    volatile unsigned stamp;
    volatile unsigned spin;
};
struct Child {
    struct Probe *volatile probe;
    volatile unsigned slot;
    volatile unsigned marker;
    volatile unsigned nested;
    volatile unsigned remove_key;
};

static unsigned identity(struct Probe *p, const void *value) {
    if (!value) return 0;
    for (unsigned i = 0; i < 8; ++i) {
        if (value == &p->markers[i]) return i + 1;
    }
    return 99;
}

static void *visit(void *arg);

static int spawn(struct Child *arg) {
    Thread id;
    void *joined = 0;
    if (pthread_create(&id, 0, visit, arg) || pthread_join(id, &joined)) return 0;
    return joined == arg->probe && id == arg->probe->seen[arg->slot];
}

static void *visit(void *arg) {
    struct Child *child = arg;
    struct Probe *p = child->probe;
    unsigned row = child->slot;
    p->seen[row] = pthread_self();
    p->seen[row + 1] = identity(p, pthread_getspecific(p->key));
    if (child->marker && pthread_setspecific(p->key, &p->markers[child->marker - 1])) return 0;
    p->seen[row + 2] = identity(p, pthread_getspecific(p->key));
    if (child->nested) {
        struct Child inner = {p, 10, 4, 0, 0};
        if (!spawn(&inner)) return 0;
        p->seen[13] = identity(p, pthread_getspecific(p->key));
    }
    if (child->remove_key) {
        p->seen[22] = identity(p, pthread_getspecific(p->secondary));
        if (pthread_key_delete(p->secondary)) return 0;
    }
    return p;
}

static void owned_destructor(void *arg) {
    (void)arg;
}

unsigned owned_tsd_story(struct Probe *p) {
    p->seen[0] = pthread_self();
    if (pthread_key_create(&p->key, 0) || pthread_key_create(&p->secondary, 0)) return 1;
    p->seen[1] = identity(p, pthread_getspecific(p->key));
    if (pthread_setspecific(p->key, &p->markers[0])
        || pthread_setspecific(p->secondary, &p->markers[6])) return 2;
    p->seen[2] = identity(p, pthread_getspecific(p->key));
    struct Child sibling_a = {p, 3, 2, 0, 0};
    if (!spawn(&sibling_a)) return 3;
    p->seen[6] = identity(p, pthread_getspecific(p->key));
    struct Child outer = {p, 7, 3, 1, 0};
    if (!spawn(&outer)) return 4;
    p->seen[14] = identity(p, pthread_getspecific(p->key));
    struct Child sibling_b = {p, 15, 5, 0, 0};
    if (!spawn(&sibling_b)) return 5;
    p->seen[18] = identity(p, pthread_getspecific(p->key));
    struct Child later = {p, 19, 0, 0, 1};
    if (!spawn(&later)) return 6;
    p->seen[23] = identity(p, pthread_getspecific(p->key));
    if (pthread_setspecific(p->key, 0)) return 7;
    p->seen[24] = identity(p, pthread_getspecific(p->key));
    if (pthread_key_delete(p->key) || pthread_key_create(&p->key, 0)) return 8;
    p->seen[25] = identity(p, pthread_getspecific(p->key));
    if (pthread_setspecific(p->key, &p->markers[5])) return 9;
    p->seen[26] = identity(p, pthread_getspecific(p->key));
    if (pthread_key_delete(p->key)) return 10;
    Key callback_key = 0xaa55aa55u;
    p->seen[27] = (unsigned)pthread_key_create(&callback_key, owned_destructor);
    p->seen[28] = callback_key;
    if (p->seen[27] == 0 && pthread_key_delete(callback_key)) return 11;
    p->seen[29] = pthread_self();
    return 0;
}

unsigned owned_tsd_capacity(void) {
    Key keys[128], extra;
    for (unsigned i = 0; i < 128; ++i) {
        if (pthread_key_create(&keys[i], 0)) return 1;
    }
    if (pthread_key_create(&extra, 0) != 11) return 2;
    if (pthread_key_delete(keys[0]) || pthread_key_create(&keys[0], 0)) return 3;
    if (pthread_getspecific(keys[0])) return 4;
    for (unsigned i = 0; i < 128; ++i) {
        if (pthread_key_delete(keys[i])) return 5;
    }
    return 0;
}

unsigned owned_tsd_budget_setup(struct Probe *p) {
    if (pthread_key_create(&p->key, 0)) return 1;
    return (unsigned)pthread_setspecific(p->key, &p->markers[0]);
}

static void *budget_leaf(void *arg) {
    struct Probe *p = arg;
    if (pthread_setspecific(p->key, &p->markers[1])) return 0;
    p->stamp = 0xaa77;
    for (unsigned i = 0; i < 1024; ++i) p->spin += i;
    return p;
}

unsigned owned_tsd_interrupt(struct Probe *p) {
    Thread child;
    return (unsigned)pthread_create(&child, 0, budget_leaf, p);
}

unsigned owned_tsd_budget_cleanup(struct Probe *p) {
    unsigned marker = identity(p, pthread_getspecific(p->key));
    if (pthread_key_delete(p->key)) return 99;
    return marker;
}
