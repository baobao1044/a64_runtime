/* Owned freestanding AArch64 caller: one sandbox-owned, read-only VFS path. */
typedef long Result;
typedef unsigned long Size;

extern int open(const char *, int, ...);
extern Result read(int, void *, Size);
extern Result lseek(int, Result, int);
extern int close(int);
extern Result syscall(Result, ...);

enum { READ_ONLY = 0, SEEK_SET = 0, SEEK_CUR = 1, AARCH64_DUP = 23 };
static const char fixture_path[] = "/assets/wave53-owned-vfs.txt";

struct Observation {
    volatile Result scalars[24];
    unsigned char reads[8][8];
};

unsigned owned_vfs_cursor_story(struct Observation *o) {
    int a = open(fixture_path, READ_ONLY, 0);
    int b = open(fixture_path, READ_ONLY, 0);
    if (a < 0 || b < 0 || a == b) return 1;
    o->scalars[0] = a;
    o->scalars[1] = b;
    o->scalars[4] = read(a, o->reads[0], 3);
    o->scalars[5] = read(b, o->reads[1], 2);

    /* The existing bridge exposes dup via its standard syscall PLT. */
    Result alias = syscall(AARCH64_DUP, (Result)a, 0L, 0L, 0L, 0L, 0L);
    if (alias < 0 || alias == a || alias == b) return 2;
    int d = (int)alias;
    o->scalars[2] = alias;
    o->scalars[6] = lseek(d, 0, SEEK_CUR);
    o->scalars[7] = read(d, o->reads[2], 2);
    o->scalars[8] = lseek(a, 0, SEEK_CUR);
    o->scalars[9] = lseek(a, 6, SEEK_SET);
    o->scalars[10] = lseek(d, 0, SEEK_CUR);
    o->scalars[11] = read(b, o->reads[3], 3);

    o->scalars[12] = close(a);
    o->scalars[13] = read(d, o->reads[4], 6);
    o->scalars[14] = lseek(d, 0, SEEK_CUR);
    o->scalars[15] = read(d, o->reads[5], 2);
    o->scalars[16] = read(d, o->reads[6], 2);
    o->scalars[17] = lseek(b, 0, SEEK_CUR);
    o->scalars[18] = close(d);
    o->scalars[19] = close(b);

    int fresh = open(fixture_path, READ_ONLY, 0);
    if (fresh < 0) return 3;
    o->scalars[3] = fresh;
    o->scalars[20] = lseek(fresh, 0, SEEK_CUR);
    o->scalars[21] = read(fresh, o->reads[7], 4);
    o->scalars[22] = lseek(fresh, 0, SEEK_CUR);
    o->scalars[23] = close(fresh);
    return 0;
}
