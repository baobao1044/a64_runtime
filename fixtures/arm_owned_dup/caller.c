/* Owned freestanding AArch64 caller: direct named dup, one read-only VFS file. */
typedef long Result;
typedef unsigned long Size;

extern int open(const char *, int, ...);
extern Result read(int, void *, Size);
extern Result lseek(int, Result, int);
extern int close(int);
extern int dup(int);
extern int fcntl(int, int, ...);
extern int *__errno(void);

enum { READ_ONLY = 0, CLOSE_ON_EXEC = 0x80000, SEEK_SET = 0, SEEK_CUR = 1, GET_FD = 1 };
static const char fixture_path[] = "/assets/wave54-owned-dup.txt";

struct Observation {
    volatile Result scalars[30];
    unsigned char reads[8][8];
};

unsigned owned_direct_dup_story(struct Observation *o) {
    int a = open(fixture_path, READ_ONLY | CLOSE_ON_EXEC, 0);
    int b = open(fixture_path, READ_ONLY, 0);
    if (a < 0 || b < 0 || a == b) return 1;
    o->scalars[0] = a;
    o->scalars[1] = b;
    o->scalars[4] = read(a, o->reads[0], 3);
    o->scalars[5] = read(b, o->reads[1], 2);

    int d = dup(a);
    if (d < 0 || d == a || d == b) return 2;
    o->scalars[2] = d;
    o->scalars[24] = fcntl(a, GET_FD, 0L);
    o->scalars[25] = fcntl(d, GET_FD, 0L);
    o->scalars[6] = lseek(d, 0, SEEK_CUR);
    o->scalars[7] = read(d, o->reads[2], 2);
    o->scalars[8] = lseek(a, 0, SEEK_CUR);
    o->scalars[9] = lseek(a, 6, SEEK_SET);
    o->scalars[10] = lseek(d, 0, SEEK_CUR);
    o->scalars[11] = read(b, o->reads[3], 3);

    o->scalars[12] = close(a);
    o->scalars[26] = dup(a);
    o->scalars[27] = *__errno();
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
    o->scalars[28] = dup(-1);
    o->scalars[29] = *__errno();
    return 0;
}
