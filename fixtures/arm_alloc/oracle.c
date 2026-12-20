/* Independent native C reference for the valid allocate/write/read/free path.
 * The reference does not imitate the Rust allocator, test invalid calls or
 * use the linker marker DSO. Accesses are within this process's own buffer.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    void *region = malloc(16);
    if (region == NULL) {
        return 2;
    }
    volatile uint32_t *owned = region;
    *owned = 42;
    uint32_t observed = *owned;
    free(region);
    printf("bytes=16 stored=42 loaded=%lu freed=1\n", (unsigned long)observed);
    return observed == 42 ? 0 : 1;
}
