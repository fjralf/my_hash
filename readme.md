# my_hash64

## Quick Start

```c
#include <stdio.h>
#include <stdint.h>
#include "my_hash.h"

int main(void) {
    const char *msg = "hey bit*h";
    uint64_t h = my_hash_hash64(msg, 15, 0);
    printf("0x%016llx\n", (unsigned long long)h);
    return 0;
}
```
