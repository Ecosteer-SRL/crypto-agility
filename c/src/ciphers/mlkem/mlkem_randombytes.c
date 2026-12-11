#include <stdint.h>
#include <stddef.h>
#include <limits.h>
#include <openssl/rand.h>

int randombytes
(
    uint8_t *out
,   size_t outlen
)
{
    if (outlen > INT_MAX)
        return -1;

    return RAND_priv_bytes(out, (int)outlen) == 1 ? 0 : -1;
}

