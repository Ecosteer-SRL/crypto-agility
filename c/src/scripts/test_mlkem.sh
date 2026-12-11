#!/bin/sh

PROGFOLDER="../../build/debug/bin"
CIPHERFOLDER="../../build/debug/lib"

rc=0

for level in 512 768 1024
do
    printf '\nML-KEM-%s\n' "$level"

    "${PROGFOLDER}/test_cipher_provider" \
        --lib "${CIPHERFOLDER}/libmlkem_provider.so" \
        --confstring "level=${level}" \
        --plain "hello dvco" || rc=1
done

exit "$rc"
