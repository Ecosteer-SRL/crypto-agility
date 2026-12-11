#!/bin/sh

PROGFOLDER="../../build/debug/bin"
CIPHERFOLDER="../../build/debug/lib"

for LEVEL in 512 768 1024
do
    printf '\n=== ML-KEM-%s ===\n' "${LEVEL}"

    "${PROGFOLDER}/probe_cipher_provider" \
        --lib "${CIPHERFOLDER}/libmlkem_provider.so" \
        --confstring "level=${LEVEL}" || exit $?
done
