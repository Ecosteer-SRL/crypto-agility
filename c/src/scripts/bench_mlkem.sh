#!/bin/sh

PROGFOLDER="../../build/release/bin"
CIPHERFOLDER="../../build/release/lib"

ITERS=${ITERS:-100000}

for LEVEL in 512 768 1024
do
    printf '\n=== ML-KEM-%s ===\n' "${LEVEL}"

    "${PROGFOLDER}/bench_cipher_provider" \
        --cipher "${CIPHERFOLDER}/libmlkem_provider.so" \
        --confstring "level=${LEVEL}" \
        --iters "${ITERS}" || exit $?
done
