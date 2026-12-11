#!/bin/sh

PROGFOLDER="../../build/debug/bin"
CIPHERFOLDER="../../build/debug/lib"

${PROGFOLDER}/probe_cipher_provider \
--lib ${CIPHERFOLDER}/libchacha20_poly1305_provider.so \
--confstring "key=0x00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF" \
--plain "hello dvco running on psoc" \
--aad "aadangraz"

# chacha20 16-byte key
