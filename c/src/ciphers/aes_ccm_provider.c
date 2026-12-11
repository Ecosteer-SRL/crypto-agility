// SPDX-FileCopyrightText: 2026 Daniel Grazioli (graz)
// SPDX-FileCopyrightText: 2026 Ecosteer srl
// SPDX-License-Identifier: MIT
// ver: 2.0 2026-10-23

//  ver: 2.0
//  capability_flag added


// conf:
//   keybits=128|192|256          optional, default=256
//   key=0x...                    optional, fixed initial key, must match keybits
//
// rules:
//   - unsupported keys => error
//   - if key is omitted, rotate() must generate the runtime key
//   - nonce is generated internally per encrypt()

//  ver 1.2     23/07/2026
//  memcmp -> CRYPTO_memcmp

//  ver 1.1     21/07/2026
//  added AEAD aad support


#include "ciphers/cipher_provider.h"
#define DVCO_CIPHER_ID  7u

#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>

#include <openssl/evp.h>
#include <openssl/rand.h>

// --------------------------------------------------------------------------
// AES-CCM provider - internal constants
// --------------------------------------------------------------------------

#define DVCO_AESCCM_PROVIDER_NAME        "aes-ccm"
#define DVCO_AESCCM_PROVIDER_VERSION     "1.1"
#define DVCO_AESCCM_PROVIDER_DESC        "DVCO AES-CCM cipher provider"

#define DVCO_AESCCM_BLOCK_SIZE           1u
#define DVCO_AESCCM_NONCE_LEN            12u
#define DVCO_AESCCM_TAG_LEN              16u
#define DVCO_AESCCM_KEY_LEN_DEFAULT      32u   // default = AES-256
#define DVCO_AESCCM_SHAREABLE_HDR_LEN    2u    // [key_len_be:2][key:key_len]

// With a 12-byte CCM nonce, the message-length field is 3 bytes,
// limiting each plaintext or ciphertext to 2^24 - 1 bytes.
#define DVCO_AESCCM_MAX_MESSAGE_LEN ((size_t)0xFFFFFFu)

// --------------------------------------------------------------------------
// Opaque ctx implementation
// --------------------------------------------------------------------------

typedef struct aesccm_cipher_ctx_s {
    dvco_selector_t cid;

    uint8_t key[32];
    size_t  key_len;       // 16 / 24 / 32 when active
    size_t  pref_key_len;  // desired rotate() output: 16 / 24 / 32

    int     is_active;     // 0 = no usable key yet, 1 = ready

    char    last_err[160];
} aesccm_cipher_ctx_t;

static aesccm_cipher_ctx_t *aesccm_ctx_from_opaque(dvco_cipher_ctx_t *ctx) {
    return (aesccm_cipher_ctx_t *)ctx;
}

// --------------------------------------------------------------------------
// Internal helpers
// --------------------------------------------------------------------------

static void aesccm_set_error(aesccm_cipher_ctx_t *ctx, const char *msg) {
    if (ctx == NULL) {
        return;
    }

    if (msg == NULL) {
        ctx->last_err[0] = '\0';
        return;
    }

    strncpy(ctx->last_err, msg, sizeof(ctx->last_err) - 1u);
    ctx->last_err[sizeof(ctx->last_err) - 1u] = '\0';
}

static void aesccm_secure_zero(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n-- > 0u) {
        *vp++ = 0u;
    }
}

static void u16_to_be(uint16_t v, uint8_t out[2]) {
    out[0] = (uint8_t)((v >> 8) & 0xFFu);
    out[1] = (uint8_t)(v & 0xFFu);
}

static uint16_t u16_from_be(const uint8_t in[2]) {
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

static int aesccm_key_len_is_valid(size_t key_len) {
    return (key_len == 16u || key_len == 24u || key_len == 32u);
}

static size_t aesccm_keybits_to_keylen(unsigned long keybits) {
    switch (keybits) {
        case 128ul: return 16u;
        case 192ul: return 24u;
        case 256ul: return 32u;
        default:    return 0u;
    }
}

static const EVP_CIPHER *aesccm_select_evp_cipher(const aesccm_cipher_ctx_t *ctx) {
    if (ctx == NULL) {
        return NULL;
    }

    switch (ctx->key_len) {
        case 16u: return EVP_aes_128_ccm();
        case 24u: return EVP_aes_192_ccm();
        case 32u: return EVP_aes_256_ccm();
        default:  return NULL;
    }
}

static int aesccm_parse_ulong(const char *s, unsigned long *out) {
    char *endp;
    unsigned long v;

    if (s == NULL || out == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    endp = NULL;
    v = strtoul(s, &endp, 10);
    if (endp == s || *endp != '\0') {
        return DVCO_CP_ERR_PARSE;
    }

    *out = v;
    return DVCO_CP_OK;
}

static int aesccm_parse_hex_key(
    aesccm_cipher_ctx_t *ctx,
    const uint8_t *data,
    size_t len,
    int err_code_on_parse
) {
    size_t i;
    size_t hex_len;
    size_t out_len;

    if (ctx == NULL || data == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (len < 3u || data[0] != '0' || (data[1] != 'x' && data[1] != 'X')) {
        aesccm_set_error(ctx, "invalid key format: expected 0x-prefixed hex string");
        return err_code_on_parse;
    }

    hex_len = len - 2u;
    if ((hex_len % 2u) != 0u) {
        aesccm_set_error(ctx, "invalid hex key length");
        return err_code_on_parse;
    }

    out_len = hex_len / 2u;
    if (!aesccm_key_len_is_valid(out_len)) {
        aesccm_set_error(ctx, "hex key length must be 16, 24 or 32 bytes");
        return err_code_on_parse;
    }

    for (i = 0u; i < out_len; i++) {
        int hi;
        int lo;
        int c_hi;
        int c_lo;

        c_hi = (int)data[2u + (i * 2u)];
        c_lo = (int)data[2u + (i * 2u) + 1u];

        if (c_hi >= '0' && c_hi <= '9') {
            hi = c_hi - '0';
        } else if (c_hi >= 'a' && c_hi <= 'f') {
            hi = 10 + (c_hi - 'a');
        } else if (c_hi >= 'A' && c_hi <= 'F') {
            hi = 10 + (c_hi - 'A');
        } else {
            aesccm_set_error(ctx, "invalid hex digit in key");
            return err_code_on_parse;
        }

        if (c_lo >= '0' && c_lo <= '9') {
            lo = c_lo - '0';
        } else if (c_lo >= 'a' && c_lo <= 'f') {
            lo = 10 + (c_lo - 'a');
        } else if (c_lo >= 'A' && c_lo <= 'F') {
            lo = 10 + (c_lo - 'A');
        } else {
            aesccm_set_error(ctx, "invalid hex digit in key");
            return err_code_on_parse;
        }

        ctx->key[i] = (uint8_t)((hi << 4) | lo);
    }

    ctx->key_len = out_len;
    return DVCO_CP_OK;
}

static int aesccm_load_cfg(
    aesccm_cipher_ctx_t *ctx,
    const dvco_kv_t *cfg,
    size_t cfg_count
) {
    size_t i;
    int saw_keybits = 0;
    int saw_key = 0;

    if (ctx == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    for (i = 0u; i < cfg_count; i++) {
        const char *k;
        const char *v;

        k = cfg[i].key;
        v = cfg[i].value;

        if (k == NULL || v == NULL) {
            aesccm_set_error(ctx, "config contains NULL key/value");
            return DVCO_CP_ERR_CONFIG;
        }

        if (strcmp(k, "keybits") == 0) {
            unsigned long bits;
            size_t key_len;
            int rc;

            rc = aesccm_parse_ulong(v, &bits);
            if (rc != DVCO_CP_OK) {
                aesccm_set_error(ctx, "invalid keybits value");
                return DVCO_CP_ERR_CONFIG;
            }

            key_len = aesccm_keybits_to_keylen(bits);
            if (!aesccm_key_len_is_valid(key_len)) {
                aesccm_set_error(ctx, "keybits must be 128, 192 or 256");
                return DVCO_CP_ERR_CONFIG;
            }

            ctx->pref_key_len = key_len;
            saw_keybits = 1;
            continue;
        }

        if (strcmp(k, "key") == 0) {
            int rc;

            rc = aesccm_parse_hex_key(
                ctx,
                (const uint8_t *)v,
                strlen(v),
                DVCO_CP_ERR_CONFIG
            );
            if (rc != DVCO_CP_OK) {
                return rc;
            }

            saw_key = 1;
            continue;
        }

        aesccm_set_error(ctx, "unsupported config key");
        return DVCO_CP_ERR_CONFIG;
    }

    if (!saw_keybits && ctx->pref_key_len == 0u) {
        ctx->pref_key_len = DVCO_AESCCM_KEY_LEN_DEFAULT;
    }

    if (!aesccm_key_len_is_valid(ctx->pref_key_len)) {
        aesccm_set_error(ctx, "invalid preferred AES key length");
        return DVCO_CP_ERR_CONFIG;
    }

    if (saw_key) {
        if (ctx->key_len != ctx->pref_key_len) {
            aesccm_set_error(ctx, "provided key length does not match keybits");
            return DVCO_CP_ERR_CONFIG;
        }

        ctx->is_active = 1;
        return DVCO_CP_OK;
    }

    (void)saw_keybits;
    return DVCO_CP_OK;
}

// --------------------------------------------------------------------------
// Provider API implementation
// --------------------------------------------------------------------------

static int aesccm_get_info(dvco_cipher_provider_info_t *out_info)
{
    if (out_info == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    memset(out_info, 0, sizeof(*out_info));

    out_info->abi_major         = DVCO_CIPHER_PROVIDER_API_VERSION_MAJOR;
    out_info->abi_minor         = DVCO_CIPHER_PROVIDER_API_VERSION_MINOR;
    out_info->provider_name     = DVCO_AESCCM_PROVIDER_NAME;
    out_info->provider_version  = DVCO_AESCCM_PROVIDER_VERSION;
    out_info->provider_desc     = DVCO_AESCCM_PROVIDER_DESC;
    out_info->cid               = DVCO_CIPHER_ID;
    out_info->pad_apply         = false;
    out_info->pad_block_size    = DVCO_AESCCM_BLOCK_SIZE;
    out_info->category_flags    = CRAG_PROVIDER_CATEGORY_SYMMETRIC;
    out_info->capability_flags  = UINT64_C(0);      // cleartext does not require any further integrity check

    return DVCO_CP_OK;
}

static int aesccm_create(const dvco_kv_t *cfg, size_t cfg_count, dvco_cipher_ctx_t **out_ctx) {
    aesccm_cipher_ctx_t *ctx;
    int rc;

    if (out_ctx == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    *out_ctx = NULL;

    ctx = (aesccm_cipher_ctx_t *)calloc(1u, sizeof(*ctx));
    if (ctx == NULL) {
        return DVCO_CP_ERR_ALLOC;
    }

    ctx->cid          = DVCO_CIPHER_ID;
    ctx->pref_key_len = DVCO_AESCCM_KEY_LEN_DEFAULT;
    ctx->key_len      = 0u;
    ctx->is_active    = 0;
    aesccm_set_error(ctx, NULL);

    rc = aesccm_load_cfg(ctx, cfg, cfg_count);
    if (rc != DVCO_CP_OK) {
        aesccm_secure_zero(ctx, sizeof(*ctx));
        free(ctx);
        return rc;
    }

    *out_ctx = (dvco_cipher_ctx_t *)ctx;
    return DVCO_CP_OK;
}

static void aesccm_destroy(dvco_cipher_ctx_t *ctx) {
    aesccm_cipher_ctx_t *a = aesccm_ctx_from_opaque(ctx);

    if (a == NULL) {
        return;
    }

    aesccm_secure_zero(a, sizeof(*a));
    free(a);
}

static int aesccm_reset(dvco_cipher_ctx_t *ctx) {
    aesccm_cipher_ctx_t *a = aesccm_ctx_from_opaque(ctx);

    if (a == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    aesccm_set_error(a, NULL);
    return DVCO_CP_OK;
}

static int aesccm_rotate(dvco_cipher_ctx_t *ctx) {
    aesccm_cipher_ctx_t *a = aesccm_ctx_from_opaque(ctx);
    size_t key_len;

    if (a == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    aesccm_set_error(a, NULL);

    key_len = a->pref_key_len;
    if (!aesccm_key_len_is_valid(key_len)) {
        aesccm_set_error(a, "invalid preferred AES key length");
        return DVCO_CP_ERR_BAD_STATE;
    }

    aesccm_secure_zero(a->key, sizeof(a->key));

    if (RAND_bytes(a->key, (int)key_len) != 1) {
        aesccm_set_error(a, "RAND_bytes failed during rotate");
        a->key_len = 0u;
        a->is_active = 0;
        return DVCO_CP_ERR_CRYPTO;
    }

    a->key_len   = key_len;
    a->is_active = 1;

    return DVCO_CP_OK;
}

static int aesccm_serialize_shareable(dvco_cipher_ctx_t *ctx, dvco_buf_t *out) {
    aesccm_cipher_ctx_t *a = aesccm_ctx_from_opaque(ctx);
    size_t needed;

    if (a == NULL || out == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (!a->is_active || !aesccm_key_len_is_valid(a->key_len)) {
        aesccm_set_error(a, "provider is not active; rotate or deserialize_shareable first");
        return DVCO_CP_ERR_BAD_STATE;
    }

    needed = DVCO_AESCCM_SHAREABLE_HDR_LEN + a->key_len;

    if (out->data == NULL) {
        out->len = needed;
        return DVCO_CP_OK;
    }

    if (out->cap < needed) {
        out->len = needed;
        return DVCO_CP_ERR_BUFFER_TOO_SMALL;
    }

    u16_to_be((uint16_t)a->key_len, &out->data[0]);
    memcpy(&out->data[DVCO_AESCCM_SHAREABLE_HDR_LEN], a->key, a->key_len);
    out->len = needed;

    return DVCO_CP_OK;
}

static int aesccm_deserialize_shareable(
    dvco_cipher_ctx_t *ctx,
    const uint8_t *in_data,
    size_t in_len
) {
    aesccm_cipher_ctx_t *a = aesccm_ctx_from_opaque(ctx);
    uint16_t declared_len;
    size_t expected_len;

    if (a == NULL || in_data == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (in_len < DVCO_AESCCM_SHAREABLE_HDR_LEN) {
        aesccm_set_error(a, "shareable blob too short");
        return DVCO_CP_ERR_PARSE;
    }

    declared_len = u16_from_be(&in_data[0]);
    if (!aesccm_key_len_is_valid((size_t)declared_len)) {
        aesccm_set_error(a, "invalid AES key length in shareable blob");
        return DVCO_CP_ERR_PARSE;
    }

    expected_len = DVCO_AESCCM_SHAREABLE_HDR_LEN + (size_t)declared_len;
    if (in_len != expected_len) {
        aesccm_set_error(a, "shareable blob length mismatch");
        return DVCO_CP_ERR_PARSE;
    }

    aesccm_secure_zero(a->key, sizeof(a->key));
    memcpy(a->key, &in_data[DVCO_AESCCM_SHAREABLE_HDR_LEN], (size_t)declared_len);
    a->key_len = (size_t)declared_len;

    // IMPORTANT:
    // pref_key_len is a local configuration preference used by rotate().
    // It must NOT be overwritten by shareable state received from outside.
    a->is_active = 1;
    aesccm_set_error(a, NULL);

    return DVCO_CP_OK;
}

static int aesccm_compare_shareable(
    dvco_cipher_ctx_t *ctx,
    const uint8_t *blob,
    size_t blob_len
) {
    aesccm_cipher_ctx_t *a = aesccm_ctx_from_opaque(ctx);
    uint16_t declared_len;
    size_t expected_len;

    if (a == NULL || blob == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (!a->is_active || !aesccm_key_len_is_valid(a->key_len)) {
        aesccm_set_error(a, "provider is not active; rotate or deserialize_shareable first");
        return DVCO_CP_ERR_BAD_STATE;
    }

    if (blob_len < DVCO_AESCCM_SHAREABLE_HDR_LEN) {
        aesccm_set_error(a, "shareable blob too short");
        return DVCO_CP_ERR_PARSE;
    }

    declared_len = u16_from_be(&blob[0]);
    if (!aesccm_key_len_is_valid((size_t)declared_len)) {
        aesccm_set_error(a, "invalid AES key length in shareable blob");
        return DVCO_CP_ERR_PARSE;
    }

    expected_len = DVCO_AESCCM_SHAREABLE_HDR_LEN + (size_t)declared_len;
    if (blob_len != expected_len) {
        aesccm_set_error(a, "shareable blob length mismatch");
        return DVCO_CP_ERR_PARSE;
    }

    if ((size_t)declared_len != a->key_len) {
        aesccm_set_error(a, "shareable key length mismatch");
        return DVCO_CP_ERR_PARSE;
    }

    // Use constant-time comparison: memcmp() would leak key bytes via response-time differences to an attacker-controlled blob.
    if (CRYPTO_memcmp(&blob[DVCO_AESCCM_SHAREABLE_HDR_LEN], a->key, a->key_len) != 0) {
        aesccm_set_error(a, "shareable blob content mismatch");
        return DVCO_CP_ERR_PARSE;
    }

    return DVCO_CP_OK;
}

static int aesccm_serialize_private(dvco_cipher_ctx_t *ctx, dvco_buf_t *out) {
    return aesccm_serialize_shareable(ctx, out);
}

static int aesccm_deserialize_private(dvco_cipher_ctx_t *ctx, const uint8_t *in_data, size_t in_len) {
    return aesccm_deserialize_shareable(ctx, in_data, in_len);
}

static int aesccm_compare_private(
    dvco_cipher_ctx_t *ctx,
    const uint8_t *blob,
    size_t blob_len
) {
    return aesccm_compare_shareable(ctx, blob, blob_len);
}

static int aesccm_encrypt
(
    dvco_cipher_ctx_t *ctx,
    const uint8_t *in_data,
    size_t in_len,
    const uint8_t *aad,
    size_t aad_len,
    dvco_buf_t *out
) 
{
    aesccm_cipher_ctx_t *a = aesccm_ctx_from_opaque(ctx);
    const EVP_CIPHER *cipher;
    EVP_CIPHER_CTX *evp = NULL;
    uint8_t nonce[DVCO_AESCCM_NONCE_LEN];
    uint8_t tag[DVCO_AESCCM_TAG_LEN];
    size_t needed;
    size_t ct_off;
    int tmp_len = 0;
    int outl1 = 0;
    int outl2 = 0;
    int rc = DVCO_CP_ERR_CRYPTO;
    int aad_outl = 0;
    uint8_t empty_payload = 0u;
    const uint8_t *payload;



    if (a == NULL || out == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (!a->is_active) {
        aesccm_set_error(a, "provider is not active; rotate or deserialize_shareable first");
        return DVCO_CP_ERR_BAD_STATE;
    }

    if ((in_len > 0u) && (in_data == NULL)) {
        aesccm_set_error(a, "encrypt input is NULL");
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (in_len > DVCO_AESCCM_MAX_MESSAGE_LEN)
    {
        aesccm_set_error(a, "plaintext exceeds AES-CCM nonce-dependent limit");
        return DVCO_CP_ERR_INVALID_ARG;
    }    

    if (aad == NULL && aad_len > 0u)
    {
        aesccm_set_error(a, "AAD is NULL with non-zero length");
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (aad_len > (size_t)INT_MAX || in_len > (size_t)INT_MAX)
    {
        aesccm_set_error(a, "AAD or plaintext length exceeds OpenSSL limit");
        return DVCO_CP_ERR_INVALID_ARG;
    }    


    cipher = aesccm_select_evp_cipher(a);
    if (cipher == NULL) {
        aesccm_set_error(a, "invalid AES-CCM state");
        return DVCO_CP_ERR_BAD_STATE;
    }

    // Provider-owned frame:
    // [nonce_len:1][nonce:12][ciphertext:in_len][tag:16]
    needed = 1u + DVCO_AESCCM_NONCE_LEN + in_len + DVCO_AESCCM_TAG_LEN;

    if (out->data == NULL) {
        out->len = needed;
        return DVCO_CP_OK;
    }

    if (out->cap < needed) {
        out->len = needed;
        return DVCO_CP_ERR_BUFFER_TOO_SMALL;
    }

    out->len = 0u;

    if (RAND_bytes(nonce, (int)sizeof(nonce)) != 1) {
        aesccm_set_error(a, "RAND_bytes failed");
        return DVCO_CP_ERR_CRYPTO;
    }

    // Allocate the OpenSSL cipher context and fail cleanly if allocation fails.
    evp = EVP_CIPHER_CTX_new();
    if (evp == NULL) {
        aesccm_set_error(a, "EVP_CIPHER_CTX_new failed");
        aesccm_secure_zero(nonce, sizeof(nonce));
        return DVCO_CP_ERR_ALLOC;
    }

    // Initialize the AES-CCM cipher context without installing the key or nonce yet.
    if (EVP_EncryptInit_ex(evp, cipher, NULL, NULL, NULL) != 1) {
        aesccm_set_error(a, "EVP_EncryptInit_ex failed");
        goto done;
    }

    // Configure the AES-CCM nonce length before installing the key and nonce.
    if (EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_CCM_SET_IVLEN, (int)DVCO_AESCCM_NONCE_LEN, NULL) != 1) {
        aesccm_set_error(a, "EVP_CTRL_CCM_SET_IVLEN failed");
        goto done;
    }

    // Configure the AES-CCM authentication tag length before installing the key and nonce.
    if (EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_CCM_SET_TAG, (int)DVCO_AESCCM_TAG_LEN, NULL) != 1) {
        aesccm_set_error(a, "EVP_CTRL_CCM_SET_TAG failed");
        goto done;
    }

    // Install the AES key and nonce into the configured CCM context.
    if (EVP_EncryptInit_ex(evp, NULL, NULL, a->key, nonce) != 1) {
        aesccm_set_error(a, "EVP_EncryptInit_ex key/nonce failed");
        goto done;
    }

    // CCM-specific requirement:
    // CCM requires the complete plaintext length before processing AAD or payload.
    // With input and output set to NULL, this call declares the length only.    
    if (EVP_EncryptUpdate(evp, NULL, &tmp_len, NULL, (int)in_len) != 1) {
        aesccm_set_error(a, "EVP_EncryptUpdate length declaration failed");
        goto done;
    }

    if (aad_len > 0u)
    {
        // Authenticate the AAD without producing ciphertext output.
        if (EVP_EncryptUpdate(
                evp,
                NULL,
                &aad_outl,
                aad,
                (int)aad_len
            ) != 1)
        {
            aesccm_set_error(a, "EVP_EncryptUpdate(AAD) failed");
            goto done;
        }
    }    

    out->data[0] = (uint8_t)DVCO_AESCCM_NONCE_LEN;
    memcpy(&out->data[1], nonce, DVCO_AESCCM_NONCE_LEN);
    ct_off = 1u + DVCO_AESCCM_NONCE_LEN;

    payload = (in_data != NULL) ? in_data : &empty_payload;

    // Encrypt the plaintext payload and write the ciphertext into the output frame.
    if (EVP_EncryptUpdate(
            evp,
            &out->data[ct_off],
            &outl1,
            payload,
            (int)in_len
        ) != 1)
    {
        aesccm_set_error(a, "EVP_EncryptUpdate failed");
        goto done;
    }


    // Finalize AES-CCM encryption and write any remaining ciphertext bytes.
    if (EVP_EncryptFinal_ex(
            evp,
            &out->data[ct_off + (size_t)outl1],
            &outl2) != 1) {
        aesccm_set_error(a, "EVP_EncryptFinal_ex failed");
        goto done;
    }

    if (EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_CCM_GET_TAG, (int)DVCO_AESCCM_TAG_LEN, tag) != 1) {
        aesccm_set_error(a, "EVP_CTRL_CCM_GET_TAG failed");
        goto done;
    }

    memcpy(&out->data[ct_off + (size_t)outl1 + (size_t)outl2], tag, DVCO_AESCCM_TAG_LEN);
    out->len = ct_off + (size_t)outl1 + (size_t)outl2 + DVCO_AESCCM_TAG_LEN;
    rc = DVCO_CP_OK;

 done:
    if (evp != NULL) {
        EVP_CIPHER_CTX_free(evp);
    }
    aesccm_secure_zero(nonce, sizeof(nonce));
    aesccm_secure_zero(tag, sizeof(tag));
    return rc;
}

static int aesccm_decrypt
(
    dvco_cipher_ctx_t *ctx,
    const uint8_t *in_data,
    size_t in_len,
    const uint8_t *aad,
    size_t aad_len,
    dvco_buf_t *out
) 
{
    aesccm_cipher_ctx_t *a = aesccm_ctx_from_opaque(ctx);
    const EVP_CIPHER *cipher;
    EVP_CIPHER_CTX *evp = NULL;
    uint8_t nonce_len;
    const uint8_t *nonce;
    const uint8_t *ct;
    const uint8_t *tag;
    size_t ct_len;
    size_t needed;
    int tmp_len = 0;
    int outl1 = 0;
    int outl2 = 0;
    int rc = DVCO_CP_ERR_CRYPTO;
    int aad_outl = 0;

    if (a == NULL || out == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (!a->is_active) {
        aesccm_set_error(a, "provider is not active; rotate or deserialize_shareable first");
        return DVCO_CP_ERR_BAD_STATE;
    }

    if (in_data == NULL) {
        aesccm_set_error(a, "decrypt input is NULL");
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (aad == NULL && aad_len > 0u)
    {
        aesccm_set_error(a, "AAD is NULL with non-zero length");
        return DVCO_CP_ERR_INVALID_ARG;
    }


    cipher = aesccm_select_evp_cipher(a);
    if (cipher == NULL) {
        aesccm_set_error(a, "invalid AES-CCM state");
        return DVCO_CP_ERR_BAD_STATE;
    }

    if (in_len < (1u + DVCO_AESCCM_NONCE_LEN + DVCO_AESCCM_TAG_LEN)) {
        aesccm_set_error(a, "ciphertext too short");
        return DVCO_CP_ERR_PARSE;
    }

    nonce_len = in_data[0];
    if (nonce_len != DVCO_AESCCM_NONCE_LEN) {
        aesccm_set_error(a, "invalid nonce length");
        return DVCO_CP_ERR_PARSE;
    }

    nonce = &in_data[1];
    ct = &in_data[1u + (size_t)nonce_len];
    ct_len = in_len - 1u - (size_t)nonce_len - DVCO_AESCCM_TAG_LEN;
    tag = &in_data[in_len - DVCO_AESCCM_TAG_LEN];

    if (ct_len > DVCO_AESCCM_MAX_MESSAGE_LEN)
    {
        aesccm_set_error(a, "ciphertext exceeds AES-CCM nonce-dependent limit");
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (aad_len > (size_t)INT_MAX || ct_len > (size_t)INT_MAX)
    {
        aesccm_set_error(a, "AAD or ciphertext length exceeds OpenSSL limit");
        return DVCO_CP_ERR_INVALID_ARG;
    }    

    needed = ct_len;

    if (out->data == NULL) {
        out->len = needed;
        return DVCO_CP_OK;
    }

    if (out->cap < needed) {
        out->len = needed;
        return DVCO_CP_ERR_BUFFER_TOO_SMALL;
    }

    out->len = 0u;

    evp = EVP_CIPHER_CTX_new();
    if (evp == NULL) {
        aesccm_set_error(a, "EVP_CIPHER_CTX_new failed");
        return DVCO_CP_ERR_ALLOC;
    }

    if (EVP_DecryptInit_ex(evp, cipher, NULL, NULL, NULL) != 1) {
        aesccm_set_error(a, "EVP_DecryptInit_ex failed");
        goto done;
    }

    if (EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_CCM_SET_IVLEN, (int)nonce_len, NULL) != 1) {
        aesccm_set_error(a, "EVP_CTRL_CCM_SET_IVLEN failed");
        goto done;
    }

    if (EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_CCM_SET_TAG, (int)DVCO_AESCCM_TAG_LEN, (void *)tag) != 1) {
        aesccm_set_error(a, "EVP_CTRL_CCM_SET_TAG failed");
        goto done;
    }

    if (EVP_DecryptInit_ex(evp, NULL, NULL, a->key, nonce) != 1) {
        aesccm_set_error(a, "EVP_DecryptInit_ex key/nonce failed");
        goto done;
    }

    // CCM-specific requirement:
    // OpenSSL must receive the total ciphertext/plaintext length before payload bytes.
    if (EVP_DecryptUpdate(evp, NULL, &tmp_len, NULL, (int)ct_len) != 1) {
        aesccm_set_error(a, "EVP_DecryptUpdate length declaration failed");
        goto done;
    }

    if (aad_len > 0u)
    {
        if (EVP_DecryptUpdate(
                evp,
                NULL,
                &aad_outl,
                aad,
                (int)aad_len
            ) != 1)
        {
            aesccm_set_error(a, "EVP_DecryptUpdate(AAD) failed");
            goto done;
        }
    }    

    if (EVP_DecryptUpdate(
            evp,
            out->data,
            &outl1,
            ct,
            (int)ct_len) != 1) {
        aesccm_set_error(a, "AES-CCM authentication failed");
        rc = DVCO_CP_ERR_CRYPTO;
        goto done;
    }

    if (EVP_DecryptFinal_ex(
            evp,
            &out->data[(size_t)outl1],
            &outl2) != 1) {
        aesccm_set_error(a, "EVP_DecryptFinal_ex failed");
        goto done;
    }

    out->len = (size_t)outl1 + (size_t)outl2;
    rc = DVCO_CP_OK;

done:
    if (rc != DVCO_CP_OK)
    {
        if (out->data != NULL)
        {
            aesccm_secure_zero(out->data, needed);
        }

        out->len = 0u;
    }

    if (evp != NULL) {
        EVP_CIPHER_CTX_free(evp);
    }

    return rc;
}

static const char *aesccm_last_error(dvco_cipher_ctx_t *ctx) {
    aesccm_cipher_ctx_t *a = aesccm_ctx_from_opaque(ctx);

    if (a == NULL) {
        return "invalid AES-CCM provider context";
    }

    return a->last_err;
}

// --------------------------------------------------------------------------
// Provider vtable and plugin entry point
// --------------------------------------------------------------------------

static const dvco_cipher_provider_api_t g_aesccm_provider_api = {
    .get_info              = aesccm_get_info,
    .create                = aesccm_create,
    .destroy               = aesccm_destroy,
    .reset                 = aesccm_reset,
    .rotate                = aesccm_rotate,
    .serialize_shareable   = aesccm_serialize_shareable,
    .deserialize_shareable = aesccm_deserialize_shareable,
    .compare_shareable     = aesccm_compare_shareable,
    .serialize_private     = aesccm_serialize_private,
    .deserialize_private   = aesccm_deserialize_private,
    .compare_private       = aesccm_compare_private,
    .encrypt               = aesccm_encrypt,
    .decrypt               = aesccm_decrypt,
    .last_error            = aesccm_last_error,
    .encapsulate           = NULL,
    .decapsulate           = NULL
};

int dvco_cipher_provider_get_api(const dvco_cipher_provider_api_t **out_api) {
    if (out_api == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    *out_api = &g_aesccm_provider_api;
    return DVCO_CP_OK;
}

