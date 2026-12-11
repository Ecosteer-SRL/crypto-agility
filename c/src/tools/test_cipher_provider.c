// SPDX-FileCopyrightText: 2026 Daniel Grazioli (graz)
// SPDX-FileCopyrightText: 2026 Ecosteer srl
// SPDX-License-Identifier: MIT
// ver: 3.0 2026-12-11

// ver: 3.0
// Added a test procedure for Key Encapsulation Mechanisms (KEMs).

//  ver: 2.0
//  capability_flag added


/*
 * test_cipher_provider.c
 *
 * Linux reference test harness for DVCO cipher providers.
 *
 * Purpose
 * -------
 * - Load a cipher provider at runtime from a shared library (.so)
 * - Resolve dvco_cipher_provider_get_api()
 * - Exercise the complete mandatory provider vtable end-to-end with the rotation flow:
 *     get_info
 *     create(confstring)
 *     reset()
 *     rotate()
 *     encrypt
 *     serialize_shareable
 *     deserialize_shareable
 *     compare_shareable
 *     serialize_private
 *     deserialize_private
 *     compare_private
 *     decrypt
 *     last_error
 *     destroy
 *
 * Notes:
 * - All vtable functions are treated as mandatory by this compliance tool.
 * - A provider that omits any vtable function is considered non-compliant.
 *
 * Generic config model
 * --------------------
 * The loader accepts a single provider-agnostic confstring for create():
 *
 *   --confstring "k1=v1;k2=v2;...;kn=vn"
 *
 * Example (AES-CBC):
 *   ./build/release/bin/test_cipher_provider \
 *      --lib ./build/release/lib/libaes_cbc_provider.so \
 *      --confstring "keybits=256" \
 *      --plain "hello dvco"
 *
 * Example (Blowfish-ECB):
 *   ./build/release/bin/test_cipher_provider \
 *      --lib ./build/release/lib/libblowfish_ecb_provider.so \
 *      --confstring "keybits=384" \
 *      --plain "hello dvco"
 *
 *   ./build/release/bin/test_cipher_provider \
 *      --lib ./build/release/lib/libblowfish_ecb_provider.so \
 *      --confstring "key=0xabc48787d0d1ffff" \
 *      --plain "hello dvco"
 *
 * Notes:
 * - The loader is provider-generic: it does not know provider-specific keys.
 * - rotate() is called with no parameters.
 * - Simple v1 parser: keys/values must not contain ';' or '='.
 * - cid is provided by the provider implementation through get_info().
 * - iid is no longer part of the provider model and is not handled here.
 */

 // ver 1.2 20/07/2026
 // added support for aad (--aad)

#include "ciphers/cipher_provider.h"
#include "padding/dvco_padding.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <dlfcn.h>
#include <ctype.h>


#ifndef DOP_SUCCESS
#define DOP_SUCCESS 0
#endif

typedef struct app_cfg_s {
    const char *lib_path;
    const char *confstring;
    const char *plain;
    const char *aad;            //  optional AAD (useful when the underlying cipher is AEAD)
} app_cfg_t;

typedef struct kv_list_s {
    dvco_kv_t *items;
    char      *storage;
    size_t     count;
} kv_list_t;



static void secure_zero_free(uint8_t *p, size_t n) 
{
    if (p != NULL) {
        if (n > 0u) {
            memset(p, 0, n);
        }
        free(p);
    }
}

static int alloc_pad_if_needed
(
    const dvco_cipher_provider_info_t *info,
    const uint8_t *plain,
    size_t plain_len,
    uint8_t **enc_in,
    size_t *enc_in_len
) 
{
    int rc;
    uint8_t *buf = NULL;
    size_t block_size;
    size_t pad_len;
    size_t out_len;

    if (info == NULL || enc_in == NULL || enc_in_len == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    *enc_in = NULL;
    *enc_in_len = 0u;

    if ((plain_len > 0u) && (plain == NULL)) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (info->pad_apply == false) {
        buf = (uint8_t *)malloc(plain_len > 0u ? plain_len : 1u);
        if (buf == NULL) {
            return DVCO_CP_ERR_ALLOC;
        }

        if (plain_len > 0u) {
            memcpy(buf, plain, plain_len);
        }

        *enc_in = buf;
        *enc_in_len = plain_len;
        return DVCO_CP_OK;
    }

    block_size = info->pad_block_size;
    if (block_size == 0u) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    pad_len = block_size - (plain_len % block_size);

    if (plain_len > (SIZE_MAX - pad_len)) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    out_len = plain_len + pad_len;

    buf = (uint8_t *)malloc(out_len);
    if (buf == NULL) {
        return DVCO_CP_ERR_ALLOC;
    }

    rc = dvco_pkcs7_pad(plain, plain_len, buf, &out_len, block_size);
    if (rc != DOP_SUCCESS) {
        free(buf);
        return rc;
    }

    *enc_in = buf;
    *enc_in_len = out_len;
    return DVCO_CP_OK;
}


static int alloc_unpad_if_needed
(
    const dvco_cipher_provider_info_t *info,
    const uint8_t *plain_in,
    size_t plain_in_len,
    uint8_t **plain_out,
    size_t *plain_out_len
) 
{
    int rc;
    uint8_t *buf = NULL;
    size_t len;

    if (info == NULL || plain_out == NULL || plain_out_len == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    *plain_out = NULL;
    *plain_out_len = 0u;

    if ((plain_in_len > 0u) && (plain_in == NULL)) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (info->pad_apply && info->pad_block_size == 0u) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    buf = (uint8_t *)malloc(plain_in_len > 0u ? plain_in_len : 1u);
    if (buf == NULL) {
        return DVCO_CP_ERR_ALLOC;
    }

    if (plain_in_len > 0u) {
        memcpy(buf, plain_in, plain_in_len);
    }

    len = plain_in_len;

    if (info->pad_apply) {
        rc = dvco_pkcs7_unpad(buf, &len, info->pad_block_size);
        if (rc != DOP_SUCCESS) {
            free(buf);
            return rc;
        }
    }

    *plain_out = buf;
    *plain_out_len = len;
    return DVCO_CP_OK;
}




static void print_cmp_rc(const char *what, int rc) 
{
    if (rc == 0) {
        printf("%s: MATCH\n", what);
    } else if (rc > 0) {
        printf("%s: DIFFER\n", what);
    } else {
        printf("%s: rc=%d\n", what, rc);
    }
}


static void usage(const char *prog) 
{
    fprintf(stderr,
        "Usage:\n"
        "  %s --lib <provider.so> [--confstring \"k1=v1;k2=v2;...\"] [--plain <text>] [--aad <text>]\n"
        "\n"
        "Examples:\n"
        "  %s --lib ./build/release/lib/libaes_cbc_provider.so \\\n"
        "     --confstring \"keybits=256\" \\\n"
        "     --plain \"hello dvco\"\n"
        "\n"
        "  %s --lib ./build/release/lib/libchacha20_poly1305_provider.so \\\n"
        "     --confstring \"\" \\\n"
        "     --plain \"hello dvco\" \\\n"
        "     --aad \"product-123\"\n",
        prog, prog, prog
    );
}

static int validate_provider_api
(
    const dvco_cipher_provider_api_t *api
)
{
    if (api == NULL)
    {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    /* Validate mandatory functions */
    if (api->get_info == NULL ||
        api->create == NULL ||
        api->destroy == NULL ||
        api->reset == NULL ||
        api->rotate == NULL ||
        api->serialize_shareable == NULL ||
        api->deserialize_shareable == NULL ||
        api->compare_shareable == NULL ||
        api->serialize_private == NULL ||
        api->deserialize_private == NULL ||
        api->compare_private == NULL ||
        api->last_error == NULL)
    {
        fprintf(stderr, "Provider API is incomplete\n");
        return DVCO_CP_ERR_NOT_SUPPORTED;
    }

    /* Validate encryption operation pair */
    if ((api->encrypt == NULL) != (api->decrypt == NULL))
    {
        fprintf(stderr, "Incomplete encrypt/decrypt pair\n");
        return DVCO_CP_ERR_NOT_SUPPORTED;
    }

    /* Validate KEM operation pair */
    if ((api->encapsulate == NULL) != (api->decapsulate == NULL))
    {
        fprintf(stderr, "Incomplete encapsulate/decapsulate pair\n");
        return DVCO_CP_ERR_NOT_SUPPORTED;
    }

    /* At least one operation pair must be supported */
    if (api->encrypt == NULL && api->encapsulate == NULL)
    {
        fprintf(stderr, "No supported cryptographic operations\n");
        return DVCO_CP_ERR_NOT_SUPPORTED;
    }

    return DVCO_CP_OK;
}

static int parse_args(int argc, char **argv, app_cfg_t *cfg) 
{
    int i;

    if (cfg == NULL) {
        return -1;
    }

    memset(cfg, 0, sizeof(*cfg));
    cfg->plain = "hello dvco";
    cfg->confstring = "";

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--lib") == 0 && (i + 1) < argc) {
            cfg->lib_path = argv[++i];
        } else if (strcmp(argv[i], "--confstring") == 0 && (i + 1) < argc) {
            cfg->confstring = argv[++i];
        } else if (strcmp(argv[i], "--plain") == 0 && (i + 1) < argc) {
            cfg->plain = argv[++i];
        } else if (strcmp(argv[i], "--aad") == 0 && (i + 1) < argc) {
            cfg->aad = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 1;
        } else {
            fprintf(stderr, "Unknown or incomplete argument: %s\n", argv[i]);
            usage(argv[0]);
            return -1;
        }
    }

    if (cfg->lib_path == NULL) {
        fprintf(stderr, "Missing required --lib argument\n");
        usage(argv[0]);
        return -1;
    }

    return 0;
}


static char *trim_inplace(char *s) 
{
    char *end;

    if (s == NULL) {
        return NULL;
    }

    while (*s != '\0' && isspace((unsigned char)*s)) {
        s++;
    }

    if (*s == '\0') {
        return s;
    }

    end = s + strlen(s) - 1;
    while (end > s && isspace((unsigned char)*end)) {
        *end = '\0';
        end--;
    }

    return s;
}

static void free_kv_list(kv_list_t *kv) 
{
    if (kv == NULL) {
        return;
    }

    free(kv->items);
    free(kv->storage);

    kv->items = NULL;
    kv->storage = NULL;
    kv->count = 0u;
}

static int parse_confstring(const char *confstring, kv_list_t *out_kv) 
{
    size_t i;
    size_t pairs_max = 0u;
    char *cursor;
    char *segment;

    if (out_kv == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    memset(out_kv, 0, sizeof(*out_kv));

    if (confstring == NULL || confstring[0] == '\0') {
        return DVCO_CP_OK;
    }

    pairs_max = 1u;
    for (i = 0u; confstring[i] != '\0'; i++) {
        if (confstring[i] == ';') {
            pairs_max++;
        }
    }

    out_kv->storage = (char *)malloc(strlen(confstring) + 1u);
    if (out_kv->storage == NULL) {
        return DVCO_CP_ERR_ALLOC;
    }
    strcpy(out_kv->storage, confstring);

    out_kv->items = (dvco_kv_t *)calloc(pairs_max, sizeof(dvco_kv_t));
    if (out_kv->items == NULL) {
        free_kv_list(out_kv);
        return DVCO_CP_ERR_ALLOC;
    }

    cursor = out_kv->storage;

    while (cursor != NULL && *cursor != '\0') {
        char *sep = strchr(cursor, ';');
        char *eq;
        char *key;
        char *value;

        if (sep != NULL) {
            *sep = '\0';
            segment = cursor;
            cursor = sep + 1;
        } else {
            segment = cursor;
            cursor = NULL;
        }

        segment = trim_inplace(segment);
        if (*segment == '\0') {
            continue;
        }

        eq = strchr(segment, '=');
        if (eq == NULL) {
            free_kv_list(out_kv);
            return DVCO_CP_ERR_PARSE;
        }

        *eq = '\0';
        key = trim_inplace(segment);
        value = trim_inplace(eq + 1);

        if (*key == '\0') {
            free_kv_list(out_kv);
            return DVCO_CP_ERR_PARSE;
        }

        out_kv->items[out_kv->count].key = key;
        out_kv->items[out_kv->count].value = value;
        out_kv->count++;
    }

    return DVCO_CP_OK;
}

static void dump_hex(const char *label, const uint8_t *p, size_t n) 
{
    size_t i;

    printf("%s (%zu bytes): ", label, n);
    for (i = 0; i < n; i++) {
        printf("%02X", p[i]);
        if (i + 1u < n) {
            printf(" ");
        }
    }
    printf("\n");
}

static void print_rc(const char *what, int rc) 
{
    printf("%s: rc=%d\n", what, rc);
}

static void print_provider_last_error(const dvco_cipher_provider_api_t *api, dvco_cipher_ctx_t *ctx) 
{
    const char *s;

    if (api == NULL || api->last_error == NULL) {
        return;
    }

    s = api->last_error(ctx);
    if (s != NULL && s[0] != '\0') {
        printf("provider last_error: %s\n", s);
    }
}

static int alloc_via_provider_2call
(
    int (*fn)(dvco_cipher_ctx_t *, dvco_buf_t *),
    dvco_cipher_ctx_t *ctx,
    uint8_t **out_buf,
    size_t *out_len
) 
{
    dvco_buf_t b;
    int rc;

    if (fn == NULL || ctx == NULL || out_buf == NULL || out_len == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    *out_buf = NULL;
    *out_len = 0u;

    b.data = NULL;
    b.len  = 0u;
    b.cap  = 0u;

    rc = fn(ctx, &b);
    if (rc != DVCO_CP_OK) {
        return rc;
    }

    if (b.len == 0u) {
        return DVCO_CP_ERR_GENERIC;
    }

    b.data = (uint8_t *)malloc(b.len);
    if (b.data == NULL) {
        return DVCO_CP_ERR_ALLOC;
    }
    b.cap = b.len;

    rc = fn(ctx, &b);
    if (rc != DVCO_CP_OK) {
        free(b.data);
        return rc;
    }

    *out_buf = b.data;
    *out_len = b.len;
    return DVCO_CP_OK;
}

static int alloc_encrypt_2call
(
    const dvco_cipher_provider_api_t *api,
    dvco_cipher_ctx_t *ctx,
    const uint8_t *in_data,
    size_t in_len,
    const uint8_t *aad,
    size_t aad_len,    
    uint8_t **out_buf,
    size_t *out_len
) 
{
    dvco_buf_t b;
    int rc;

    if (
        api == NULL || 
        api->encrypt == NULL || 
        ctx == NULL || 
        out_buf == NULL || 
        out_len == NULL ||
        (aad == NULL && aad_len > 0u)
    )    
    {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    *out_buf = NULL;
    *out_len = 0u;

    b.data = NULL;
    b.len  = 0u;
    b.cap  = 0u;

    rc = api->encrypt(ctx, in_data, in_len, aad, aad_len, &b);
    if (rc != DVCO_CP_OK) {
        return rc;
    }

    if (b.len == 0u) {
        return DVCO_CP_ERR_GENERIC;
    }

    b.data = (uint8_t *)malloc(b.len);
    if (b.data == NULL) {
        return DVCO_CP_ERR_ALLOC;
    }
    b.cap = b.len;

    rc = api->encrypt(ctx, in_data, in_len, aad, aad_len, &b);
    if (rc != DVCO_CP_OK) {
        free(b.data);
        return rc;
    }

    *out_buf = b.data;
    *out_len = b.len;
    return DVCO_CP_OK;
}

static int alloc_decrypt_2call
(
    const dvco_cipher_provider_api_t *api,
    dvco_cipher_ctx_t *ctx,
    const uint8_t *in_data,
    size_t in_len,
    const uint8_t *aad,
    size_t aad_len,    
    uint8_t **out_buf,
    size_t *out_len
) 
{
    dvco_buf_t b;
    int rc;

    if (
        api == NULL || 
        api->decrypt == NULL || 
        ctx == NULL || 
        out_buf == NULL || 
        out_len == NULL || 
        (aad == NULL && aad_len > 0u)) 
    {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    *out_buf = NULL;
    *out_len = 0u;

    b.data = NULL;
    b.len  = 0u;
    b.cap  = 0u;

    rc = api->decrypt(ctx, in_data, in_len, aad, aad_len, &b);
    if (rc != DVCO_CP_OK) {
        return rc;
    }

    if (b.len == 0u) {
        return DVCO_CP_ERR_GENERIC;
    }

    b.data = (uint8_t *)malloc(b.len);
    if (b.data == NULL) {
        return DVCO_CP_ERR_ALLOC;
    }
    b.cap = b.len;

    rc = api->decrypt(ctx, in_data, in_len, aad, aad_len, &b);
    if (rc != DVCO_CP_OK) {
        free(b.data);
        return rc;
    }

    *out_buf = b.data;
    *out_len = b.len;
    return DVCO_CP_OK;
}



static uint16_t get_main_category(const dvco_cipher_provider_info_t *info) 
{
    if (info == NULL) {
        return CRAG_PROVIDER_CATEGORY_UNSPECIFIED;
    }
    return (uint16_t)(info->category_flags & CRAG_PROVIDER_CATEGORY_MASK);
}

static uint16_t get_category_variant(const dvco_cipher_provider_info_t *info) 
{
    if (info == NULL) {
        return 0u;
    }
    return (uint16_t)((info->category_flags & CRAG_PROVIDER_CATEGORY_VARIANT_MASK) >> 8);
}

static const char *category_name(uint16_t category) 
{
    switch (category) {
        case CRAG_PROVIDER_CATEGORY_SYMMETRIC:
            return "symmetric";
        case CRAG_PROVIDER_CATEGORY_ASYMMETRIC:
            return "asymmetric";
        case CRAG_PROVIDER_CATEGORY_UNSPECIFIED:
            return "unspecified";
        default:
            return "unknown";
    }
}

static int validate_provider_category(const dvco_cipher_provider_info_t *info) 
{
    uint16_t category;
    uint16_t variant;

    if (info == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    category = get_main_category(info);
    variant = get_category_variant(info);

    if (variant != 0u) {
        fprintf(stderr, "Unsupported category variant: %u\n", (unsigned)variant);
        return DVCO_CP_ERR_NOT_SUPPORTED;
    }

    if (category != CRAG_PROVIDER_CATEGORY_SYMMETRIC &&
        category != CRAG_PROVIDER_CATEGORY_ASYMMETRIC) {
        fprintf(stderr, "Unsupported provider category: %u (%s)\n",
                (unsigned)category,
                category_name(category));
        return DVCO_CP_ERR_NOT_SUPPORTED;
    }

    return DVCO_CP_OK;
}

static int validate_provider_metadata
(
    const dvco_cipher_provider_info_t *info
)
{
    const uint64_t supported_capabilities =
        CRAG_CAP_EXTERNAL_INTEGRITY_CHECK;

    if (info == NULL)
    {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (info->abi_major != DVCO_CIPHER_PROVIDER_API_VERSION_MAJOR)
    {
        fprintf(stderr,
            "Unsupported provider ABI major: %u (expected %u)\n",
            (unsigned)info->abi_major,
            (unsigned)DVCO_CIPHER_PROVIDER_API_VERSION_MAJOR);

        return DVCO_CP_ERR_NOT_SUPPORTED;
    }

    if (info->abi_minor > DVCO_CIPHER_PROVIDER_API_VERSION_MINOR)
    {
        fprintf(stderr,
            "Unsupported provider ABI minor: %u (maximum supported %u)\n",
            (unsigned)info->abi_minor,
            (unsigned)DVCO_CIPHER_PROVIDER_API_VERSION_MINOR);

        return DVCO_CP_ERR_NOT_SUPPORTED;
    }

    if ((info->capability_flags & ~supported_capabilities) != UINT64_C(0))
    {
        fprintf(stderr,
            "Unsupported provider capability flags: 0x%016" PRIx64 "\n",
            info->capability_flags & ~supported_capabilities);

        return DVCO_CP_ERR_NOT_SUPPORTED;
    }

    return DVCO_CP_OK;
}

static int run_symmetric_provider_test
(
    const dvco_cipher_provider_api_t *api,
    const dvco_cipher_provider_info_t *info,
    const kv_list_t *kv,
    const uint8_t *plain_bytes,
    size_t plain_len,
    const char *plain_text,
    const uint8_t *aad,
    size_t aad_len    
) 
{
    dvco_cipher_ctx_t *ctx_a = NULL;
    dvco_cipher_ctx_t *ctx_b = NULL;
    dvco_cipher_ctx_t *ctx_c = NULL;

    uint8_t *encrypt_input = NULL;
    size_t   encrypt_input_len = 0u;

    uint8_t *plaintext_cmp = NULL;
    size_t   plaintext_cmp_len = 0u;

    uint8_t *shareable = NULL;
    size_t   shareable_len = 0u;

    uint8_t *private_blob = NULL;
    size_t   private_blob_len = 0u;

    uint8_t *ciphertext = NULL;
    size_t   ciphertext_len = 0u;

    uint8_t *plaintext_out = NULL;
    size_t   plaintext_out_len = 0u;

    int rc;
    int result = 1;

    rc = api->create(kv->items, kv->count, &ctx_a);
    print_rc("create(ctx_a)", rc);
    if (rc != DVCO_CP_OK || ctx_a == NULL) {
        print_provider_last_error(api, ctx_a);
        goto done;
    }

    rc = api->create(kv->items, kv->count, &ctx_b);
    print_rc("create(ctx_b)", rc);
    if (rc != DVCO_CP_OK || ctx_b == NULL) {
        print_provider_last_error(api, ctx_b);
        goto done;
    }

    rc = api->reset(ctx_a);
    print_rc("reset(ctx_a)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_a);
        goto done;
    }

    rc = api->rotate(ctx_a);
    print_rc("rotate(ctx_a)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_a);
        goto done;
    }

    printf("plaintext: \"%s\" (%zu bytes)\n", plain_text, plain_len);
    if (aad != NULL)
    {
        printf("aad: \"%s\" (%zu bytes)\n", aad, aad_len);
    }

    rc = alloc_pad_if_needed(info, plain_bytes, plain_len, &encrypt_input, &encrypt_input_len);
    print_rc("prepare_encrypt_input", rc);
    if (rc != DVCO_CP_OK) {
        goto done;
    }

    dump_hex("encrypt_input", encrypt_input, encrypt_input_len);

    rc = alloc_encrypt_2call(api, ctx_a, encrypt_input, encrypt_input_len, aad, aad_len, &ciphertext, &ciphertext_len);
    print_rc("encrypt(ctx_a)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_a);
        goto done;
    }
    dump_hex("ciphertext", ciphertext, ciphertext_len);

    rc = alloc_via_provider_2call(api->serialize_shareable, ctx_a, &shareable, &shareable_len);
    print_rc("serialize_shareable(ctx_a)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_a);
        goto done;
    }
    dump_hex("shareable", shareable, shareable_len);

    rc = api->deserialize_shareable(ctx_b, shareable, shareable_len);
    print_rc("deserialize_shareable(ctx_b)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_b);
        goto done;
    }

    rc = api->compare_shareable(ctx_b, shareable, shareable_len);
    print_cmp_rc("compare_shareable(ctx_b, shareable)", rc);
    if (rc != DVCO_CP_OK) {
        fprintf(stderr, "compare_shareable failed after deserialize_shareable\n");
        print_provider_last_error(api, ctx_b);
        goto done;
    }

    rc = api->compare_shareable(ctx_a, shareable, shareable_len);
    print_cmp_rc("compare_shareable(ctx_a, shareable)", rc);
    if (rc != DVCO_CP_OK) {
        fprintf(stderr, "compare_shareable failed against original ctx_a\n");
        print_provider_last_error(api, ctx_a);
        goto done;
    }

    rc = alloc_via_provider_2call(api->serialize_private, ctx_a, &private_blob, &private_blob_len);
    print_rc("serialize_private(ctx_a)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_a);
        goto done;
    }
    dump_hex("private", private_blob, private_blob_len);

    rc = api->create(kv->items, kv->count, &ctx_c);
    print_rc("create(ctx_c)", rc);
    if (rc != DVCO_CP_OK || ctx_c == NULL) {
        print_provider_last_error(api, ctx_c);
        goto done;
    }

    rc = api->deserialize_private(ctx_c, private_blob, private_blob_len);
    print_rc("deserialize_private(ctx_c)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_c);
        goto done;
    }

    rc = api->compare_private(ctx_c, private_blob, private_blob_len);
    print_cmp_rc("compare_private(ctx_c, private_blob)", rc);
    if (rc != DVCO_CP_OK) {
        fprintf(stderr, "compare_private failed after deserialize_private\n");
        print_provider_last_error(api, ctx_c);
        goto done;
    }

    rc = api->compare_private(ctx_a, private_blob, private_blob_len);
    print_cmp_rc("compare_private(ctx_a, private_blob)", rc);
    if (rc != DVCO_CP_OK) {
        fprintf(stderr, "compare_private failed against original ctx_a\n");
        print_provider_last_error(api, ctx_a);
        goto done;
    }

    rc = alloc_decrypt_2call(api, ctx_b, ciphertext, ciphertext_len, aad, aad_len, &plaintext_out, &plaintext_out_len);
    print_rc("decrypt(ctx_b)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_b);
        goto done;
    }

    dump_hex("decrypted_raw", plaintext_out, plaintext_out_len);

    rc = alloc_unpad_if_needed(info, plaintext_out, plaintext_out_len, &plaintext_cmp, &plaintext_cmp_len);
    print_rc("normalize_decrypted", rc);
    if (rc != DVCO_CP_OK) {
        goto done;
    }

    printf("decrypted: \"%.*s\" (%zu bytes)\n",
           (int)plaintext_cmp_len,
           (const char *)plaintext_cmp,
           plaintext_cmp_len);

    if (plaintext_cmp_len != plain_len || memcmp(plaintext_cmp, plain_bytes, plain_len) != 0) {
        fprintf(stderr, "Roundtrip mismatch: decrypted payload differs from input\n");
        goto done;
    }

    result = 0;

done:
    secure_zero_free(encrypt_input, encrypt_input_len);
    secure_zero_free(plaintext_cmp, plaintext_cmp_len);

    free(shareable);
    free(private_blob);
    free(ciphertext);
    free(plaintext_out);

    if (api != NULL && ctx_a != NULL && api->destroy != NULL) {
        api->destroy(ctx_a);
    }
    if (api != NULL && ctx_b != NULL && api->destroy != NULL) {
        api->destroy(ctx_b);
    }
    if (api != NULL && ctx_c != NULL && api->destroy != NULL) {
        api->destroy(ctx_c);
    }

    return result;
}

static int run_asymmetric_provider_test
(
    const dvco_cipher_provider_api_t *api,
    const dvco_cipher_provider_info_t *info,
    const kv_list_t *kv,
    const uint8_t *plain_bytes,
    size_t plain_len,
    const char *plain_text,
    const uint8_t *aad,
    size_t aad_len    
) 
{
    dvco_cipher_ctx_t *ctx_keypair = NULL;
    dvco_cipher_ctx_t *ctx_pub = NULL;
    dvco_cipher_ctx_t *ctx_priv = NULL;

    uint8_t *encrypt_input = NULL;
    size_t   encrypt_input_len = 0u;

    uint8_t *plaintext_cmp = NULL;
    size_t   plaintext_cmp_len = 0u;

    uint8_t *public_blob = NULL;
    size_t   public_blob_len = 0u;

    uint8_t *private_blob = NULL;
    size_t   private_blob_len = 0u;

    uint8_t *ciphertext = NULL;
    size_t   ciphertext_len = 0u;

    uint8_t *plaintext_out = NULL;
    size_t   plaintext_out_len = 0u;

    int rc;
    int result = 1;

    rc = api->create(kv->items, kv->count, &ctx_keypair);
    print_rc("create(ctx_keypair)", rc);
    if (rc != DVCO_CP_OK || ctx_keypair == NULL) {
        print_provider_last_error(api, ctx_keypair);
        goto done;
    }

    rc = api->reset(ctx_keypair);
    print_rc("reset(ctx_keypair)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_keypair);
        goto done;
    }

    rc = api->rotate(ctx_keypair);
    print_rc("rotate(ctx_keypair)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_keypair);
        goto done;
    }

    rc = alloc_via_provider_2call(api->serialize_shareable, ctx_keypair, &public_blob, &public_blob_len);
    print_rc("serialize_shareable(ctx_keypair)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_keypair);
        goto done;
    }
    dump_hex("public/shareable", public_blob, public_blob_len);

    rc = alloc_via_provider_2call(api->serialize_private, ctx_keypair, &private_blob, &private_blob_len);
    print_rc("serialize_private(ctx_keypair)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_keypair);
        goto done;
    }
    dump_hex("private", private_blob, private_blob_len);

    rc = api->create(kv->items, kv->count, &ctx_pub);
    print_rc("create(ctx_pub)", rc);
    if (rc != DVCO_CP_OK || ctx_pub == NULL) {
        print_provider_last_error(api, ctx_pub);
        goto done;
    }

    rc = api->deserialize_shareable(ctx_pub, public_blob, public_blob_len);
    print_rc("deserialize_shareable(ctx_pub)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_pub);
        goto done;
    }

    rc = api->compare_shareable(ctx_pub, public_blob, public_blob_len);
    print_cmp_rc("compare_shareable(ctx_pub, public_blob)", rc);
    if (rc != DVCO_CP_OK) {
        fprintf(stderr, "compare_shareable failed after deserialize_shareable\n");
        print_provider_last_error(api, ctx_pub);
        goto done;
    }

    rc = api->compare_shareable(ctx_keypair, public_blob, public_blob_len);
    print_cmp_rc("compare_shareable(ctx_keypair, public_blob)", rc);
    if (rc != DVCO_CP_OK) {
        fprintf(stderr, "compare_shareable failed against original ctx_keypair\n");
        print_provider_last_error(api, ctx_keypair);
        goto done;
    }

    rc = api->create(kv->items, kv->count, &ctx_priv);
    print_rc("create(ctx_priv)", rc);
    if (rc != DVCO_CP_OK || ctx_priv == NULL) {
        print_provider_last_error(api, ctx_priv);
        goto done;
    }

    rc = api->deserialize_private(ctx_priv, private_blob, private_blob_len);
    print_rc("deserialize_private(ctx_priv)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_priv);
        goto done;
    }

    rc = api->compare_private(ctx_priv, private_blob, private_blob_len);
    print_cmp_rc("compare_private(ctx_priv, private_blob)", rc);
    if (rc != DVCO_CP_OK) {
        fprintf(stderr, "compare_private failed after deserialize_private\n");
        print_provider_last_error(api, ctx_priv);
        goto done;
    }

    rc = api->compare_private(ctx_keypair, private_blob, private_blob_len);
    print_cmp_rc("compare_private(ctx_keypair, private_blob)", rc);
    if (rc != DVCO_CP_OK) {
        fprintf(stderr, "compare_private failed against original ctx_keypair\n");
        print_provider_last_error(api, ctx_keypair);
        goto done;
    }

    printf("plaintext: \"%s\" (%zu bytes)\n", plain_text, plain_len);

    rc = alloc_pad_if_needed(info, plain_bytes, plain_len, &encrypt_input, &encrypt_input_len);
    print_rc("prepare_encrypt_input", rc);
    if (rc != DVCO_CP_OK) {
        goto done;
    }

    dump_hex("encrypt_input", encrypt_input, encrypt_input_len);

    rc = alloc_encrypt_2call(api, ctx_pub, encrypt_input, encrypt_input_len, aad, aad_len, &ciphertext, &ciphertext_len);
    print_rc("encrypt(ctx_pub)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_pub);
        goto done;
    }
    dump_hex("ciphertext", ciphertext, ciphertext_len);

    rc = alloc_decrypt_2call(api, ctx_priv, ciphertext, ciphertext_len, aad, aad_len, &plaintext_out, &plaintext_out_len);
    print_rc("decrypt(ctx_priv)", rc);
    if (rc != DVCO_CP_OK) {
        print_provider_last_error(api, ctx_priv);
        goto done;
    }

    dump_hex("decrypted_raw", plaintext_out, plaintext_out_len);

    rc = alloc_unpad_if_needed(info, plaintext_out, plaintext_out_len, &plaintext_cmp, &plaintext_cmp_len);
    print_rc("normalize_decrypted", rc);
    if (rc != DVCO_CP_OK) {
        goto done;
    }

    printf("decrypted: \"%.*s\" (%zu bytes)\n",
           (int)plaintext_cmp_len,
           (const char *)plaintext_cmp,
           plaintext_cmp_len);

    if (plaintext_cmp_len != plain_len || memcmp(plaintext_cmp, plain_bytes, plain_len) != 0) {
        fprintf(stderr, "Roundtrip mismatch: decrypted payload differs from input\n");
        goto done;
    }

    result = 0;

done:
    secure_zero_free(encrypt_input, encrypt_input_len);
    secure_zero_free(plaintext_cmp, plaintext_cmp_len);

    free(public_blob);
    free(private_blob);
    free(ciphertext);
    free(plaintext_out);

    if (api != NULL && ctx_keypair != NULL && api->destroy != NULL) {
        api->destroy(ctx_keypair);
    }
    if (api != NULL && ctx_pub != NULL && api->destroy != NULL) {
        api->destroy(ctx_pub);
    }
    if (api != NULL && ctx_priv != NULL && api->destroy != NULL) {
        api->destroy(ctx_priv);
    }

    return result;
}


static int alloc_encapsulate_2call
(
    const dvco_cipher_provider_api_t *api,  // Provider vtable
    dvco_cipher_ctx_t *ctx,                 // Public encapsulation context
    uint8_t **out_ciphertext,               // Allocated KEM ciphertext buffer
    size_t *out_ciphertext_len,             // KEM ciphertext length
    uint8_t **out_secret,                   // Allocated shared secret buffer
    size_t *out_secret_len                  // Shared secret length
)
{
    dvco_buf_t ciphertext = {0};
    dvco_buf_t secret = {0};
    int rc;

    if (api == NULL ||
        api->encapsulate == NULL ||
        ctx == NULL ||
        out_ciphertext == NULL ||
        out_ciphertext_len == NULL ||
        out_secret == NULL ||
        out_secret_len == NULL)
    {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    *out_ciphertext = NULL;
    *out_ciphertext_len = 0u;
    *out_secret = NULL;
    *out_secret_len = 0u;

    /* Query both output buffer sizes */
    rc = api->encapsulate(ctx, &ciphertext, &secret);
    if (rc != DVCO_CP_OK)
    {
        return rc;
    }

    if (ciphertext.len == 0u || secret.len == 0u)
    {
        return DVCO_CP_ERR_GENERIC;
    }

    /* Allocate both output buffers */
    ciphertext.data = (uint8_t *)malloc(ciphertext.len);
    if (ciphertext.data == NULL)
    {
        return DVCO_CP_ERR_ALLOC;
    }
    ciphertext.cap = ciphertext.len;

    secret.data = (uint8_t *)malloc(secret.len);
    if (secret.data == NULL)
    {
        free(ciphertext.data);
        return DVCO_CP_ERR_ALLOC;
    }
    secret.cap = secret.len;

    /* Perform encapsulation */
    rc = api->encapsulate(ctx, &ciphertext, &secret);
    if (rc != DVCO_CP_OK)
    {
        free(ciphertext.data);
        secure_zero_free(secret.data, secret.cap);
        return rc;
    }

    if (ciphertext.len == 0u ||
        ciphertext.len > ciphertext.cap ||
        secret.len == 0u ||
        secret.len > secret.cap)
    {
        free(ciphertext.data);
        secure_zero_free(secret.data, secret.cap);
        return DVCO_CP_ERR_GENERIC;
    }

    *out_ciphertext = ciphertext.data;
    *out_ciphertext_len = ciphertext.len;
    *out_secret = secret.data;
    *out_secret_len = secret.len;

    return DVCO_CP_OK;
}

static int alloc_decapsulate_2call
(
    const dvco_cipher_provider_api_t *api,  // Provider vtable
    dvco_cipher_ctx_t *ctx,                 // Private decapsulation context
    const uint8_t *ciphertext,              // Input KEM ciphertext
    size_t ciphertext_len,                  // KEM ciphertext length
    uint8_t **out_secret,                   // Allocated shared secret buffer
    size_t *out_secret_len                  // Shared secret length
)
{
    dvco_buf_t secret = {0};
    int rc;

    if (api == NULL ||
        api->decapsulate == NULL ||
        ctx == NULL ||
        ciphertext == NULL ||
        ciphertext_len == 0u ||
        out_secret == NULL ||
        out_secret_len == NULL)
    {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    *out_secret = NULL;
    *out_secret_len = 0u;

    /* Query the shared secret buffer size */
    rc = api->decapsulate(
        ctx, ciphertext, ciphertext_len, &secret);

    if (rc != DVCO_CP_OK)
    {
        return rc;
    }

    if (secret.len == 0u)
    {
        return DVCO_CP_ERR_GENERIC;
    }

    /* Allocate the output buffer */
    secret.data = (uint8_t *)malloc(secret.len);
    if (secret.data == NULL)
    {
        return DVCO_CP_ERR_ALLOC;
    }
    secret.cap = secret.len;

    /* Perform decapsulation */
    rc = api->decapsulate(
        ctx, ciphertext, ciphertext_len, &secret);

    if (rc != DVCO_CP_OK)
    {
        secure_zero_free(secret.data, secret.cap);
        return rc;
    }

    if (secret.len == 0u || secret.len > secret.cap)
    {
        secure_zero_free(secret.data, secret.cap);
        return DVCO_CP_ERR_GENERIC;
    }

    *out_secret = secret.data;
    *out_secret_len = secret.len;

    return DVCO_CP_OK;
}


static int run_kem_provider_test
(
    const dvco_cipher_provider_api_t *api,
    const kv_list_t *kv
)
{
    dvco_cipher_ctx_t *ctx_keypair = NULL;
    dvco_cipher_ctx_t *ctx_pub = NULL;
    dvco_cipher_ctx_t *ctx_priv = NULL;

    uint8_t *public_blob = NULL;
    size_t public_blob_len = 0u;

    uint8_t *private_blob = NULL;
    size_t private_blob_len = 0u;

    uint8_t *ciphertext = NULL;
    size_t ciphertext_len = 0u;

    uint8_t *secret_enc = NULL;
    size_t secret_enc_len = 0u;

    uint8_t *secret_dec = NULL;
    size_t secret_dec_len = 0u;

    int rc;
    int result = 1;

    /* Create and initialize the key-pair context */

    rc = api->create
    (
        kv->items       // Provider configuration parameters
    ,   kv->count       // Number of configuration parameters
    ,   &ctx_keypair    // Output key-pair context handle
    );


    print_rc("create(ctx_keypair)", rc);
    if (rc != DVCO_CP_OK || ctx_keypair == NULL)
    {
        print_provider_last_error(api, ctx_keypair);
        goto done;
    }

    rc = api->reset(ctx_keypair);   // Reset the key-pair context
    print_rc("reset(ctx_keypair)", rc);
    if (rc != DVCO_CP_OK)
    {
        print_provider_last_error(api, ctx_keypair);
        goto done;
    }

    rc = api->rotate(ctx_keypair);  // Generate and activate a fresh KEM key pair
    print_rc("rotate(ctx_keypair)", rc);
    if (rc != DVCO_CP_OK)
    {
        print_provider_last_error(api, ctx_keypair);
        goto done;
    }

    /* Serialize public and private state */
    rc = alloc_via_provider_2call
    (
        api->serialize_shareable // Serialize public encapsulation material
    ,   ctx_keypair              // Source key-pair context
    ,   &public_blob             // Output allocated public material buffer
    ,   &public_blob_len         // Output public material length
    );

    print_rc("serialize_shareable(ctx_keypair)", rc);
    if (rc != DVCO_CP_OK)
    {
        print_provider_last_error(api, ctx_keypair);
        goto done;
    }

    printf("public blob size: %zu bytes\n", public_blob_len);

    rc = alloc_via_provider_2call
    (
        api->serialize_private // Serialize private decapsulation material
    ,   ctx_keypair            // Source key-pair context
    ,   &private_blob          // Output allocated private material buffer
    ,   &private_blob_len      // Output private material length
    );

    print_rc("serialize_private(ctx_keypair)", rc);
    if (rc != DVCO_CP_OK)
    {
        print_provider_last_error(api, ctx_keypair);
        goto done;
    }

    printf("private blob size: %zu bytes\n", private_blob_len);

    /* Create and initialize the public context */
    rc = api->create(kv->items, kv->count, &ctx_pub);
    print_rc("create(ctx_pub)", rc);
    if (rc != DVCO_CP_OK || ctx_pub == NULL)
    {
        print_provider_last_error(api, ctx_pub);
        goto done;
    }

    rc = api->deserialize_shareable
    (
        ctx_pub         // Destination public encapsulation context
    ,   public_blob     // Serialized public encapsulation material
    ,   public_blob_len // Length of serialized public material
    );

    print_rc("deserialize_shareable(ctx_pub)", rc);
    if (rc != DVCO_CP_OK)
    {
        print_provider_last_error(api, ctx_pub);
        goto done;
    }

    rc = api->compare_shareable
    (
        ctx_pub         // Context containing the imported public material
    ,   public_blob     // Serialized public material to compare against
    ,   public_blob_len // Length of serialized public material
    );


    print_cmp_rc("compare_shareable(ctx_pub)", rc);
    if (rc != DVCO_CP_OK)
    {
        print_provider_last_error(api, ctx_pub);
        goto done;
    }

    rc = api->compare_shareable
    (
        ctx_keypair     // Context containing the original public material
    ,   public_blob     // Serialized public material to compare against
    ,   public_blob_len // Length of serialized public material
    );

    print_cmp_rc("compare_shareable(ctx_keypair)", rc);
    if (rc != DVCO_CP_OK)
    {
        print_provider_last_error(api, ctx_keypair);
        goto done;
    }

    // Create a separate private context to verify private-state restoration.
    // Although ctx_keypair could perform decapsulation directly,
    // this test also validates private serialization and deserialization.    
    rc = api->create(kv->items, kv->count, &ctx_priv);
    print_rc("create(ctx_priv)", rc);
    if (rc != DVCO_CP_OK || ctx_priv == NULL)
    {
        print_provider_last_error(api, ctx_priv);
        goto done;
    }

    rc = api->deserialize_private(
        ctx_priv, private_blob, private_blob_len);

    print_rc("deserialize_private(ctx_priv)", rc);
    if (rc != DVCO_CP_OK)
    {
        print_provider_last_error(api, ctx_priv);
        goto done;
    }

    rc = api->compare_private(
        ctx_priv, private_blob, private_blob_len);

    print_cmp_rc("compare_private(ctx_priv)", rc);
    if (rc != DVCO_CP_OK)
    {
        print_provider_last_error(api, ctx_priv);
        goto done;
    }

    rc = api->compare_private(
        ctx_keypair, private_blob, private_blob_len);

    print_cmp_rc("compare_private(ctx_keypair)", rc);
    if (rc != DVCO_CP_OK)
    {
        print_provider_last_error(api, ctx_keypair);
        goto done;
    }

    /* Encapsulate using the public context */

    rc = alloc_encapsulate_2call
    (
        api             // Provider vtable
    ,   ctx_pub         // Context containing the public encapsulation key
    ,   &ciphertext     // Output allocated KEM ciphertext buffer
    ,   &ciphertext_len // Output KEM ciphertext length
    ,   &secret_enc     // Output allocated shared secret buffer
    ,   &secret_enc_len // Output shared secret length
    );

    print_rc("encapsulate(ctx_pub)", rc);
    if (rc != DVCO_CP_OK)
    {
        print_provider_last_error(api, ctx_pub);
        goto done;
    }

    printf("KEM ciphertext size: %zu bytes\n", ciphertext_len);
    printf("encapsulated secret size: %zu bytes\n", secret_enc_len);

    /* Decapsulate using the private context */

    rc = alloc_decapsulate_2call
    (
        api             // Provider vtable
    ,   ctx_priv        // Context containing the private decapsulation key
    ,   ciphertext      // KEM ciphertext generated by encapsulation
    ,   ciphertext_len  // Input KEM ciphertext length
    ,   &secret_dec     // Output allocated shared secret buffer
    ,   &secret_dec_len // Output shared secret length
    );

    print_rc("decapsulate(ctx_priv)", rc);
    if (rc != DVCO_CP_OK)
    {
        print_provider_last_error(api, ctx_priv);
        goto done;
    }

    printf("decapsulated secret size: %zu bytes\n", secret_dec_len);

    /* Verify shared-secret equality */

    if (secret_enc_len != secret_dec_len ||
        memcmp(secret_enc, secret_dec, secret_enc_len) != 0)
    {
        fprintf(stderr, "KEM shared secret mismatch\n");
        goto done;
    }

    printf("Shared secret comparison: MATCH\n");

    result = 0;

done:
    free(public_blob);
    free(ciphertext);

    secure_zero_free(private_blob, private_blob_len);
    secure_zero_free(secret_enc, secret_enc_len);
    secure_zero_free(secret_dec, secret_dec_len);

    if (ctx_keypair != NULL)
    {
        api->destroy(ctx_keypair);
    }

    if (ctx_pub != NULL)
    {
        api->destroy(ctx_pub);
    }

    if (ctx_priv != NULL)
    {
        api->destroy(ctx_priv);
    }

    return result;
}


int main(int argc, char **argv) 
{
    app_cfg_t cfg;
    kv_list_t kv = {0};

    void *dl_handle = NULL;
    dvco_cipher_provider_get_api_fn get_api_fn = NULL;
    const dvco_cipher_provider_api_t *api = NULL;
    dvco_cipher_provider_info_t info;

    const char *plain_text = NULL;
    const uint8_t *plain_bytes = NULL;
    size_t plain_len = 0u;
    uint16_t category;
    uint16_t variant;

    const uint8_t *aad_bytes = NULL;
    size_t aad_len = 0u;    

    int rc;
    int exit_code = 1;

    memset(&info, 0, sizeof(info));

    rc = parse_args(argc, argv, &cfg);
    if (rc != 0) {
        return (rc > 0) ? 0 : 1;
    }


    rc = parse_confstring(cfg.confstring, &kv);
    print_rc("parse_confstring", rc);
    if (rc != DVCO_CP_OK) {
        fprintf(stderr, "Invalid confstring: %s\n", cfg.confstring ? cfg.confstring : "(null)");
        goto done;
    }

    if (cfg.aad != NULL) {
        aad_bytes = (const uint8_t *)cfg.aad;
        aad_len = strlen(cfg.aad);
    }    

    plain_text  = cfg.plain;
    plain_bytes = (const uint8_t *)plain_text;
    plain_len   = strlen(plain_text);

    printf("Loading provider: %s\n", cfg.lib_path);

    dl_handle = dlopen(cfg.lib_path, RTLD_NOW);
    if (dl_handle == NULL) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        goto done;
    }

    get_api_fn = (dvco_cipher_provider_get_api_fn)dlsym(dl_handle, DVCO_CIPHER_PROVIDER_GET_API_SYMBOL);
    if (get_api_fn == NULL) {
        fprintf(stderr, "dlsym failed for symbol %s: %s\n",
                DVCO_CIPHER_PROVIDER_GET_API_SYMBOL, dlerror());
        goto done;
    }

    rc = get_api_fn(&api);
    print_rc("dvco_cipher_provider_get_api", rc);
    if (rc != DVCO_CP_OK || api == NULL) {
        goto done;
    }

    if (api->get_info == NULL)
    {
        fprintf(stderr, "Provider API is missing get_info\n");
        goto done;
    }

    rc = api->get_info(&info);
    print_rc("get_info", rc);
    if (rc != DVCO_CP_OK) {
        goto done;
    }

    rc = validate_provider_metadata(&info);
    print_rc("validate_provider_metadata", rc);
    if (rc != DVCO_CP_OK)
    {
        goto done;
    }    

    rc = validate_provider_api(api);
    print_rc("validate_provider_api", rc);
    if (rc != DVCO_CP_OK)
    {
        goto done;
    }    

    category = get_main_category(&info);
    variant = get_category_variant(&info);

    printf("Provider info:\n");
    printf("  abi              : %u.%u\n", info.abi_major, info.abi_minor);
    printf("  name             : %s\n", info.provider_name ? info.provider_name : "(null)");
    printf("  version          : %s\n", info.provider_version ? info.provider_version : "(null)");
    printf("  desc             : %s\n", info.provider_desc ? info.provider_desc : "(null)");
    printf("  meta cid         : %u\n", (unsigned)info.cid);
    printf("  pad_apply        : %s\n", info.pad_apply ? "true" : "false");
    printf("  pad_block_size   : %zu\n", info.pad_block_size);
    printf("  category         : %s (%u)\n", category_name(category), (unsigned)category);
    printf("  category variant : %u\n", (unsigned)variant);
    printf("  category raw     : 0x%04x\n", (unsigned)info.category_flags);

    printf("  capability flags : 0x%016" PRIx64 "\n",
        info.capability_flags);

    printf("  external integrity check : %s\n",
        (info.capability_flags & CRAG_CAP_EXTERNAL_INTEGRITY_CHECK)
            ? "REQUIRED"
            : "NOT REQUIRED");    

    rc = validate_provider_category(&info);
    if (rc != DVCO_CP_OK) {
        goto done;
    }

    if (api->encrypt != NULL)
    {
        // The provider supports encrypt/decrypt.
        // Select the test according to the provider category.        
        if (category == CRAG_PROVIDER_CATEGORY_SYMMETRIC)
        {
            printf("test path        : symmetric\n");
            exit_code = run_symmetric_provider_test(
                api, &info, &kv, plain_bytes, plain_len,
                plain_text, aad_bytes, aad_len);
        }
        else
        {
            printf("test path        : asymmetric\n");
            exit_code = run_asymmetric_provider_test(
                api, &info, &kv, plain_bytes, plain_len,
                plain_text, aad_bytes, aad_len);
        }

        if (exit_code != 0)
        {
            goto done;
        }
    }

    if (api->encapsulate != NULL)
    {
        // The provider supports encapsulate/decapsulate.
        // Execute the KEM-specific test.        
        printf("test path        : KEM\n");
        exit_code = run_kem_provider_test(api, &kv);
    }



    if (exit_code == 0) {
        printf("[PASS] Provider interface exercised successfully.\n");
    }

done:
    if (dl_handle != NULL) {
        dlclose(dl_handle);
    }

    free_kv_list(&kv);
    return exit_code;
}
