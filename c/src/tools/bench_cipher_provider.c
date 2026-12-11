// SPDX-FileCopyrightText: 2026 Daniel Grazioli (graz)
// SPDX-FileCopyrightText: 2026 Ecosteer srl
// SPDX-License-Identifier: MIT
// ver: 3.0 2026-12-11

//  ver: 3.0
//  added KEM benchmark support and ABI 3.0 API validation

//  ver: 2.0
//  capability_flag added

// bench_cipher_provider.c
//
// Linux benchmark harness for cipher providers.
//
// Purpose
// -------
// - Load one cipher provider at runtime from a shared library (.so)
// - Resolve dvco_cipher_provider_get_api()
// - Exercise the provider through the current cipher_provider.h vtable ABI
// - Measure provider-neutral encryption and decryption throughput
// - Measure key generation, encapsulation and decapsulation for KEM providers
// - Select benchmark paths from the supported vtable operation pairs
// - Adapt benchmark lifecycle to provider category metadata
//
// Benchmark semantics
// -------------------
// - One benchmark tool must work with all cipher providers.
// - Encryption benchmark:
//     repeat N times:
//         encrypt prepared plaintext using one initialized encryption context
// - Decryption benchmark supports two modes:
//     reuse:
//         create decrypt context once
//         import decrypt-capable material once
//         repeat N times:
//             decrypt reference ciphertext
//         destroy decrypt context
//     cycle:
//         repeat N times:
//             create decrypt context
//             import decrypt-capable material
//             decrypt reference ciphertext
//             destroy decrypt context
// - reuse is the default mode and reflects the normal cipher-instance lifecycle.
// - cycle measures full decrypt-context lifecycle overhead.
//
// - KEM benchmark:
//     rotate a key-pair context N times
//     export the last key pair and initialize independent public/private contexts
//     allocate output buffers and verify shared-secret equality
//     encapsulate N times using the public context and preallocated buffers
//     decapsulate the last ciphertext N times using the private context
//     verify shared-secret equality again
// - KEM timings exclude context setup, serialization, buffer allocation
//   and shared-secret comparison performed by this utility.
// - KEM timings include the provider's own overhead within each API call.
//
// Notes
// -----
// - This tool is not a replacement for test_cipher_provider.c.
// - test_cipher_provider.c certifies provider compliance.
// - bench_cipher_provider.c measures provider throughput through the ABI path.
// - Ciphertext is treated as opaque provider output.
// - Provider-specific IV/nonce/tag/tweak/frame internals are not inspected.
// - Padding is applied/unapplied outside the provider, according to provider metadata,
//   exactly as the current test tool does.

//  ver 1.5 21/07/2026
//  added AEAD AAD support

#include "ciphers/cipher_provider.h"
#include "padding/dvco_padding.h"

#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef DOP_SUCCESS
#define DOP_SUCCESS 0
#endif

#define BENCH_DEFAULT_SIZE 1024u
#define BENCH_DEFAULT_ITERS 100000u

typedef enum decrypt_mode_e {
    DECRYPT_MODE_REUSE = 0,
    DECRYPT_MODE_CYCLE = 1
} decrypt_mode_t;

typedef struct app_cfg_s {
    const char *lib_path;
    const char *confstring;
    size_t plain_len;
    size_t iters;
    decrypt_mode_t decrypt_mode;
    const char *aad;
} app_cfg_t;

typedef struct kv_list_s {
    dvco_kv_t *items;
    char      *storage;
    size_t     count;
} kv_list_t;

typedef struct bench_result_s {
    double enc_ms;
    double dec_ms;
    double total_ms;
    double enc_ops_sec;
    double dec_ops_sec;
    double enc_mib_sec;
    double dec_mib_sec;
} bench_result_t;

typedef struct kem_bench_result_s {
    double keygen_ms;
    double encap_ms;
    double decap_ms;
    double keygen_ops_sec;
    double encap_ops_sec;
    double decap_ops_sec;
} kem_bench_result_t;

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage:\n"
        "  %s --cipher <provider.so> [--confstring \"k1=v1;k2=v2\"] [--aad <text>] [--size <bytes>] [--iters <n>] [--decrypt-mode <reuse|cycle>]\n"
        "\n"
        "Aliases:\n"
        "  --lib <provider.so> is accepted as an alias for --cipher\n"
        "\n"
        "Decrypt modes:\n"
        "  reuse  create one decrypt context, import shareable material once, decrypt N times\n"
        "  cycle  create/import/decrypt/destroy once per iteration\n"
        "\n"
        "Default decrypt mode:\n"
        "  reuse\n"
        "\n"
        "KEM providers:\n"
        "  --size, --aad and --decrypt-mode apply only to encryption/decryption\n"
        "  --iters sets the iteration count for each KEM operation\n"
        "\n"
        "Examples:\n"
        "  %s --cipher ../../build/release/lib/libaes_gcm_provider.so \\\n"
        "     --confstring \"\" \\\n"
        "     --aad \"product-123\" \\\n"
        "     --size 1024 \\\n"
        "     --iters 100000 \\\n"
        "     --decrypt-mode reuse\n"
        "\n"
        "  %s --cipher ../../build/release/lib/libmlkem_provider.so --confstring \"level=768\" --iters 100000\n",
        prog,
        prog,
        prog
    );
}




static int parse_size_value(const char *s, size_t *out) {
    char *end = NULL;
    unsigned long long v;

    if (s == NULL || out == NULL || s[0] == '\0') {
        return -1;
    }

    errno = 0;
    v = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v == 0u) {
        return -1;
    }

    *out = (size_t)v;
    return 0;
}

static const char *decrypt_mode_to_string(decrypt_mode_t mode) {
    switch (mode) {
        case DECRYPT_MODE_REUSE:
            return "reuse";
        case DECRYPT_MODE_CYCLE:
            return "cycle";
        default:
            return "unknown";
    }
}

static int parse_decrypt_mode(const char *s, decrypt_mode_t *out) {
    if (s == NULL || out == NULL) {
        return -1;
    }

    if (strcmp(s, "reuse") == 0) {
        *out = DECRYPT_MODE_REUSE;
        return 0;
    }

    if (strcmp(s, "cycle") == 0) {
        *out = DECRYPT_MODE_CYCLE;
        return 0;
    }

    return -1;
}



static uint16_t get_main_category(const dvco_cipher_provider_info_t *info) {
    if (info == NULL) {
        return CRAG_PROVIDER_CATEGORY_UNSPECIFIED;
    }

    return (uint16_t)(info->category_flags & CRAG_PROVIDER_CATEGORY_MASK);
}

static uint16_t get_category_variant(const dvco_cipher_provider_info_t *info) {
    if (info == NULL) {
        return 0u;
    }

    return (uint16_t)((info->category_flags & CRAG_PROVIDER_CATEGORY_VARIANT_MASK) >> 8);
}

static const char *category_name(uint16_t category) {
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

static int validate_provider_category(const dvco_cipher_provider_info_t *info) {
    uint16_t category;
    uint16_t variant;

    if (info == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    category = get_main_category(info);
    variant = get_category_variant(info);

    if (variant != 0u) {
        fprintf(stderr, "Unsupported provider category variant: %u\n", (unsigned)variant);
        return DVCO_CP_ERR_NOT_SUPPORTED;
    }

    if (category != CRAG_PROVIDER_CATEGORY_SYMMETRIC &&
        category != CRAG_PROVIDER_CATEGORY_ASYMMETRIC) {
        fprintf(stderr, "Unsupported provider category: %u\n", (unsigned)category);
        return DVCO_CP_ERR_NOT_SUPPORTED;
    }

    return DVCO_CP_OK;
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

static int parse_args(int argc, char **argv, app_cfg_t *cfg)
{
    int i;

    if (cfg == NULL) {
        return -1;
    }

    memset(cfg, 0, sizeof(*cfg));
    cfg->confstring = "";
    cfg->plain_len = BENCH_DEFAULT_SIZE;
    cfg->iters = BENCH_DEFAULT_ITERS;
    cfg->decrypt_mode = DECRYPT_MODE_REUSE;

    for (i = 1; i < argc; i++) {
        if ((strcmp(argv[i], "--cipher") == 0 ||
             strcmp(argv[i], "--lib") == 0) &&
            (i + 1) < argc) {
            cfg->lib_path = argv[++i];

        } else if (strcmp(argv[i], "--confstring") == 0 &&
                   (i + 1) < argc) {
            cfg->confstring = argv[++i];

        } else if (strcmp(argv[i], "--aad") == 0 &&
                   (i + 1) < argc) {
            cfg->aad = argv[++i];

        } else if (strcmp(argv[i], "--size") == 0 &&
                   (i + 1) < argc) {
            if (parse_size_value(argv[++i], &cfg->plain_len) != 0) {
                fprintf(stderr, "Invalid --size value\n");
                return -1;
            }

        } else if (strcmp(argv[i], "--iters") == 0 &&
                   (i + 1) < argc) {
            if (parse_size_value(argv[++i], &cfg->iters) != 0) {
                fprintf(stderr, "Invalid --iters value\n");
                return -1;
            }

        } else if (strcmp(argv[i], "--decrypt-mode") == 0 &&
                   (i + 1) < argc) {
            if (parse_decrypt_mode(argv[++i], &cfg->decrypt_mode) != 0) {
                fprintf(stderr, "Invalid --decrypt-mode value\n");
                return -1;
            }

        } else if (strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 1;

        } else {
            fprintf(stderr, "Unknown or incomplete argument: %s\n", argv[i]);
            usage(argv[0]);
            return -1;
        }
    }

    if (cfg->lib_path == NULL) {
        fprintf(stderr, "Missing required --cipher argument\n");
        usage(argv[0]);
        return -1;
    }

    return 0;
}


static char *trim_inplace(char *s) {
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

    end = s + strlen(s) - 1u;
    while (end > s && isspace((unsigned char)*end)) {
        *end = '\0';
        end--;
    }

    return s;
}

static void free_kv_list(kv_list_t *kv) {
    if (kv == NULL) {
        return;
    }

    free(kv->items);
    free(kv->storage);

    kv->items = NULL;
    kv->storage = NULL;
    kv->count = 0u;
}

static int parse_confstring(const char *confstring, kv_list_t *out_kv) {
    size_t i;
    size_t pairs_max;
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

static void secure_zero_free(uint8_t *p, size_t n) {
    if (p != NULL) {
        if (n > 0u) {
            memset(p, 0, n);
        }
        free(p);
    }
}

static double elapsed_ms(const struct timespec *a, const struct timespec *b) {
    double sec;
    double nsec;

    sec = (double)(b->tv_sec - a->tv_sec);
    nsec = (double)(b->tv_nsec - a->tv_nsec);

    return (sec * 1000.0) + (nsec / 1000000.0);
}

static void fill_plaintext(uint8_t *p, size_t n) {
    size_t i;

    if (p == NULL) {
        return;
    }

    for (i = 0u; i < n; i++) {
        p[i] = (uint8_t)(i & 0xffu);
    }
}

static void print_provider_last_error(const dvco_cipher_provider_api_t *api, dvco_cipher_ctx_t *ctx) {
    const char *s;

    if (api == NULL || api->last_error == NULL) {
        return;
    }

    s = api->last_error(ctx);
    if (s != NULL && s[0] != '\0') {
        fprintf(stderr, "provider last_error: %s\n", s);
    }
}

static void print_provider_op_error(const char *op, int rc, const dvco_cipher_provider_api_t *api, dvco_cipher_ctx_t *ctx) {
    fprintf(stderr, "%s failed: rc=%d\n", op, rc);
    print_provider_last_error(api, ctx);
}

static int alloc_pad_if_needed(
    const dvco_cipher_provider_info_t *info,
    const uint8_t *plain,
    size_t plain_len,
    uint8_t **enc_in,
    size_t *enc_in_len
) {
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
    if (pad_len == 0u) {
        pad_len = block_size;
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

static int alloc_unpad_if_needed(
    const dvco_cipher_provider_info_t *info,
    const uint8_t *plain_in,
    size_t plain_in_len,
    uint8_t **plain_out,
    size_t *plain_out_len
) {
    int rc;
    uint8_t *buf = NULL;
    size_t len;

    if (info == NULL || plain_out == NULL || plain_out_len == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    *plain_out = NULL;
    *plain_out_len = 0u;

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
    b.len = 0u;
    b.cap = 0u;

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
    b.len = 0u;
    b.cap = 0u;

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
        (aad == NULL && aad_len > 0u)
        ) 
    {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    *out_buf = NULL;
    *out_len = 0u;

    b.data = NULL;
    b.len = 0u;
    b.cap = 0u;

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

static int alloc_encapsulate_2call
(
    const dvco_cipher_provider_api_t *api,  // Provider vtable
    dvco_cipher_ctx_t *ctx,                 // Public encapsulation context
    dvco_buf_t *out_ciphertext,             // Allocated KEM ciphertext buffer
    dvco_buf_t *out_secret                  // Allocated shared secret buffer
)
{
    dvco_buf_t ciphertext = {0};
    dvco_buf_t secret = {0};
    int rc;

    if (api == NULL ||
        api->encapsulate == NULL ||
        ctx == NULL ||
        out_ciphertext == NULL ||
        out_secret == NULL)
    {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    memset(out_ciphertext, 0, sizeof(*out_ciphertext));
    memset(out_secret, 0, sizeof(*out_secret));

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

    // Preserve capacity separately from the actual output length.
    *out_ciphertext = ciphertext;
    *out_secret = secret;

    return DVCO_CP_OK;
}

static int alloc_decapsulate_2call
(
    const dvco_cipher_provider_api_t *api,  // Provider vtable
    dvco_cipher_ctx_t *ctx,                 // Private decapsulation context
    const uint8_t *ciphertext,              // Input KEM ciphertext
    size_t ciphertext_len,                  // KEM ciphertext length
    dvco_buf_t *out_secret                  // Allocated shared secret buffer
)
{
    dvco_buf_t secret = {0};
    int rc;

    if (api == NULL ||
        api->decapsulate == NULL ||
        ctx == NULL ||
        ciphertext == NULL ||
        ciphertext_len == 0u ||
        out_secret == NULL)
    {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    memset(out_secret, 0, sizeof(*out_secret));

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

    // Preserve capacity separately from the actual output length.
    *out_secret = secret;

    return DVCO_CP_OK;
}


static int run_encrypt_bench
(
    const dvco_cipher_provider_api_t *api,
    dvco_cipher_ctx_t *ctx,
    const uint8_t *in_data,
    size_t in_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *cipher_buf,
    size_t cipher_cap,
    size_t iters,
    bench_result_t *res
)
{
    struct timespec t0;
    struct timespec t1;
    dvco_buf_t out;
    size_t i;
    int rc;
    double seconds;
    double total_bytes;

    if (
        api == NULL ||
        api->encrypt == NULL ||
        ctx == NULL ||
        in_data == NULL ||
        cipher_buf == NULL ||
        res == NULL ||
        (aad == NULL && aad_len > 0u)
    )
    {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
        perror("clock_gettime encrypt start");
        return DVCO_CP_ERR_GENERIC;
    }

    for (i = 0u; i < iters; i++) {
        out.data = cipher_buf;
        out.len = cipher_cap;
        out.cap = cipher_cap;

        rc = api->encrypt
        (
            ctx,
            in_data,
            in_len,
            aad,
            aad_len,
            &out
        );

        if (rc != DVCO_CP_OK) {
            return rc;
        }
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
        perror("clock_gettime encrypt stop");
        return DVCO_CP_ERR_GENERIC;
    }

    res->enc_ms = elapsed_ms(&t0, &t1);
    seconds = res->enc_ms / 1000.0;
    total_bytes = (double)in_len * (double)iters;

    if (seconds > 0.0) {
        res->enc_ops_sec = (double)iters / seconds;
        res->enc_mib_sec = total_bytes / seconds / 1024.0 / 1024.0;
    }

    return DVCO_CP_OK;
}



static int run_decrypt_reuse_bench
(
    const dvco_cipher_provider_api_t *api,
    const dvco_kv_t *cfg_items,
    size_t cfg_count,
    const uint8_t *shareable,
    size_t shareable_len,
    const uint8_t *cipher_data,
    size_t cipher_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *plain_buf,
    size_t plain_cap,
    size_t measured_plain_len,
    size_t iters,
    bench_result_t *res
)
{
    struct timespec t0;
    struct timespec t1;
    dvco_cipher_ctx_t *ctx = NULL;
    dvco_buf_t out;
    size_t i;
    int rc;
    double seconds;
    double total_bytes;

    if (
        api == NULL ||
        api->create == NULL ||
        api->destroy == NULL ||
        api->deserialize_shareable == NULL ||
        api->decrypt == NULL ||
        shareable == NULL ||
        cipher_data == NULL ||
        plain_buf == NULL ||
        res == NULL ||
        (aad == NULL && aad_len > 0u)
    )
    {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    rc = api->create(cfg_items, cfg_count, &ctx);
    if (rc != DVCO_CP_OK || ctx == NULL) {
        if (ctx != NULL) {
            api->destroy(ctx);
        }
        return rc;
    }

    rc = api->deserialize_shareable(ctx, shareable, shareable_len);
    if (rc != DVCO_CP_OK) {
        api->destroy(ctx);
        return rc;
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
        perror("clock_gettime decrypt start");
        api->destroy(ctx);
        return DVCO_CP_ERR_GENERIC;
    }

    for (i = 0u; i < iters; i++) {
        out.data = plain_buf;
        out.len = plain_cap;
        out.cap = plain_cap;

        rc = api->decrypt
        (
            ctx,
            cipher_data,
            cipher_len,
            aad,
            aad_len,
            &out
        );

        if (rc != DVCO_CP_OK) {
            api->destroy(ctx);
            return rc;
        }
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
        perror("clock_gettime decrypt stop");
        api->destroy(ctx);
        return DVCO_CP_ERR_GENERIC;
    }

    api->destroy(ctx);

    res->dec_ms = elapsed_ms(&t0, &t1);
    seconds = res->dec_ms / 1000.0;
    total_bytes = (double)measured_plain_len * (double)iters;

    if (seconds > 0.0) {
        res->dec_ops_sec = (double)iters / seconds;
        res->dec_mib_sec = total_bytes / seconds / 1024.0 / 1024.0;
    }

    return DVCO_CP_OK;
}


static int run_decrypt_cycle_bench
(
    const dvco_cipher_provider_api_t *api,
    const dvco_kv_t *cfg_items,
    size_t cfg_count,
    const uint8_t *shareable,
    size_t shareable_len,
    const uint8_t *cipher_data,
    size_t cipher_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *plain_buf,
    size_t plain_cap,
    size_t measured_plain_len,
    size_t iters,
    bench_result_t *res
)
{
    struct timespec t0;
    struct timespec t1;
    dvco_buf_t out;
    size_t i;
    int rc;
    double seconds;
    double total_bytes;

    if (
        api == NULL ||
        api->create == NULL ||
        api->destroy == NULL ||
        api->deserialize_shareable == NULL ||
        api->decrypt == NULL ||
        shareable == NULL ||
        cipher_data == NULL ||
        plain_buf == NULL ||
        res == NULL ||
        (aad == NULL && aad_len > 0u)
    )
    {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
        perror("clock_gettime decrypt cycle start");
        return DVCO_CP_ERR_GENERIC;
    }

    for (i = 0u; i < iters; i++) {
        dvco_cipher_ctx_t *ctx = NULL;

        rc = api->create(cfg_items, cfg_count, &ctx);
        if (rc != DVCO_CP_OK || ctx == NULL) {
            if (ctx != NULL) {
                api->destroy(ctx);
            }
            return rc;
        }

        rc = api->deserialize_shareable(ctx, shareable, shareable_len);
        if (rc != DVCO_CP_OK) {
            api->destroy(ctx);
            return rc;
        }

        out.data = plain_buf;
        out.len = plain_cap;
        out.cap = plain_cap;

        rc = api->decrypt
        (
            ctx,
            cipher_data,
            cipher_len,
            aad,
            aad_len,
            &out
        );

        api->destroy(ctx);

        if (rc != DVCO_CP_OK) {
            return rc;
        }
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
        perror("clock_gettime decrypt cycle stop");
        return DVCO_CP_ERR_GENERIC;
    }

    res->dec_ms = elapsed_ms(&t0, &t1);
    seconds = res->dec_ms / 1000.0;
    total_bytes = (double)measured_plain_len * (double)iters;

    if (seconds > 0.0) {
        res->dec_ops_sec = (double)iters / seconds;
        res->dec_mib_sec = total_bytes / seconds / 1024.0 / 1024.0;
    }

    return DVCO_CP_OK;
}



static int run_decrypt_private_reuse_bench
(
    const dvco_cipher_provider_api_t *api,
    const dvco_kv_t *cfg_items,
    size_t cfg_count,
    const uint8_t *private_blob,
    size_t private_blob_len,
    const uint8_t *cipher_data,
    size_t cipher_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *plain_buf,
    size_t plain_cap,
    size_t measured_plain_len,
    size_t iters,
    bench_result_t *res
)
{
    struct timespec t0;
    struct timespec t1;
    dvco_cipher_ctx_t *ctx = NULL;
    dvco_buf_t out;
    size_t i;
    int rc;
    double seconds;
    double total_bytes;

    if (
        api == NULL ||
        api->create == NULL ||
        api->destroy == NULL ||
        api->deserialize_private == NULL ||
        api->decrypt == NULL ||
        private_blob == NULL ||
        cipher_data == NULL ||
        plain_buf == NULL ||
        res == NULL ||
        (aad == NULL && aad_len > 0u)
    )
    {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    rc = api->create(cfg_items, cfg_count, &ctx);
    if (rc != DVCO_CP_OK || ctx == NULL) {
        if (ctx != NULL) {
            api->destroy(ctx);
        }
        return rc;
    }

    rc = api->deserialize_private(ctx, private_blob, private_blob_len);
    if (rc != DVCO_CP_OK) {
        api->destroy(ctx);
        return rc;
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
        perror("clock_gettime decrypt start");
        api->destroy(ctx);
        return DVCO_CP_ERR_GENERIC;
    }

    for (i = 0u; i < iters; i++) {
        out.data = plain_buf;
        out.len = plain_cap;
        out.cap = plain_cap;

        rc = api->decrypt(
            ctx,
            cipher_data,
            cipher_len,
            aad,
            aad_len,
            &out
        );

        if (rc != DVCO_CP_OK) {
            api->destroy(ctx);
            return rc;
        }
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
        perror("clock_gettime decrypt stop");
        api->destroy(ctx);
        return DVCO_CP_ERR_GENERIC;
    }

    api->destroy(ctx);

    res->dec_ms = elapsed_ms(&t0, &t1);
    seconds = res->dec_ms / 1000.0;
    total_bytes = (double)measured_plain_len * (double)iters;

    if (seconds > 0.0) {
        res->dec_ops_sec = (double)iters / seconds;
        res->dec_mib_sec = total_bytes / seconds / 1024.0 / 1024.0;
    }

    return DVCO_CP_OK;
}


static int run_decrypt_private_cycle_bench
(
    const dvco_cipher_provider_api_t *api,
    const dvco_kv_t *cfg_items,
    size_t cfg_count,
    const uint8_t *private_blob,
    size_t private_blob_len,
    const uint8_t *cipher_data,
    size_t cipher_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *plain_buf,
    size_t plain_cap,
    size_t measured_plain_len,
    size_t iters,
    bench_result_t *res
)
{
    struct timespec t0;
    struct timespec t1;
    dvco_buf_t out;
    size_t i;
    int rc;
    double seconds;
    double total_bytes;

    if (
        api == NULL ||
        api->create == NULL ||
        api->destroy == NULL ||
        api->deserialize_private == NULL ||
        api->decrypt == NULL ||
        private_blob == NULL ||
        cipher_data == NULL ||
        plain_buf == NULL ||
        res == NULL ||
        (aad == NULL && aad_len > 0u)
    )
    {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
        perror("clock_gettime decrypt cycle start");
        return DVCO_CP_ERR_GENERIC;
    }

    for (i = 0u; i < iters; i++) {
        dvco_cipher_ctx_t *ctx = NULL;

        rc = api->create(cfg_items, cfg_count, &ctx);
        if (rc != DVCO_CP_OK || ctx == NULL) {
            if (ctx != NULL) {
                api->destroy(ctx);
            }
            return rc;
        }

        rc = api->deserialize_private(ctx, private_blob, private_blob_len);
        if (rc != DVCO_CP_OK) {
            api->destroy(ctx);
            return rc;
        }

        out.data = plain_buf;
        out.len = plain_cap;
        out.cap = plain_cap;

        rc = api->decrypt
        (
            ctx,
            cipher_data,
            cipher_len,
            aad,
            aad_len,
            &out
        );

        api->destroy(ctx);

        if (rc != DVCO_CP_OK) {
            return rc;
        }
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
        perror("clock_gettime decrypt cycle stop");
        return DVCO_CP_ERR_GENERIC;
    }

    res->dec_ms = elapsed_ms(&t0, &t1);
    seconds = res->dec_ms / 1000.0;
    total_bytes = (double)measured_plain_len * (double)iters;

    if (seconds > 0.0) {
        res->dec_ops_sec = (double)iters / seconds;
        res->dec_mib_sec = total_bytes / seconds / 1024.0 / 1024.0;
    }

    return DVCO_CP_OK;
}

static void print_results
(
    const app_cfg_t *cfg,
    const dvco_cipher_provider_info_t *info,
    size_t encrypt_input_len,
    size_t ciphertext_len,
    const bench_result_t *res
) 
{
    printf("provider              : %s\n", info->provider_name ? info->provider_name : "(null)");
    printf("version               : %s\n", info->provider_version ? info->provider_version : "(null)");
    printf("cid                   : %u\n", (unsigned)info->cid);
    printf("abi                   : %u.%u\n", info->abi_major, info->abi_minor);
    printf("pad_apply             : %s\n", info->pad_apply ? "true" : "false");
    printf("pad_block_size        : %zu\n", info->pad_block_size);
    printf("category              : %s (%u)\n",
           category_name(get_main_category(info)),
           (unsigned)get_main_category(info));
    printf("category variant      : %u\n", (unsigned)get_category_variant(info));
    printf("category raw          : 0x%04x\n", (unsigned)info->category_flags);

    printf("capability flags      : 0x%016" PRIx64 "\n",
        info->capability_flags);

    printf("external integrity    : %s\n",
        (info->capability_flags & CRAG_CAP_EXTERNAL_INTEGRITY_CHECK)
            ? "REQUIRED"
            : "NOT REQUIRED");
                      
    printf("cleartext size        : %zu bytes\n", cfg->plain_len);
    printf("encrypt input size    : %zu bytes\n", encrypt_input_len);
    printf("ciphertext size       : %zu bytes\n", ciphertext_len);
    
    if (cfg->aad != NULL)
    {
        printf("aad                   : %s (%zu bytes)\n",
            cfg->aad,
            strlen(cfg->aad));
    }

    printf("iterations            : %zu\n", cfg->iters);
    printf("decrypt mode          : %s\n", decrypt_mode_to_string(cfg->decrypt_mode));
    printf("\n");
    printf("encrypt time          : %.3f ms\n", res->enc_ms);
    if (cfg->decrypt_mode == DECRYPT_MODE_CYCLE) {
        printf("decrypt cycle time    : %.3f ms\n", res->dec_ms);
    } else {
        printf("decrypt time          : %.3f ms\n", res->dec_ms);
    }
    printf("total time            : %.3f ms\n", res->total_ms);
    printf("\n");
    printf("encrypt ops/s         : %.2f\n", res->enc_ops_sec);
    if (cfg->decrypt_mode == DECRYPT_MODE_CYCLE) {
        printf("decrypt cycles/s      : %.2f\n", res->dec_ops_sec);
    } else {
        printf("decrypt ops/s         : %.2f\n", res->dec_ops_sec);
    }
    printf("\n");
    printf("encrypt MiB/s         : %.2f\n", res->enc_mib_sec);
    if (cfg->decrypt_mode == DECRYPT_MODE_CYCLE) {
        printf("decrypt cycle MiB/s   : %.2f\n", res->dec_mib_sec);
    } else {
        printf("decrypt MiB/s         : %.2f\n", res->dec_mib_sec);
    }
}

static int run_encryption_provider_bench
(
    const dvco_cipher_provider_api_t *api,
    const dvco_cipher_provider_info_t *info,
    const app_cfg_t *cfg,
    const kv_list_t *kv
)
{
    dvco_cipher_ctx_t *ctx_enc = NULL;
    dvco_cipher_ctx_t *ctx_pub = NULL;
    dvco_cipher_ctx_t *ctx_dec_check = NULL;
    dvco_cipher_ctx_t *ctx_bench_enc = NULL;

    uint8_t *plain = NULL;
    uint8_t *encrypt_input = NULL;
    uint8_t *shareable = NULL;
    uint8_t *private_blob = NULL;
    uint8_t *ciphertext_ref = NULL;
    uint8_t *ciphertext_work = NULL;
    uint8_t *decrypted_raw = NULL;
    uint8_t *decrypted_cmp = NULL;
    uint8_t *bench_decrypt_buf = NULL;

    size_t encrypt_input_len = 0u;
    size_t shareable_len = 0u;
    size_t private_blob_len = 0u;
    size_t ciphertext_ref_len = 0u;
    size_t ciphertext_work_cap = 0u;
    size_t decrypted_raw_len = 0u;
    size_t decrypted_cmp_len = 0u;
    size_t bench_decrypt_cap = 0u;

    const uint8_t *aad_bytes = NULL;
    size_t aad_len = 0u;

    bench_result_t res;
    uint16_t main_category = get_main_category(info);
    int rc;
    int exit_code = 1;

    memset(&res, 0, sizeof(res));

    if (cfg->aad != NULL) 
    {
        aad_bytes = (const uint8_t *)cfg->aad;
        aad_len = strlen(cfg->aad);
    }

    plain = (uint8_t *)malloc(cfg->plain_len > 0u ? cfg->plain_len : 1u);
    if (plain == NULL) {
        fprintf(stderr, "malloc plaintext failed\n");
        goto done;
    }
    fill_plaintext(plain, cfg->plain_len);

    if (main_category == CRAG_PROVIDER_CATEGORY_ASYMMETRIC &&
        (api->serialize_private == NULL || api->deserialize_private == NULL)) {
        fprintf(stderr, "Asymmetric provider requires serialize_private and deserialize_private for this benchmark\n");
        goto done;
    }

    rc = api->create(kv->items, kv->count, &ctx_enc);
    if (rc != DVCO_CP_OK || ctx_enc == NULL) {
        print_provider_op_error("create(ctx_enc)", rc, api, ctx_enc);
        goto done;
    }

    rc = api->create(kv->items, kv->count, &ctx_dec_check);
    if (rc != DVCO_CP_OK || ctx_dec_check == NULL) {
        print_provider_op_error("create(ctx_dec_check)", rc, api, ctx_dec_check);
        goto done;
    }

    if (api->reset != NULL) {
        rc = api->reset(ctx_enc);
        if (rc != DVCO_CP_OK) {
            print_provider_op_error("reset(ctx_enc)", rc, api, ctx_enc);
            goto done;
        }
    }

    rc = api->rotate(ctx_enc);
    if (rc != DVCO_CP_OK) {
        print_provider_op_error("rotate(ctx_enc)", rc, api, ctx_enc);
        goto done;
    }

    rc = alloc_via_provider_2call(api->serialize_shareable, ctx_enc, &shareable, &shareable_len);
    if (rc != DVCO_CP_OK) {
        print_provider_op_error("serialize_shareable(ctx_enc)", rc, api, ctx_enc);
        goto done;
    }

    if (main_category == CRAG_PROVIDER_CATEGORY_SYMMETRIC) {
        rc = api->deserialize_shareable(ctx_dec_check, shareable, shareable_len);
        if (rc != DVCO_CP_OK) {
            print_provider_op_error("deserialize_shareable(ctx_dec_check)", rc, api, ctx_dec_check);
            goto done;
        }

        ctx_bench_enc = ctx_enc;
    } else {
        rc = alloc_via_provider_2call(api->serialize_private, ctx_enc, &private_blob, &private_blob_len);
        if (rc != DVCO_CP_OK) {
            print_provider_op_error("serialize_private(ctx_enc)", rc, api, ctx_enc);
            goto done;
        }

        rc = api->create(kv->items, kv->count, &ctx_pub);
        if (rc != DVCO_CP_OK || ctx_pub == NULL) {
            print_provider_op_error("create(ctx_pub)", rc, api, ctx_pub);
            goto done;
        }

        rc = api->deserialize_shareable(ctx_pub, shareable, shareable_len);
        if (rc != DVCO_CP_OK) {
            print_provider_op_error("deserialize_shareable(ctx_pub)", rc, api, ctx_pub);
            goto done;
        }

        rc = api->deserialize_private(ctx_dec_check, private_blob, private_blob_len);
        if (rc != DVCO_CP_OK) {
            print_provider_op_error("deserialize_private(ctx_dec_check)", rc, api, ctx_dec_check);
            goto done;
        }

        ctx_bench_enc = ctx_pub;
    }

    rc = alloc_pad_if_needed(info, plain, cfg->plain_len, &encrypt_input, &encrypt_input_len);
    if (rc != DVCO_CP_OK) {
        fprintf(stderr, "prepare encrypt input failed: rc=%d\n", rc);
        goto done;
    }

    rc = alloc_encrypt_2call(api, ctx_bench_enc, encrypt_input, encrypt_input_len, aad_bytes, aad_len, &ciphertext_ref, &ciphertext_ref_len);
    if (rc != DVCO_CP_OK) {
        print_provider_op_error("encrypt(correctness)", rc, api, ctx_bench_enc);
        goto done;
    }

    rc = alloc_decrypt_2call(api, ctx_dec_check, ciphertext_ref, ciphertext_ref_len, aad_bytes, aad_len, &decrypted_raw, &decrypted_raw_len);
    if (rc != DVCO_CP_OK) {
        print_provider_op_error("decrypt(correctness)", rc, api, ctx_dec_check);
        goto done;
    }

    rc = alloc_unpad_if_needed(info, decrypted_raw, decrypted_raw_len, &decrypted_cmp, &decrypted_cmp_len);
    if (rc != DVCO_CP_OK) {
        fprintf(stderr, "normalize decrypted failed: rc=%d\n", rc);
        goto done;
    }

    if (decrypted_cmp_len != cfg->plain_len || memcmp(decrypted_cmp, plain, cfg->plain_len) != 0) {
        fprintf(stderr, "Roundtrip mismatch: decrypted payload differs from input\n");
        goto done;
    }

    bench_decrypt_cap = decrypted_raw_len;

    if (ciphertext_ref_len > bench_decrypt_cap) {
        bench_decrypt_cap = ciphertext_ref_len;
    }

    bench_decrypt_buf = (uint8_t *)malloc(bench_decrypt_cap > 0u ? bench_decrypt_cap : 1u);
        if (bench_decrypt_buf == NULL) {
            fprintf(stderr, "malloc decrypt benchmark buffer failed\n");
            goto done;
        }

    ciphertext_work_cap = ciphertext_ref_len;
    ciphertext_work = (uint8_t *)malloc(ciphertext_work_cap > 0u ? ciphertext_work_cap : 1u);
    if (ciphertext_work == NULL) {
        fprintf(stderr, "malloc encrypt benchmark buffer failed\n");
        goto done;
    }

    rc = run_encrypt_bench(
        api,
        ctx_bench_enc,
        encrypt_input,
        encrypt_input_len,
        aad_bytes,
        aad_len,
        ciphertext_work,
        ciphertext_work_cap,
        cfg->iters,
        &res
    );

    if (rc != DVCO_CP_OK) {
        print_provider_op_error("encrypt benchmark", rc, api, ctx_bench_enc);
        goto done;
    }

    if (main_category == CRAG_PROVIDER_CATEGORY_SYMMETRIC) {
        if (cfg->decrypt_mode == DECRYPT_MODE_CYCLE) {
            rc = run_decrypt_cycle_bench(
                api,
                kv->items,
                kv->count,
                shareable,
                shareable_len,
                ciphertext_ref,
                ciphertext_ref_len,
                aad_bytes,
                aad_len,
                bench_decrypt_buf,
                bench_decrypt_cap,
                encrypt_input_len,
                cfg->iters,
                &res
            );
        } else {
            rc = run_decrypt_reuse_bench(
                api,
                kv->items,
                kv->count,
                shareable,
                shareable_len,
                ciphertext_ref,
                ciphertext_ref_len,
                aad_bytes,
                aad_len,
                bench_decrypt_buf,
                bench_decrypt_cap,
                encrypt_input_len,
                cfg->iters,
                &res
            );
        }
    } else {
        if (cfg->decrypt_mode == DECRYPT_MODE_CYCLE) {
            rc = run_decrypt_private_cycle_bench(
                api,
                kv->items,
                kv->count,
                private_blob,
                private_blob_len,
                ciphertext_ref,
                ciphertext_ref_len,
                aad_bytes,
                aad_len,
                bench_decrypt_buf,
                bench_decrypt_cap,
                encrypt_input_len,
                cfg->iters,
                &res
            );
        } else {
            rc = run_decrypt_private_reuse_bench(
                api,
                kv->items,
                kv->count,
                private_blob,
                private_blob_len,
                ciphertext_ref,
                ciphertext_ref_len,
                aad_bytes,
                aad_len,
                bench_decrypt_buf,
                bench_decrypt_cap,
                encrypt_input_len,
                cfg->iters,
                &res
            );
        }
    }
    if (rc != DVCO_CP_OK) {
        print_provider_op_error("decrypt benchmark", rc, api, NULL);
        goto done;
    }

    res.total_ms = res.enc_ms + res.dec_ms;
    print_results(cfg, info, encrypt_input_len, ciphertext_ref_len, &res);

    exit_code = 0;

done:
    secure_zero_free(plain, cfg->plain_len);
    secure_zero_free(encrypt_input, encrypt_input_len);
    secure_zero_free(decrypted_cmp, decrypted_cmp_len);
    secure_zero_free(bench_decrypt_buf, bench_decrypt_cap);
    secure_zero_free(ciphertext_work, ciphertext_work_cap);

    free(shareable);
    secure_zero_free(private_blob, private_blob_len);
    free(ciphertext_ref);
    free(decrypted_raw);

    if (api != NULL && ctx_enc != NULL && api->destroy != NULL) {
        api->destroy(ctx_enc);
    }
    if (api != NULL && ctx_pub != NULL && api->destroy != NULL) {
        api->destroy(ctx_pub);
    }
    if (api != NULL && ctx_dec_check != NULL && api->destroy != NULL) {
        api->destroy(ctx_dec_check);
    }
    return exit_code;
}

static int run_keygen_bench
(
    const dvco_cipher_provider_api_t *api,
    dvco_cipher_ctx_t *ctx,
    size_t iters,
    kem_bench_result_t *res
)
{
    struct timespec t0;
    struct timespec t1;
    size_t i;
    int rc;
    double seconds;

    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
        perror("clock_gettime keygen start");
        return DVCO_CP_ERR_GENERIC;
    }

    for (i = 0u; i < iters; i++) {
        rc = api->rotate(ctx);
        if (rc != DVCO_CP_OK) {
            return rc;
        }
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
        perror("clock_gettime keygen stop");
        return DVCO_CP_ERR_GENERIC;
    }

    res->keygen_ms = elapsed_ms(&t0, &t1);
    seconds = res->keygen_ms / 1000.0;

    if (seconds > 0.0) {
        res->keygen_ops_sec = (double)iters / seconds;
    }

    return DVCO_CP_OK;
}

static int run_encapsulate_bench
(
    const dvco_cipher_provider_api_t *api,
    dvco_cipher_ctx_t *ctx,
    dvco_buf_t *ciphertext,
    dvco_buf_t *secret,
    size_t iters,
    kem_bench_result_t *res
)
{
    struct timespec t0;
    struct timespec t1;
    size_t i;
    int rc;
    double seconds;

    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
        perror("clock_gettime encapsulate start");
        return DVCO_CP_ERR_GENERIC;
    }

    for (i = 0u; i < iters; i++) {
        ciphertext->len = ciphertext->cap;
        secret->len = secret->cap;

        rc = api->encapsulate(ctx, ciphertext, secret);
        if (rc != DVCO_CP_OK) {
            return rc;
        }
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
        perror("clock_gettime encapsulate stop");
        return DVCO_CP_ERR_GENERIC;
    }

    if (ciphertext->len == 0u ||
        ciphertext->len > ciphertext->cap ||
        secret->len == 0u ||
        secret->len > secret->cap) {
        return DVCO_CP_ERR_GENERIC;
    }

    res->encap_ms = elapsed_ms(&t0, &t1);
    seconds = res->encap_ms / 1000.0;

    if (seconds > 0.0) {
        res->encap_ops_sec = (double)iters / seconds;
    }

    return DVCO_CP_OK;
}

static int run_decapsulate_bench
(
    const dvco_cipher_provider_api_t *api,
    dvco_cipher_ctx_t *ctx,
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    dvco_buf_t *secret,
    size_t iters,
    kem_bench_result_t *res
)
{
    struct timespec t0;
    struct timespec t1;
    size_t i;
    int rc;
    double seconds;

    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
        perror("clock_gettime decapsulate start");
        return DVCO_CP_ERR_GENERIC;
    }

    for (i = 0u; i < iters; i++) {
        secret->len = secret->cap;

        rc = api->decapsulate(ctx, ciphertext, ciphertext_len, secret);
        if (rc != DVCO_CP_OK) {
            return rc;
        }
    }

    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
        perror("clock_gettime decapsulate stop");
        return DVCO_CP_ERR_GENERIC;
    }

    if (secret->len == 0u || secret->len > secret->cap) {
        return DVCO_CP_ERR_GENERIC;
    }

    res->decap_ms = elapsed_ms(&t0, &t1);
    seconds = res->decap_ms / 1000.0;

    if (seconds > 0.0) {
        res->decap_ops_sec = (double)iters / seconds;
    }

    return DVCO_CP_OK;
}

static void print_kem_results
(
    const app_cfg_t *cfg,
    const dvco_cipher_provider_info_t *info,
    size_t shareable_len,
    size_t private_blob_len,
    size_t ciphertext_len,
    size_t secret_len,
    const kem_bench_result_t *res
)
{
    printf("provider              : %s\n", info->provider_name ? info->provider_name : "(null)");
    printf("version               : %s\n", info->provider_version ? info->provider_version : "(null)");
    printf("cid                   : %u\n", (unsigned)info->cid);
    printf("abi                   : %u.%u\n", info->abi_major, info->abi_minor);
    printf("category              : %s (%u)\n",
           category_name(get_main_category(info)),
           (unsigned)get_main_category(info));
    printf("category variant      : %u\n", (unsigned)get_category_variant(info));
    printf("category raw          : 0x%04x\n", (unsigned)info->category_flags);
    printf("capability flags      : 0x%016" PRIx64 "\n", info->capability_flags);
    printf("benchmark             : KEM\n");
    printf("pad_apply             : N/A\n");
    printf("pad_block_size        : N/A\n");
    printf("external integrity    : N/A\n");
    printf("\n");

    printf("shareable size        : %zu bytes\n", shareable_len);
    printf("private size          : %zu bytes\n", private_blob_len);
    printf("ciphertext size       : %zu bytes\n", ciphertext_len);
    printf("shared secret size    : %zu bytes\n", secret_len);
    printf("iterations            : %zu\n", cfg->iters);
    printf("shared secret check   : MATCH\n");
    printf("\n");

    printf("keygen time           : %.3f ms\n", res->keygen_ms);
    printf("encapsulate time      : %.3f ms\n", res->encap_ms);
    printf("decapsulate time      : %.3f ms\n", res->decap_ms);
    printf("\n");

    printf("keygen ops/s          : %.2f\n", res->keygen_ops_sec);
    printf("encapsulate ops/s     : %.2f\n", res->encap_ops_sec);
    printf("decapsulate ops/s     : %.2f\n", res->decap_ops_sec);
    printf("\n");

    printf("keygen avg            : %.3f us\n", res->keygen_ms * 1000.0 / (double)cfg->iters);
    printf("encapsulate avg       : %.3f us\n", res->encap_ms * 1000.0 / (double)cfg->iters);
    printf("decapsulate avg       : %.3f us\n", res->decap_ms * 1000.0 / (double)cfg->iters);
}

static int run_kem_provider_bench
(
    const dvco_cipher_provider_api_t *api,
    const dvco_cipher_provider_info_t *info,
    const app_cfg_t *cfg,
    const kv_list_t *kv
)
{
    dvco_cipher_ctx_t *ctx_keypair = NULL;
    dvco_cipher_ctx_t *ctx_pub = NULL;
    dvco_cipher_ctx_t *ctx_priv = NULL;

    uint8_t *shareable = NULL;
    size_t shareable_len = 0u;

    uint8_t *private_blob = NULL;
    size_t private_blob_len = 0u;

    dvco_buf_t ciphertext = {0};
    dvco_buf_t secret_enc = {0};
    dvco_buf_t secret_dec = {0};

    kem_bench_result_t res = {0};
    int rc;
    int exit_code = 1;

    /* Prepare the key-pair context before measuring rotate(). */
    rc = api->create(kv->items, kv->count, &ctx_keypair);
    if (rc != DVCO_CP_OK || ctx_keypair == NULL) {
        print_provider_op_error("create(ctx_keypair)", rc, api, ctx_keypair);
        goto done;
    }

    rc = api->reset(ctx_keypair);
    if (rc != DVCO_CP_OK) {
        print_provider_op_error("reset(ctx_keypair)", rc, api, ctx_keypair);
        goto done;
    }

    rc = run_keygen_bench(api, ctx_keypair, cfg->iters, &res);
    if (rc != DVCO_CP_OK) {
        print_provider_op_error("keygen benchmark", rc, api, ctx_keypair);
        goto done;
    }

    /* Use the last generated key pair for both KEM operation benchmarks. */
    rc = alloc_via_provider_2call(api->serialize_shareable, ctx_keypair, &shareable, &shareable_len);
    if (rc != DVCO_CP_OK) {
        print_provider_op_error("serialize_shareable(ctx_keypair)", rc, api, ctx_keypair);
        goto done;
    }

    rc = alloc_via_provider_2call(api->serialize_private, ctx_keypair, &private_blob, &private_blob_len);
    if (rc != DVCO_CP_OK) {
        print_provider_op_error("serialize_private(ctx_keypair)", rc, api, ctx_keypair);
        goto done;
    }

    rc = api->create(kv->items, kv->count, &ctx_pub);
    if (rc != DVCO_CP_OK || ctx_pub == NULL) {
        print_provider_op_error("create(ctx_pub)", rc, api, ctx_pub);
        goto done;
    }

    rc = api->deserialize_shareable(ctx_pub, shareable, shareable_len);
    if (rc != DVCO_CP_OK) {
        print_provider_op_error("deserialize_shareable(ctx_pub)", rc, api, ctx_pub);
        goto done;
    }

    /* Restore private material in an independent context. */
    rc = api->create(kv->items, kv->count, &ctx_priv);
    if (rc != DVCO_CP_OK || ctx_priv == NULL) {
        print_provider_op_error("create(ctx_priv)", rc, api, ctx_priv);
        goto done;
    }

    rc = api->deserialize_private(ctx_priv, private_blob, private_blob_len);
    if (rc != DVCO_CP_OK) {
        print_provider_op_error("deserialize_private(ctx_priv)", rc, api, ctx_priv);
        goto done;
    }

    /* Allocate the output buffers and check the KEM roundtrip before timing. */
    rc = alloc_encapsulate_2call
    (
        api,
        ctx_pub,
        &ciphertext,
        &secret_enc
    );

    if (rc != DVCO_CP_OK) {
        print_provider_op_error("encapsulate(correctness)", rc, api, ctx_pub);
        goto done;
    }

    rc = alloc_decapsulate_2call
    (
        api,
        ctx_priv,
        ciphertext.data,
        ciphertext.len,
        &secret_dec
    );

    if (rc != DVCO_CP_OK) {
        print_provider_op_error("decapsulate(correctness)", rc, api, ctx_priv);
        goto done;
    }

    if (secret_enc.len != secret_dec.len ||
        memcmp(secret_enc.data, secret_dec.data, secret_enc.len) != 0) {
        fprintf(stderr, "KEM shared secret mismatch before benchmark\n");
        goto done;
    }

    rc = run_encapsulate_bench(api, ctx_pub, &ciphertext, &secret_enc, cfg->iters, &res);
    if (rc != DVCO_CP_OK) {
        print_provider_op_error("encapsulate benchmark", rc, api, ctx_pub);
        goto done;
    }

    /* Repeatedly decapsulate the last ciphertext produced by encapsulation. */
    rc = run_decapsulate_bench(api, ctx_priv, ciphertext.data, ciphertext.len, &secret_dec, cfg->iters, &res);
    if (rc != DVCO_CP_OK) {
        print_provider_op_error("decapsulate benchmark", rc, api, ctx_priv);
        goto done;
    }

    /* Decapsulation success alone does not guarantee shared-secret equality. */
    if (secret_enc.len != secret_dec.len ||
        memcmp(secret_enc.data, secret_dec.data, secret_enc.len) != 0) {
        fprintf(stderr, "KEM shared secret mismatch after benchmark\n");
        goto done;
    }

    print_kem_results(cfg, info, shareable_len, private_blob_len,
                      ciphertext.len, secret_enc.len, &res);

    exit_code = 0;

done:
    secure_zero_free(shareable, shareable_len);
    secure_zero_free(private_blob, private_blob_len);
    free(ciphertext.data);
    secure_zero_free(secret_enc.data, secret_enc.cap);
    secure_zero_free(secret_dec.data, secret_dec.cap);

    if (ctx_keypair != NULL) {
        api->destroy(ctx_keypair);
    }
    if (ctx_pub != NULL) {
        api->destroy(ctx_pub);
    }
    if (ctx_priv != NULL) {
        api->destroy(ctx_priv);
    }

    return exit_code;
}

int main(int argc, char **argv) {
    app_cfg_t cfg;
    kv_list_t kv = {0};

    void *dl_handle = NULL;
    dvco_cipher_provider_get_api_fn get_api_fn = NULL;
    const dvco_cipher_provider_api_t *api = NULL;
    dvco_cipher_provider_info_t info;

    int rc;
    int exit_code = 1;

    memset(&info, 0, sizeof(info));

    rc = parse_args(argc, argv, &cfg);
    if (rc != 0) {
        return (rc > 0) ? 0 : 1;
    }

    rc = parse_confstring(cfg.confstring, &kv);
    if (rc != DVCO_CP_OK) {
        fprintf(stderr, "Invalid confstring: %s\n", cfg.confstring ? cfg.confstring : "(null)");
        goto done;
    }

    dl_handle = dlopen(cfg.lib_path, RTLD_NOW);
    if (dl_handle == NULL) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        goto done;
    }

    get_api_fn = (dvco_cipher_provider_get_api_fn)dlsym(dl_handle, DVCO_CIPHER_PROVIDER_GET_API_SYMBOL);
    if (get_api_fn == NULL) {
        fprintf(stderr, "dlsym failed for symbol %s: %s\n", DVCO_CIPHER_PROVIDER_GET_API_SYMBOL, dlerror());
        goto done;
    }

    rc = get_api_fn(&api);
    if (rc != DVCO_CP_OK || api == NULL) {
        fprintf(stderr, "dvco_cipher_provider_get_api failed: rc=%d\n", rc);
        goto done;
    }

    if (api->get_info == NULL) {
        fprintf(stderr, "Provider API is missing get_info\n");
        goto done;
    }

    rc = api->get_info(&info);
    if (rc != DVCO_CP_OK) {
        fprintf(stderr, "get_info failed: rc=%d\n", rc);
        goto done;
    }

    rc = validate_provider_metadata(&info);
    if (rc != DVCO_CP_OK)
    {
        goto done;
    }    

    rc = validate_provider_api(api);
    if (rc != DVCO_CP_OK) {
        goto done;
    }

    rc = validate_provider_category(&info);
    if (rc != DVCO_CP_OK) {
        goto done;
    }

    /* The provider may support either or both operation pairs. */
    if (api->encrypt != NULL) {
        exit_code = run_encryption_provider_bench(api, &info, &cfg, &kv);
        if (exit_code != 0) {
            goto done;
        }
    }

    if (api->encapsulate != NULL) {
        if (api->encrypt != NULL) {
            printf("\n");
        }

        exit_code = run_kem_provider_bench(api, &info, &cfg, &kv);
    }

done:
    if (dl_handle != NULL) {
        dlclose(dl_handle);
    }

    free_kv_list(&kv);
    return exit_code;
}
