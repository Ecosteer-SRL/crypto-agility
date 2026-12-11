// SPDX-FileCopyrightText: 2026 Ecosteer srl
// SPDX-License-Identifier: MIT
// ver: 1.0 2026-12-11
//
// conf:
//   level=512|768|1024           optional, default=768
//
// rules:
//   - level is fixed at create()
//   - rotate() generates a new ML-KEM keypair
//   - serialize_shareable() exports the raw FIPS 203 encapsulation key
//   - serialize_private() exports the raw FIPS 203 expanded decapsulation key
//   - deserialize_shareable() installs public-only state
//   - deserialize_private() restores both the private and embedded public key
//   - reset() clears diagnostics without changing the installed keys
//   - encapsulate() and decapsulate() implement the KEM operations
//   - no payload encryption, padding or key derivation is performed here
//
// Uses mlkem-native v2.1.0 through the portable C multilevel integration.
// Compile with the same MLK_CONFIG_FILE as mlkem_native_all.c.

#include "ciphers/cipher_provider.h"
#include "mlkem/mlkem_native_all.h"

#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define DVCO_CIPHER_ID                 4098u
#define DVCO_MLKEM_PROVIDER_NAME       "mlkem"
#define DVCO_MLKEM_PROVIDER_VERSION    "1.0"
#define DVCO_MLKEM_PROVIDER_DESC       "CRAG ML-KEM asymmetric KEM provider (mlkem-native)"
#define DVCO_MLKEM_DEFAULT_LEVEL       768u

// --------------------------------------------------------------------------
// Parameter-set dispatch
// --------------------------------------------------------------------------

typedef struct mlkem_params_s {
    unsigned int level;
    size_t pk_len;
    size_t sk_len;
    size_t ct_len;
    size_t ss_len;

    int (*keypair)(uint8_t *pk, uint8_t *sk);
    int (*enc)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    int (*dec)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
    int (*check_pk)(const uint8_t *pk);
    int (*check_sk)(const uint8_t *sk);
} mlkem_params_t;

static const mlkem_params_t g_mlkem_params[] = {
    {
        512u,
        MLKEM512_PUBLICKEYBYTES,
        MLKEM512_SECRETKEYBYTES,
        MLKEM512_CIPHERTEXTBYTES,
        MLKEM512_BYTES,
        mlkem512_keypair,
        mlkem512_enc,
        mlkem512_dec,
        mlkem512_check_pk,
        mlkem512_check_sk
    },
    {
        768u,
        MLKEM768_PUBLICKEYBYTES,
        MLKEM768_SECRETKEYBYTES,
        MLKEM768_CIPHERTEXTBYTES,
        MLKEM768_BYTES,
        mlkem768_keypair,
        mlkem768_enc,
        mlkem768_dec,
        mlkem768_check_pk,
        mlkem768_check_sk
    },
    {
        1024u,
        MLKEM1024_PUBLICKEYBYTES,
        MLKEM1024_SECRETKEYBYTES,
        MLKEM1024_CIPHERTEXTBYTES,
        MLKEM1024_BYTES,
        mlkem1024_keypair,
        mlkem1024_enc,
        mlkem1024_dec,
        mlkem1024_check_pk,
        mlkem1024_check_sk
    }
};

// --------------------------------------------------------------------------
// Opaque ctx implementation
// --------------------------------------------------------------------------

typedef struct mlkem_cipher_ctx_s {
    const mlkem_params_t *params;

    uint8_t *pk;                    // NULL until public material is installed
    uint8_t *sk;                    // NULL in a public-only context

    const char *last_err;           // points to a static diagnostic string
} mlkem_cipher_ctx_t;

static mlkem_cipher_ctx_t *mlkem_ctx_from_opaque(dvco_cipher_ctx_t *ctx) {
    return (mlkem_cipher_ctx_t *)ctx;
}

// --------------------------------------------------------------------------
// Internal helpers
// --------------------------------------------------------------------------

static int mlkem_set_error(mlkem_cipher_ctx_t *ctx, int rc, const char *msg) {
    if (ctx != NULL) {
        ctx->last_err = msg;
    }
    return rc;
}

static void mlkem_secure_zero(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;

    while (n-- > 0u) {
        *vp++ = 0u;
    }
}

// Do not return early on the first differing byte of private material.
static int mlkem_blob_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    volatile uint8_t diff = 0u;
    size_t i;

    for (i = 0u; i < n; i++) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }

    return diff == 0u;
}

static const mlkem_params_t *mlkem_find_params(unsigned int level) {
    size_t i;

    for (i = 0u; i < sizeof(g_mlkem_params) / sizeof(g_mlkem_params[0]); i++) {
        if (g_mlkem_params[i].level == level) {
            return &g_mlkem_params[i];
        }
    }

    return NULL;
}

static int mlkem_load_cfg(mlkem_cipher_ctx_t *ctx,
                          const dvco_kv_t *cfg, size_t cfg_count) {
    unsigned int level = DVCO_MLKEM_DEFAULT_LEVEL;
    size_t i;
    int level_seen = 0;

    if (cfg_count != 0u && cfg == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    for (i = 0u; i < cfg_count; i++) {
        if (cfg[i].key == NULL || cfg[i].value == NULL) {
            return DVCO_CP_ERR_CONFIG;
        }

        if (strcmp(cfg[i].key, "level") != 0 || level_seen) {
            return DVCO_CP_ERR_CONFIG;
        }

        if (strcmp(cfg[i].value, "512") == 0) {
            level = 512u;
        } else if (strcmp(cfg[i].value, "768") == 0) {
            level = 768u;
        } else if (strcmp(cfg[i].value, "1024") == 0) {
            level = 1024u;
        } else {
            return DVCO_CP_ERR_CONFIG;
        }

        level_seen = 1;
    }

    ctx->params = mlkem_find_params(level);
    return ctx->params != NULL ? DVCO_CP_OK : DVCO_CP_ERR_CONFIG;
}

static void mlkem_replace_keys(mlkem_cipher_ctx_t *ctx,
                               uint8_t *pk, uint8_t *sk) {
    if (ctx->sk != NULL) {
        mlkem_secure_zero(ctx->sk, ctx->params->sk_len);
        free(ctx->sk);
    }

    free(ctx->pk);

    ctx->pk = pk;
    ctx->sk = sk;
}

static int mlkem_native_error(mlkem_cipher_ctx_t *ctx, int native_rc,
                              const char *msg) {
#ifdef MLK_ERR_OUT_OF_MEMORY
    if (native_rc == MLK_ERR_OUT_OF_MEMORY) {
        return mlkem_set_error(ctx, DVCO_CP_ERR_ALLOC, msg);
    }
#else
    (void)native_rc;
#endif
    return mlkem_set_error(ctx, DVCO_CP_ERR_CRYPTO, msg);
}

// Sizing calls do not copy data and require no output allocation.
static int mlkem_copy_to_out(const uint8_t *data, size_t len, dvco_buf_t *out) {
    out->len = len;

    if (out->data == NULL) {
        return DVCO_CP_OK;
    }

    if (out->cap < len) {
        return DVCO_CP_ERR_BUFFER_TOO_SMALL;
    }

    memcpy(out->data, data, len);
    return DVCO_CP_OK;
}

// The native KEM API requires distinct, non-overlapping buffers.
static int mlkem_buffers_overlap(const void *a, size_t a_len,
                                 const void *b, size_t b_len) {
    uintptr_t ap = (uintptr_t)a;
    uintptr_t bp = (uintptr_t)b;

    if (a_len == 0u || b_len == 0u) {
        return 0;
    }

    return ap <= bp ? (bp - ap < a_len) : (ap - bp < b_len);
}

// --------------------------------------------------------------------------
// Provider API implementation
// --------------------------------------------------------------------------

static int mlkem_get_info(dvco_cipher_provider_info_t *out_info) {
    if (out_info == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    memset(out_info, 0, sizeof(*out_info));

    out_info->abi_major        = DVCO_CIPHER_PROVIDER_API_VERSION_MAJOR;
    out_info->abi_minor        = DVCO_CIPHER_PROVIDER_API_VERSION_MINOR;
    out_info->provider_name    = DVCO_MLKEM_PROVIDER_NAME;
    out_info->provider_version = DVCO_MLKEM_PROVIDER_VERSION;
    out_info->provider_desc    = DVCO_MLKEM_PROVIDER_DESC;
    out_info->cid              = DVCO_CIPHER_ID;
    out_info->pad_apply        = false;
    out_info->pad_block_size   = 1u;
    out_info->category_flags   = CRAG_PROVIDER_CATEGORY_ASYMMETRIC;
    out_info->capability_flags = 0u;

    return DVCO_CP_OK;
}

static int mlkem_create(const dvco_kv_t *cfg, size_t cfg_count,
                        dvco_cipher_ctx_t **out_ctx) {
    mlkem_cipher_ctx_t *ctx;
    int rc;

    if (out_ctx == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    *out_ctx = NULL;

    ctx = (mlkem_cipher_ctx_t *)calloc(1u, sizeof(*ctx));
    if (ctx == NULL) {
        return DVCO_CP_ERR_ALLOC;
    }

    rc = mlkem_load_cfg(ctx, cfg, cfg_count);
    if (rc != DVCO_CP_OK) {
        free(ctx);
        return rc;
    }

    *out_ctx = (dvco_cipher_ctx_t *)ctx;
    return DVCO_CP_OK;
}

static void mlkem_destroy(dvco_cipher_ctx_t *ctx) {
    mlkem_cipher_ctx_t *m = mlkem_ctx_from_opaque(ctx);

    if (m == NULL) {
        return;
    }

    mlkem_replace_keys(m, NULL, NULL);
    mlkem_secure_zero(m, sizeof(*m));
    free(m);
}

static int mlkem_reset(dvco_cipher_ctx_t *ctx) {
    mlkem_cipher_ctx_t *m = mlkem_ctx_from_opaque(ctx);

    if (m == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    m->last_err = NULL;
    return DVCO_CP_OK;
}

static int mlkem_rotate(dvco_cipher_ctx_t *ctx) {
    mlkem_cipher_ctx_t *m = mlkem_ctx_from_opaque(ctx);
    uint8_t *pk;
    uint8_t *sk;
    int native_rc;

    if (m == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    m->last_err = NULL;

    pk = (uint8_t *)malloc(m->params->pk_len);
    sk = (uint8_t *)malloc(m->params->sk_len);

    if (pk == NULL || sk == NULL) {
        free(pk);
        free(sk);
        return mlkem_set_error(m, DVCO_CP_ERR_ALLOC, "key allocation failed");
    }

    native_rc = m->params->keypair(pk, sk);
    if (native_rc != 0) {
        mlkem_secure_zero(sk, m->params->sk_len);
        free(sk);
        free(pk);
        return mlkem_native_error(m, native_rc, "ML-KEM key generation failed");
    }

    // Activate only after successful key generation.
    mlkem_replace_keys(m, pk, sk);
    return DVCO_CP_OK;
}

static int mlkem_serialize_shareable(dvco_cipher_ctx_t *ctx, dvco_buf_t *out) {
    mlkem_cipher_ctx_t *m = mlkem_ctx_from_opaque(ctx);

    if (m == NULL || out == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    m->last_err = NULL;
    out->len = 0u;

    if (m->pk == NULL) {
        return mlkem_set_error(m, DVCO_CP_ERR_BAD_STATE, "no public key installed");
    }

    return mlkem_copy_to_out(m->pk, m->params->pk_len, out);
}

static int mlkem_deserialize_shareable(dvco_cipher_ctx_t *ctx,
                                       const uint8_t *in_data, size_t in_len) {
    mlkem_cipher_ctx_t *m = mlkem_ctx_from_opaque(ctx);
    uint8_t *pk;
    int native_rc;

    if (m == NULL || in_data == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    m->last_err = NULL;

    if (in_len != m->params->pk_len) {
        return mlkem_set_error(m, DVCO_CP_ERR_PARSE,
                               "invalid public key length for configured level");
    }

    native_rc = m->params->check_pk(in_data);
    if (native_rc != 0) {
#ifdef MLK_ERR_OUT_OF_MEMORY
        if (native_rc == MLK_ERR_OUT_OF_MEMORY) {
            return mlkem_set_error(m, DVCO_CP_ERR_ALLOC, "public key check failed");
        }
#endif
        return mlkem_set_error(m, DVCO_CP_ERR_PARSE, "invalid ML-KEM public key");
    }

    pk = (uint8_t *)malloc(in_len);
    if (pk == NULL) {
        return mlkem_set_error(m, DVCO_CP_ERR_ALLOC, "public key allocation failed");
    }

    memcpy(pk, in_data, in_len);

    // Install public-only state and remove any previously installed private key.
    mlkem_replace_keys(m, pk, NULL);
    return DVCO_CP_OK;
}

static int mlkem_compare_shareable(dvco_cipher_ctx_t *ctx,
                                   const uint8_t *blob, size_t blob_len) {
    mlkem_cipher_ctx_t *m = mlkem_ctx_from_opaque(ctx);

    if (m == NULL || blob == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    m->last_err = NULL;

    if (m->pk == NULL) {
        return mlkem_set_error(m, DVCO_CP_ERR_BAD_STATE, "no public key installed");
    }

    if (blob_len != m->params->pk_len ||
        memcmp(m->pk, blob, blob_len) != 0) {
        return mlkem_set_error(m, DVCO_CP_ERR_PARSE, "public key blob mismatch");
    }

    return DVCO_CP_OK;
}

static int mlkem_serialize_private(dvco_cipher_ctx_t *ctx, dvco_buf_t *out) {
    mlkem_cipher_ctx_t *m = mlkem_ctx_from_opaque(ctx);

    if (m == NULL || out == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    m->last_err = NULL;
    out->len = 0u;

    if (m->sk == NULL) {
        return mlkem_set_error(m, DVCO_CP_ERR_BAD_STATE, "no private key installed");
    }

    return mlkem_copy_to_out(m->sk, m->params->sk_len, out);
}

static int mlkem_deserialize_private(dvco_cipher_ctx_t *ctx,
                                     const uint8_t *in_data, size_t in_len) {
    mlkem_cipher_ctx_t *m = mlkem_ctx_from_opaque(ctx);
    const uint8_t *embedded_pk;
    uint8_t *pk;
    uint8_t *sk;
    int native_rc;

    if (m == NULL || in_data == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    m->last_err = NULL;

    if (in_len != m->params->sk_len) {
        return mlkem_set_error(m, DVCO_CP_ERR_PARSE,
                               "invalid private key length for configured level");
    }

    // Expanded FIPS 203 private key layout:
    //   dk_PKE || ek || H(ek) || z
    // Both H(ek) and z are 32 bytes.
    embedded_pk = in_data + in_len - m->params->pk_len - 64u;

    // FIPS 203 private key hash check and embedded public key modulus check.
    // These checks do not constitute a full keypair consistency test.
    native_rc = m->params->check_sk(in_data);
    if (native_rc == 0) {
        native_rc = m->params->check_pk(embedded_pk);
    }

    if (native_rc != 0) {
#ifdef MLK_ERR_OUT_OF_MEMORY
        if (native_rc == MLK_ERR_OUT_OF_MEMORY) {
            return mlkem_set_error(m, DVCO_CP_ERR_ALLOC, "private key check failed");
        }
#endif
        return mlkem_set_error(m, DVCO_CP_ERR_PARSE, "invalid ML-KEM private key");
    }

    pk = (uint8_t *)malloc(m->params->pk_len);
    sk = (uint8_t *)malloc(m->params->sk_len);

    if (pk == NULL || sk == NULL) {
        free(pk);
        free(sk);
        return mlkem_set_error(m, DVCO_CP_ERR_ALLOC, "key allocation failed");
    }

    memcpy(pk, embedded_pk, m->params->pk_len);
    memcpy(sk, in_data, m->params->sk_len);

    // Install the restored private key and its embedded public key together.
    mlkem_replace_keys(m, pk, sk);
    return DVCO_CP_OK;
}

static int mlkem_compare_private(dvco_cipher_ctx_t *ctx,
                                 const uint8_t *blob, size_t blob_len) {
    mlkem_cipher_ctx_t *m = mlkem_ctx_from_opaque(ctx);

    if (m == NULL || blob == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    m->last_err = NULL;

    if (m->sk == NULL) {
        return mlkem_set_error(m, DVCO_CP_ERR_BAD_STATE, "no private key installed");
    }

    if (blob_len != m->params->sk_len ||
        !mlkem_blob_equal(m->sk, blob, blob_len)) {
        return mlkem_set_error(m, DVCO_CP_ERR_PARSE, "private key blob mismatch");
    }

    return DVCO_CP_OK;
}

static int mlkem_encapsulate(dvco_cipher_ctx_t *public_ctx,
                             dvco_buf_t *out_kem_ciphertext,
                             dvco_buf_t *out_shared_secret) {
    mlkem_cipher_ctx_t *m = mlkem_ctx_from_opaque(public_ctx);
    int native_rc;

    if (m == NULL || out_kem_ciphertext == NULL ||
        out_shared_secret == NULL || out_kem_ciphertext == out_shared_secret) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    m->last_err = NULL;
    out_kem_ciphertext->len = 0u;
    out_shared_secret->len = 0u;

    if (m->pk == NULL) {
        return mlkem_set_error(m, DVCO_CP_ERR_BAD_STATE, "no public key installed");
    }

    // Report both lengths before deciding whether to perform encapsulation.
    out_kem_ciphertext->len = m->params->ct_len;
    out_shared_secret->len = m->params->ss_len;

    if (out_kem_ciphertext->data == NULL && out_shared_secret->data == NULL) {
        return DVCO_CP_OK;       // sizing query; no RNG consumption
    }

    if (out_kem_ciphertext->data == NULL || out_shared_secret->data == NULL ||
        out_kem_ciphertext->cap < m->params->ct_len ||
        out_shared_secret->cap < m->params->ss_len) {
        return DVCO_CP_ERR_BUFFER_TOO_SMALL;  // write neither output
    }

    if (mlkem_buffers_overlap(out_kem_ciphertext->data, m->params->ct_len,
                              out_shared_secret->data, m->params->ss_len)) {
        return mlkem_set_error(m, DVCO_CP_ERR_INVALID_ARG, "overlapping output buffers");
    }

    native_rc = m->params->enc(out_kem_ciphertext->data,
                               out_shared_secret->data, m->pk);
    if (native_rc != 0) {
        mlkem_secure_zero(out_kem_ciphertext->data, m->params->ct_len);
        mlkem_secure_zero(out_shared_secret->data, m->params->ss_len);
        out_kem_ciphertext->len = 0u;
        out_shared_secret->len = 0u;
        return mlkem_native_error(m, native_rc, "ML-KEM encapsulation failed");
    }

    return DVCO_CP_OK;
}

static int mlkem_decapsulate(dvco_cipher_ctx_t *private_ctx,
                             const uint8_t *kem_ciphertext,
                             size_t kem_ciphertext_len,
                             dvco_buf_t *out_shared_secret) {
    mlkem_cipher_ctx_t *m = mlkem_ctx_from_opaque(private_ctx);
    int native_rc;

    if (m == NULL || kem_ciphertext == NULL || out_shared_secret == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    m->last_err = NULL;
    out_shared_secret->len = 0u;

    if (m->sk == NULL) {
        return mlkem_set_error(m, DVCO_CP_ERR_BAD_STATE, "no private key installed");
    }

    if (kem_ciphertext_len != m->params->ct_len) {
        return mlkem_set_error(m, DVCO_CP_ERR_PARSE,
                               "invalid KEM ciphertext length for configured level");
    }

    out_shared_secret->len = m->params->ss_len;

    if (out_shared_secret->data == NULL) {
        return DVCO_CP_OK;       // sizing query; no decapsulation
    }

    if (out_shared_secret->cap < m->params->ss_len) {
        return DVCO_CP_ERR_BUFFER_TOO_SMALL;
    }

    if (mlkem_buffers_overlap(kem_ciphertext, kem_ciphertext_len,
                              out_shared_secret->data, m->params->ss_len)) {
        return mlkem_set_error(m, DVCO_CP_ERR_INVALID_ARG, "overlapping input/output buffers");
    }

    native_rc = m->params->dec(out_shared_secret->data,
                               kem_ciphertext, m->sk);
    if (native_rc != 0) {
        mlkem_secure_zero(out_shared_secret->data, m->params->ss_len);
        out_shared_secret->len = 0u;
        return mlkem_native_error(m, native_rc, "ML-KEM decapsulation failed");
    }

    // FIPS 203 implicit rejection is preserved. Success does not prove
    // that the encapsulating and decapsulating parties share the same secret.
    return DVCO_CP_OK;
}

static const char *mlkem_last_error(dvco_cipher_ctx_t *ctx) {
    mlkem_cipher_ctx_t *m = mlkem_ctx_from_opaque(ctx);

    return m != NULL ? m->last_err : NULL;
}

// --------------------------------------------------------------------------
// Static vtable
// --------------------------------------------------------------------------

static const dvco_cipher_provider_api_t g_mlkem_provider_api = {
    .get_info              = mlkem_get_info,
    .create                = mlkem_create,
    .destroy               = mlkem_destroy,
    .reset                 = mlkem_reset,
    .rotate                = mlkem_rotate,
    .serialize_shareable   = mlkem_serialize_shareable,
    .deserialize_shareable = mlkem_deserialize_shareable,
    .compare_shareable     = mlkem_compare_shareable,
    .serialize_private     = mlkem_serialize_private,
    .deserialize_private   = mlkem_deserialize_private,
    .compare_private       = mlkem_compare_private,
    .encrypt               = NULL,
    .decrypt               = NULL,
    .last_error            = mlkem_last_error,
    .encapsulate           = mlkem_encapsulate,
    .decapsulate           = mlkem_decapsulate
};

// --------------------------------------------------------------------------
// Plugin entry point
// --------------------------------------------------------------------------

int dvco_cipher_provider_get_api(const dvco_cipher_provider_api_t **out_api) {
    if (out_api == NULL) {
        return DVCO_CP_ERR_INVALID_ARG;
    }

    *out_api = &g_mlkem_provider_api;
    return DVCO_CP_OK;
}
