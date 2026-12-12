<p align="left">
  <img src="docs/media/ecosteer-logo.png" alt="Ecosteer logo" width="220">
</p>

# CRAG — Crypto-Agility Framework

A framework for loading, using, replacing and rotating cryptographic providers at runtime.

## Contents

**I. Using CRAG**

1. [Overview and scope](#1-overview-and-scope)
2. [Using a provider](#2-using-a-provider)
3. [Shareable state, private state, and cryptographic outputs](#3-shareable-state-private-state-and-cryptographic-outputs)

**II. Provider ABI Reference**

4. [ABI versioning and plugin loading](#4-abi-versioning-and-plugin-loading)
5. [Common types, return codes, and
   utilities](#5-common-types-return-codes-and-utilities)
6. [Provider metadata](#6-provider-metadata)
7. [Provider API](#7-provider-api)
8. [Common API rules](#8-common-api-rules)

**III. Provider Implementation Guide**

9. [Implementation checklist](#9-implementation-checklist)
10. [Provider types and testing](#10-provider-types-and-testing)

---

# I. Using CRAG


## 1. Overview and scope

CRAG allows applications to load and switch between different cryptographic providers at runtime through a common C vtable interface. Each provider manages its own cryptographic algorithms, keys, state, and binary formats, allowing applications to change providers without modifying the code that uses them.

Once a provider is loaded, the application can use it through the common CRAG interface to perform supported operations, including encryption, decryption, key encapsulation, key decapsulation, state management, serialization, comparison, and diagnostics.

The interface supports several provider classes:

- Symmetric padded block-cipher providers.
- Symmetric non-padded stream-like providers.
- Symmetric authenticated-encryption (AEAD) providers.
- Asymmetric encryption providers, including hybrid constructions.
- Key Encapsulation Mechanism (KEM) providers, such as ML-KEM.


**Relationship with other cryptographic frameworks.** CRAG is
complementary to cryptographic APIs such as PSA Crypto. While PSA Crypto
provides a common interface to cryptographic operations and key
management, CRAG focuses on the runtime loading, coexistence, replacement
and rotation of independent cryptographic providers. A CRAG provider
can itself use PSA Crypto.

**Scope and assurance.** The objective of CRAG is not to implement
cryptographic algorithms, but to provide a framework that allows
applications to use different cryptographic implementations through
a common interface.

The project team does not claim to be a team of cryptographers.
The providers included in CRAG demonstrate how existing cryptographic
implementations can be integrated into the framework. Their inclusion
does not guarantee security or production suitability.

Users are responsible for evaluating the selected providers and
underlying cryptographic implementations for their intended application.


## 2. Using a provider


Each provider exposes a static vtable (`dvco_cipher_provider_api_t`). The application can call `get_info()` to obtain the provider metadata (see [§6](#6-provider-metadata)). Supported cryptographic operations are identified by the non-NULL function pointers in the vtable (see [§7](#7-provider-api)).

Each instance has its own context (`dvco_cipher_ctx_t *`), containing configuration, cryptographic state, temporary data, and error information. The context is opaque and is managed through the provider API.

To load a provider on a POSIX system:

1. Load the provider shared library with `dlopen()`.
2. Resolve `DVCO_CIPHER_PROVIDER_GET_API_SYMBOL` with `dlsym()`.
3. Call the exported function to obtain the vtable.
4. Call `get_info()` to check the reported ABI version and obtain any other metadata the application needs.

Only load trusted libraries built for the application's ABI version. See
[§4](#4-abi-versioning-and-plugin-loading) for details.

A typical sequence of calls after loading the provider is:

1. `create()` establishes a context which may require key generation or installation before it can perform cryptographic operations.
2. `rotate()` activates fresh state, or an applicable `deserialize_*()` method
   installs previously serialized state.
3. Call the supported cryptographic operations (`encrypt()`/`decrypt()` or
   `encapsulate()`/`decapsulate()`) and serialization or comparison methods
   when their required state is present.
4. If needed, call `reset()` to reset the context as documented by the provider.
5. Call `destroy()` to release the context. Before unloading the provider library, destroy all its contexts and stop using its vtable.


## 3. Shareable state, private state, and cryptographic outputs

CRAG uses the following types of binary data. Their formats are defined by the provider.

| Representation | Purpose | Typical contents and treatment |
|---|---|---|
| **Shareable** | Install the state needed by another provider instance. | Symmetric keys or public asymmetric keys. Protect any secret material. |
| **Private** | Local persistence and recovery, when supported. | Private keys, seeds, or configuration parameters. Protect secret material. |
| **Payload ciphertext** | Output of `encrypt()`, input to `decrypt()`. | Encrypted payload and any provider-defined IV, nonce, tag, tweak, or header. |
| **KEM ciphertext** | Output of `encapsulate()`, input to `decapsulate()`. | Bytes exchanged between parties to establish a shared secret. |
| **Shared secret** | Output of both KEM operations. | Secret bytes for use by the application. Must not be sent with the KEM ciphertext. |

For symmetric encryption providers, shareable state typically enables both encryption and decryption.
For asymmetric providers, public shareable state enables encryption or encapsulation,
as supported by the provider. Decryption or decapsulation requires private state.

A serialized blob may be self-contained or require a compatible context configuration.
Each provider must document the configuration required before importing its state.

`decrypt()` must accept the ciphertext format produced by `encrypt()`.
`decapsulate()` must accept the KEM ciphertext format produced by `encapsulate()`.

---

# II. Provider ABI Reference

## 4. ABI versioning and plugin loading

The public header `c/include/ciphers/cipher_provider.h` currently defines:

```c
#define DVCO_CIPHER_PROVIDER_API_VERSION_MAJOR 3u
#define DVCO_CIPHER_PROVIDER_API_VERSION_MINOR 0u
```


**ABI compatibility.** Providers and applications **MUST** use compatible ABI versions. Different major versions cannot be mixed, while minor versions may introduce backward-compatible changes. ABI 3.0 adds `encapsulate()` and `decapsulate()` after `last_error()`. The original method signatures and order are unchanged. Providers compiled for ABI 2.0 must not be loaded as ABI 3.0 providers; rebuild them against the new header.

**Known limitation.** The current plugin interface cannot check ABI compatibility before calling `get_info()`. An incompatible provider may therefore overwrite the application's metadata buffer.


### Plugin entry point

Every provider shared library must export the following function:

```c
int dvco_cipher_provider_get_api(
    const dvco_cipher_provider_api_t **out_api
);

#define DVCO_CIPHER_PROVIDER_GET_API_SYMBOL "dvco_cipher_provider_get_api"

typedef int (*dvco_cipher_provider_get_api_fn)(
    const dvco_cipher_provider_api_t **out_api
);
```

The entry point must validate `out_api`, return `DVCO_CP_OK` on success or a
non-OK status on failure, and supply a stable, static provider vtable through the
output pointer. The application uses `DVCO_CIPHER_PROVIDER_GET_API_SYMBOL` to find the exported function. Finding the symbol does not establish ABI compatibility.

## 5. Common types, return codes, and utilities

### Common public types

The ABI defines the following types:

```c
typedef uint16_t dvco_selector_t;
typedef struct dvco_cipher_ctx_s dvco_cipher_ctx_t;

typedef struct dvco_kv_s {
    const char *key;
    const char *value;
} dvco_kv_t;

typedef struct dvco_buf_s {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} dvco_buf_t;
```

`dvco_selector_t` is a 16-bit unsigned integer used for provider CID.
`dvco_kv_t` carries an application-owned provider-specific configuration key/value pair.
`create()` accepts an optional array of configuration parameters.
Each provider implementation defines which parameters are supported and how unknown parameters are handled.


`dvco_buf_t` is a structure used to manage output buffers. It contains three fields:
- `data`: pointer to the output buffer.
- `cap`: total capacity of the buffer, in bytes.
- `len`: number of bytes written, or the required buffer size when querying.


See [§8.1](#81-output-buffers) for how applications use output buffers, and [§7.15](#715-encapsulate--generate-a-shared-secret) for the two outputs of `encapsulate()`.

### Return codes

```c
typedef enum dvco_cp_rc_e {
    DVCO_CP_OK                       = 0,
    DVCO_CP_ERR_GENERIC              = 1,
    DVCO_CP_ERR_INVALID_ARG          = 2,
    DVCO_CP_ERR_BAD_STATE            = 3,
    DVCO_CP_ERR_NOT_SUPPORTED        = 4,
    DVCO_CP_ERR_ALLOC                = 5,
    DVCO_CP_ERR_BUFFER_TOO_SMALL     = 6,
    DVCO_CP_ERR_PARSE                = 7,
    DVCO_CP_ERR_CONFIG               = 8,
    DVCO_CP_ERR_CRYPTO               = 9
} dvco_cp_rc_t;
```


| Code suffix | Meaning / usual trigger |
|---|---|
| `OK` | Successful operation. |
| `GENERIC` | Fallback when no more specific status applies. |
| `INVALID_ARG` | Invalid pointer, inconsistent length/pointer pair, or incorrect API use. |
| `BAD_STATE` | Valid call, but required operational or serialized state is unavailable. |
| `NOT_SUPPORTED` | The provider does not implement an optional feature or rejects an unsupported mode such as AAD. |
| `ALLOC` | Memory allocation failed. |
| `BUFFER_TOO_SMALL` | A required output buffer is missing or too small during an execution call; report required lengths. |
| `PARSE` | Malformed shareable/private blob or payload/KEM ciphertext format. |
| `CONFIG` | Invalid provider-specific configuration or incompatible configuration combination. |
| `CRYPTO` | Cryptographic operation, randomness generation, padding verification, or authenticated decryption failed. |


### Framework keyfield utilities (not vtable methods)

```c
int dvco_cp_build_keyfield_payload(
    dvco_selector_t cid,
    const uint8_t *opaque,
    size_t opaque_len,
    dvco_buf_t *out
);

int dvco_cp_parse_keyfield_payload(
    const uint8_t *in_data,
    size_t in_len,
    dvco_selector_t *out_cid,
    const uint8_t **out_opaque,
    size_t *out_opaque_len
);
```


These utilities build and parse a binary field containing a provider CID followed by provider-defined data:

`[CID:2][opaque:N]`

The CID occupies 2 bytes in big-endian order. The remaining bytes contain data whose format is defined by the provider.

- **`dvco_cp_build_keyfield_payload()`:** Combines the CID and opaque data into an output buffer. The required size is `2 + opaque_len`. Supports the output buffer size query described in [§8.1](#81-output-buffers). Returns `DVCO_CP_ERR_INVALID_ARG` for invalid arguments or length overflow, and `DVCO_CP_ERR_BUFFER_TOO_SMALL` if the output buffer is insufficient. `opaque` may be `NULL` only when `opaque_len == 0`.

- **`dvco_cp_parse_keyfield_payload()`:** Extracts the CID and returns a pointer to the opaque data. The input must contain at least 2 bytes. Returns `DVCO_CP_ERR_PARSE` if it is too short, or `DVCO_CP_ERR_INVALID_ARG` for invalid pointers. No memory is allocated or copied: the returned pointer refers directly to the original input buffer.


## 6. Provider metadata


`get_info()` fills the application-provided `dvco_cipher_provider_info_t` structure with the following metadata:

```c
typedef struct dvco_cipher_provider_info_s {
    uint32_t abi_major;
    uint32_t abi_minor;
    const char *provider_name;
    const char *provider_version;
    const char *provider_desc;
    dvco_selector_t cid;
    bool   pad_apply;
    size_t pad_block_size;
    uint16_t category_flags;
    uint64_t capability_flags;
} dvco_cipher_provider_info_t;
```

On success, all fields must be initialized. The three string fields belong to the provider and must remain valid for its lifetime. The application must not modify or free them.

The `cid` must uniquely identify the provider among providers used by applications that exchange cryptographic data. CRAG does not assign CIDs automatically.

### Category flags

`category_flags` is a `uint16_t` bitmask telling the application how to handle
shareable and private state. It does not identify supported cryptographic operations:

```c
#define CRAG_PROVIDER_CATEGORY_MASK         0x00FFu
#define CRAG_PROVIDER_CATEGORY_VARIANT_MASK 0xFF00u
#define CRAG_PROVIDER_CATEGORY_UNSPECIFIED  0x0000u
#define CRAG_PROVIDER_CATEGORY_SYMMETRIC    0x0001u
#define CRAG_PROVIDER_CATEGORY_ASYMMETRIC   0x0002u
```


The lower 8 bits of `category_flags` identify the provider category (`SYMMETRIC`, `ASYMMETRIC`, or `UNSPECIFIED`). The upper 8 bits are reserved for variants whose meaning is not defined by the ABI. Current providers do not use these variant bits.

Each provider must declare the category that matches its implementation.
Symmetric shareable and private blobs may contain secret material. Asymmetric
shareable blobs contain public material; private blobs contain private material.
ML-KEM is an asymmetric provider.


### Capability flags and integrity guarantee

`capability_flags` is a **64-bit provider-level bitmask** describing
provider capabilities. These flags do not report the result of an individual decryption.
ABI 3.0 defines:

```c
#define CRAG_CAP_EXTERNAL_INTEGRITY_CHECK (UINT64_C(1) << 0)
```


The `CRAG_CAP_EXTERNAL_INTEGRITY_CHECK` flag determines how the application must handle decrypted plaintext:

- **Set:** the provider does not guarantee cryptographic integrity verification. The application **MUST** perform an external integrity check before accepting or processing the plaintext and reject it if the check fails.
- **Clear:** successful `decrypt()` guarantees that the provider has cryptographically verified plaintext integrity. Authentication failures **MUST** cause decryption to fail without exposing unauthenticated plaintext.

Every provider **MUST explicitly initialize `capability_flags`**, even when its value is zero. This flag applies only to payload decryption. KEM-only providers set it to zero; this says nothing about the validity of a KEM ciphertext or confirmation of a shared secret. For providers supporting payload decryption, the flag must reflect actual decryption behavior, not assumptions based on the algorithm or category.

The application **MUST** interpret these flags only when using compatible, trusted ABI metadata. Unknown capability bits provide no additional security guarantees. Any `decrypt()` failure requires plaintext rejection.

**Important:** CRCs and checksums detect accidental corruption but do not provide cryptographic authentication. They cannot replace authentication or override a cryptographic verification failure.


### Padding metadata

`pad_apply` and `pad_block_size` tell the application whether it must handle plaintext padding:

- **`pad_apply == true`:** the application must apply PKCS#7 padding before `encrypt()` and remove it after `decrypt()`, using the block size specified by `pad_block_size`.
- **`pad_apply == false`:** the application must not apply external padding. The provider handles input according to its implementation, which may include internal padding.

These fields must reflect actual payload padding behavior. KEM-only providers
set `pad_apply = false`; `pad_block_size` is not used.

## 7. Provider API

The full `dvco_cipher_provider_api_t` interface in `cipher_provider.h` consists of
**16 methods**. All providers use the same vtable layout. The declarations below
reproduce the method signatures and order.

```c
typedef struct dvco_cipher_provider_api_s {
    int (*get_info)(dvco_cipher_provider_info_t *out_info);

    int (*create)(
        const dvco_kv_t *cfg,
        size_t cfg_count,
        dvco_cipher_ctx_t **out_ctx
    );
    void (*destroy)(dvco_cipher_ctx_t *ctx);
    int (*reset)(dvco_cipher_ctx_t *ctx);
    int (*rotate)(dvco_cipher_ctx_t *ctx);

    int (*serialize_shareable)(dvco_cipher_ctx_t *ctx, dvco_buf_t *out);
    int (*deserialize_shareable)(
        dvco_cipher_ctx_t *ctx, const uint8_t *in_data, size_t in_len
    );
    int (*compare_shareable)(
        dvco_cipher_ctx_t *ctx, const uint8_t *blob, size_t blob_len
    );

    int (*serialize_private)(dvco_cipher_ctx_t *ctx, dvco_buf_t *out);
    int (*deserialize_private)(
        dvco_cipher_ctx_t *ctx, const uint8_t *in_data, size_t in_len
    );
    int (*compare_private)(
        dvco_cipher_ctx_t *ctx, const uint8_t *blob, size_t blob_len
    );

    int (*encrypt)(
        dvco_cipher_ctx_t *ctx,
        const uint8_t *in_data, size_t in_len,
        const uint8_t *aad, size_t aad_len,
        dvco_buf_t *out
    );
    int (*decrypt)(
        dvco_cipher_ctx_t *ctx,
        const uint8_t *in_data, size_t in_len,
        const uint8_t *aad, size_t aad_len,
        dvco_buf_t *out
    );

    const char *(*last_error)(dvco_cipher_ctx_t *ctx);

    int (*encapsulate)(
        dvco_cipher_ctx_t *public_ctx,
        dvco_buf_t *out_kem_ciphertext,
        dvco_buf_t *out_shared_secret
    );
    int (*decapsulate)(
        dvco_cipher_ctx_t *private_ctx,
        const uint8_t *kem_ciphertext,
        size_t kem_ciphertext_len,
        dvco_buf_t *out_shared_secret
    );
} dvco_cipher_provider_api_t;
```

### Supported operations

Check the vtable function pointers before calling cryptographic operations.

- `encrypt()` and `decrypt()` must both be non-NULL or both NULL.
- `encapsulate()` and `decapsulate()` must both be non-NULL or both NULL.
- At least one complete pair must be supported. A provider may support both.
  Encryption-only providers set the KEM pair to NULL; KEM-only providers set
  the encryption/decryption pair to NULL.
- The other vtable members must be populated. All 16 members should be explicitly
  initialized. Optional functionality, such as private serialization, may return
  `DVCO_CP_ERR_NOT_SUPPORTED`.

Do not use `category_flags` or `capability_flags` to determine operation support.

The following sections describe each method. The [common API rules](#8-common-api-rules) also apply.


### 7.1 `get_info()` — provider metadata

- Fills the application-provided `dvco_cipher_provider_info_t` structure with provider metadata. It can be called without creating a provider instance.
- On success, returns `DVCO_CP_OK` and initializes all metadata fields, including explicitly setting `capability_flags`. Returns `DVCO_CP_ERR_INVALID_ARG` if `out_info == NULL`.

For metadata fields and their interpretation, see [§6](#6-provider-metadata).

### 7.2 `create()` — context creation

- **Inputs:** optional application-owned `cfg` array of `dvco_kv_t`, `cfg_count`, and
  `out_ctx` receiving the opaque context. `cfg == NULL` is valid for zero entries.
- **Configuration:** the application passes key/value settings without interpreting them.
  Each provider documents recognized keys, invalid values, and whether unknown
  keys are ignored or rejected.
- **On success:** return `DVCO_CP_OK` and assign a valid, initialized context to
  `*out_ctx`. It may remain inactive pending `rotate()` or appropriate
  deserialization.
- **On failure:** return a non-OK code, leave `*out_ctx == NULL`, and release any
  partial allocation.
- **Ownership:** the application holds a pointer to a context managed by the provider. It must call `destroy()` to release it.
- **Typical errors:** `INVALID_ARG`, `ALLOC`, `CONFIG`.

### 7.3 `destroy()` — cleanup

- Accepts `ctx`, including `NULL`; must tolerate `NULL`.
- Releases all provider-owned resources and wipes sensitive cryptographic material
  where appropriate before freeing it.
- Returns `void`. A destroyed handle is invalid and must never be reused.

### 7.4 `reset()` — instance reset

- Resets provider-defined runtime state without destroying the context. A provider
  may clear errors or transient state, reset safely managed counters, or
  transition to a documented inactive/clean state while retaining configuration.
- Document the state of the context after reset. `reset()` should not generate new cryptographic state; use `rotate()` for that.
- Typical errors: `INVALID_ARG` for `ctx == NULL`; `BAD_STATE` when the reset is
  not valid in the current state.

### 7.5 `rotate()` — generate new state

- Accepts **only `ctx`**: all rotation configuration is resolved by `create()`.
  There are no rotation-time key/value arguments.
- Generates and activates fresh cryptographic state appropriate to the provider:
  for example a symmetric key, seed, asymmetric key pair, or other
  provider-defined state.
- On success, the instance must be usable for its supported cryptographic
  operations. `serialize_shareable()` must export the new shareable state;
  supported `serialize_private()` must export matching private state.
- On failure, return an appropriate error and avoid exposing half-generated state.
  Preferred behavior is to preserve the previous valid active state or transition
  clearly to inactive state; report diagnostics when possible.
- Typical errors: `INVALID_ARG`, `BAD_STATE`, `CRYPTO`.

### 7.6 `serialize_shareable()` — export shareable state

- Produces the provider-defined opaque shareable blob for the **state currently
  installed**. The blob may be confidential even though its name is “shareable.”
- Requires serializable shareable state; without it, should return `BAD_STATE`.
- Must handle output buffers as described in [§8.1](#81-output-buffers).
- Typical errors: `INVALID_ARG`, `BAD_STATE`, `BUFFER_TOO_SMALL`.


### 7.7 `deserialize_shareable()` — install shareable state

- Validates the input blob and installs the cryptographic state it contains. Invalid formats or lengths must be rejected.
- The imported state determines which operations the instance can perform. An RSA
  public key enables encryption but not decryption; an ML-KEM public key enables
  encapsulation but not decapsulation.
- Reject state incompatible with the context configuration if the provider
  requires a specific configuration. Imports may override local key-generation
  settings if supported. `serialize_shareable()` and `compare_shareable()` must
  reflect the installed state.

### 7.8 `compare_shareable()` — compare installed state

- Validates the supplied blob and checks whether it represents the same shareable state as the installed state.
- Returns `DVCO_CP_OK` on a match and a non-OK code for malformed or nonmatching
  content. Use `PARSE` for malformed/structurally inconsistent blobs. A
  well-formed mismatch should use a documented, consistent non-OK result; if this
  implementation uses `PARSE` for mismatch, document that choice.
- Return `BAD_STATE` if no comparable shareable state is installed.

### 7.9 `serialize_private()` — optional local export

- Serializes provider-defined private state for persistence or recovery; the
  representation may coincide with or differ entirely from shareable state.
- If private export is not supported, return `DVCO_CP_ERR_NOT_SUPPORTED`. Otherwise, handle output buffers as described in [§8.1](#81-output-buffers).
- Private data may contain secret keys or other local-only material and must be
  handled accordingly.

### 7.10 `deserialize_private()` — optional local import

- Validates and installs private state from the supplied blob, yielding the
  provider-defined usable state on success.
- If private import is not supported, return `DVCO_CP_ERR_NOT_SUPPORTED`.
- For asymmetric providers, this installs private state needed for decryption
  or decapsulation. It is not equivalent to installing a public shareable blob.
  The provider documents any required context configuration and whether the
  corresponding public state is restored as well.
- Typical errors: `INVALID_ARG`, `PARSE`, `BAD_STATE`, `NOT_SUPPORTED`.

### 7.11 `compare_private()` — optional private comparison

- Checks whether the supplied blob represents the same private state as the installed state.
- An unimplemented feature may return
  `DVCO_CP_ERR_NOT_SUPPORTED`.
- Invalid or malformed blobs and missing comparison state should be handled
  consistently with the provider's documented comparison/error policy.

### 7.12 `encrypt()` — payload encryption

- Available only when the encryption/decryption pair is supported. This method encrypts payload bytes; it is not a KEM operation.
- `ctx` must have encryption-capable state: a symmetric key, an asymmetric public
  key, or the provider's documented equivalent. Inactive state must be rejected.
- `in_data`/`in_len` hold plaintext; `aad`/`aad_len` hold optional associated
  data; `out` describes opaque ciphertext output. If `in_len > 0`, `in_data`
  cannot be `NULL`.
- The provider chooses the complete ciphertext representation, including any IV,
  nonce, tag, tweak, mode header, or length encoding. The application must not rewrite
  this format.
- Must handle output buffers as described in [§8.1](#81-output-buffers) and keep the installed state reusable.
- AAD handling must follow the provider's documented policy (supported, ignored by
  design, or rejected with `NOT_SUPPORTED`); see
  [§8](#8-common-api-rules).
- Typical errors: `INVALID_ARG`, `BAD_STATE`, `NOT_SUPPORTED`, `BUFFER_TOO_SMALL`,
  `ALLOC`, `CRYPTO`.

### 7.13 `decrypt()` — payload decryption

- Available only when the encryption/decryption pair is supported.
- Requires decrypt-capable context state, such as a symmetric key or the
  corresponding asymmetric private key. Input is the opaque ciphertext produced by
  the same provider's `encrypt()`; `aad` is optional according to provider policy.
- **Must accept exactly the provider-defined ciphertext format emitted by the
  corresponding `encrypt()`**, without requiring the application to change the ciphertext.
- Must handle output buffers as described in [§8.1](#81-output-buffers). The reported capacity may exceed the actual plaintext length. A size query does not establish that decryption or authentication will succeed.
- Before accepting decrypted plaintext, the application **MUST** follow the `CRAG_CAP_EXTERNAL_INTEGRITY_CHECK` requirements defined in [§6](#6-provider-metadata).
- For AEAD providers, `decrypt()` **MUST** return `DVCO_CP_ERR_CRYPTO` if authentication fails, including verification of supported AAD, and **MUST NOT** expose unauthenticated plaintext.

### 7.14 `last_error()` — diagnostics

- Returns the most recent context-specific, provider-owned **read-only**
  diagnostic string, or `NULL` if none is available. The application must not free or
  modify it.
- The string can be overwritten by later provider operations; providers should
  update it on meaningful non-OK results whenever a context exists. The provider defines whether concurrent calls are safe.
- It cannot report a `create()` failure that happened before any context was
  produced unless the provider supplies another way to report that error.

### 7.15 `encapsulate()` — generate a shared secret

Available only when the KEM operation pair is supported.

- `public_ctx` must contain the recipient's public key.
- Returns a KEM ciphertext in `out_kem_ciphertext` and a shared secret in
  `out_shared_secret`. It does not encrypt payload data.
- To query sizes, set both output buffers' `data` pointers to NULL. On success,
  both `len` fields contain the required sizes. No encapsulation or randomness
  consumption takes place.
- Allocate both buffers and set their `data` and `cap` fields before calling
  again. Use separate, non-overlapping buffers.
- If either output buffer is missing or too small, return
  `DVCO_CP_ERR_BUFFER_TOO_SMALL`, report both required lengths, and write neither
  output. Do not perform encapsulation or consume randomness.
- On success, both `len` fields contain the actual output sizes. The application
  owns both buffers.
- Typical errors: `INVALID_ARG`, `BAD_STATE`, `BUFFER_TOO_SMALL`, `ALLOC`, `CRYPTO`.

Send the KEM ciphertext to the recipient. Keep the shared secret confidential.

### 7.16 `decapsulate()` — recover a shared secret

Available only when the KEM operation pair is supported.

- `private_ctx` must contain the matching private key.
- `kem_ciphertext` and `kem_ciphertext_len` specify the ciphertext received
  from the encapsulating party.
- Handle `out_shared_secret` as described in [§8.1](#81-output-buffers).
  A size query does not perform decapsulation.
- Use separate, non-overlapping input and output buffers.
- On success, the application receives the shared secret. On failure, do not use the
  output. The provider rejects invalid ciphertext lengths with `DVCO_CP_ERR_PARSE`.
- Typical errors: `INVALID_ARG`, `BAD_STATE`, `PARSE`, `BUFFER_TOO_SMALL`,
  `ALLOC`, `CRYPTO`.

**ML-KEM:** A modified ciphertext of the expected length may result in a
different shared secret without a decapsulation error (implicit rejection).
Successful decapsulation does not confirm that both parties have the same
secret.

Key derivation, key confirmation, peer authentication and secure-session
establishment are the responsibility of the application or protocol,
not the KEM provider.

## 8. Common API rules

### 8.1 Output buffers

The application using a CRAG provider is responsible for allocating and releasing the output buffers.

Providers use `dvco_buf_t` to receive the buffer address and capacity and report the number of bytes written.

The following methods allow the application to query the required buffer size, when supported by the provider:

- `serialize_shareable()`
- `serialize_private()`
- `encrypt()`
- `decrypt()`
- `encapsulate()`
- `decapsulate()`

If the required buffer size is unknown:

1. Initialize `dvco_buf_t out = {0}` and call the provider method.
2. On success, `out.len` contains the required capacity.
3. Allocate the buffer, set `out.data` and `out.cap`, and call the method again.
4. On success, `out.len` contains the actual number of bytes written.

If the required capacity is already known, the application can provide a preallocated buffer and execute the operation directly.

If the buffer is too small, the provider returns `DVCO_CP_ERR_BUFFER_TOO_SMALL` and sets `out.len` to the required capacity. The provider must never write beyond `out.cap`.

Querying the required capacity does not guarantee that the subsequent cryptographic operation will succeed. For `decrypt()`, the reported capacity may be greater than the actual plaintext length.

`encapsulate()` is the only method that uses two output buffers. See [§7.15](#715-encapsulate--generate-a-shared-secret) for details.

CRAG uses this approach to give applications full control over memory allocation. Applications can allocate buffers dynamically, use statically allocated memory, or reuse existing buffers. This is particularly useful in resource-constrained environments where dynamic memory allocation may be undesirable or unavailable. When the required capacity is known, the size-query call can be omitted.

#### Example: exporting shareable state

Assume `api` points to the provider vtable and `ctx` is a context containing shareable state.

```c
dvco_buf_t out = {0};
int rc;

// Query the required buffer size
rc = api->serialize_shareable(ctx, &out);
if (rc != DVCO_CP_OK)
    return rc;

// Allocate the output buffer
out.cap = out.len;
out.data = malloc(out.cap);
if (out.data == NULL)
    return DVCO_CP_ERR_ALLOC;

// Export the shareable state
rc = api->serialize_shareable(ctx, &out);
if (rc == DVCO_CP_OK) {
    // Use out.data, containing out.len bytes
}

// Release the output buffer
free(out.data);

return rc;
```


### 8.2 Context and state management

A provider must reject operations if the context does not contain the required
cryptographic state. `rotate()` generates new state. `deserialize_shareable()`
and, when supported, `deserialize_private()` install previously exported state. An asymmetric
public key alone does not enable decryption or decapsulation.

Once a context is ready to use, the application must be able to call
`encrypt()`, `decrypt()`, `encapsulate()` or `decapsulate()`, as supported,
repeatedly without reinstalling the cryptographic material after each operation.
These operations must not consume or invalidate the installed material.
The provider is responsible for managing per-operation counters, IVs, nonces,
tweaks, temporary data, padding and authentication. It must leave the context
in a valid, reusable state.

Serialization must export the currently installed state. Each provider must
use compatible export and import formats for shareable state and, when
supported, private state. Document the formats and any required configuration.

`compare_shareable()` and `compare_private()` should compare the cryptographic
state represented by the supplied data with the installed state. A byte-by-byte
comparison is not sufficient if the provider accepts different representations
of the same state. Validate the format and length before importing or comparing.

### 8.3 AAD handling

AAD (Additional Authenticated Data) applies only to payload encryption and decryption and is optional. Each provider must document whether it supports AAD, ignores it, or rejects it with `DVCO_CP_ERR_NOT_SUPPORTED`. The same policy must apply to `encrypt()` and `decrypt()`.

If `aad_len > 0`, the application must provide a non-NULL `aad` pointer. Providers that authenticate AAD must reject decryption when the supplied AAD differs from the original. Providers that ignore AAD must not claim to authenticate it.

### 8.4 Error handling

On failure, providers must return an appropriate error code and must not report incomplete or
unauthenticated output as valid. Providers should clear sensitive data when appropriate and
provide useful diagnostics through `last_error()` when a context exists.

---

# III. Provider Implementation Guide

## 9. Implementation checklist

When implementing a provider:

1. Set the ABI version, CID, provider information, category, capability flags
   and padding fields as described in [§6](#6-provider-metadata).
2. Initialize all 16 vtable members. Implement at least one complete
   cryptographic operation pair and set unsupported pairs to NULL
   (see [§7](#7-provider-api)).
3. Define the opaque context, its configuration, key and state management,
   and error handling. Document when it is ready to use.
4. Document the supported operations, configuration, shareable and private
   formats (if supported), ciphertext formats and sizes, and AAD and padding
   behavior where applicable.
5. Implement output buffer handling, state reuse, input validation and error
   handling as described in [§7](#7-provider-api) and
   [§8](#8-common-api-rules). Release resources and wipe sensitive data
   where appropriate.
6. Test the provider as described in [§10](#10-provider-types-and-testing).

## 10. Provider types and testing

### Provider types

| Provider class | Main choices and risks | Integrity capability requirement |
|---|---|---|
| **Padded block cipher** | Padding ownership, block size, IV framing, library-side padding, malformed framing and decryption behavior. | Set `CRAG_CAP_EXTERNAL_INTEGRITY_CHECK` unless successful decryption verifies integrity cryptographically. |
| **Non-padded stream-like** | Nonce/IV format, approximate plaintext-to-ciphertext expansion, mode/counter behavior, absence of outer padding. | Set the flag unless successful decryption cryptographically verifies integrity. |
| **AEAD** | Provider-owned nonce/tag framing; AAD policy; parsing vs authentication failure; plaintext must not be exposed if authentication fails. | Clear the flag **only if** `decrypt()` actually enforces cryptographic integrity before success; otherwise set it. |
| **Asymmetric encryption** | Public shareable material versus private decrypt-capable state; key-generation/rotation; size or padding limits and any hybrid envelope framing. | Declare flags according to *actual* decryption integrity, including any authenticated hybrid component. |
| **KEM** | Public key for encapsulation, private key for decapsulation; parameter set, KEM ciphertext and secret sizes; handling of invalid ciphertext. | Not applicable to KEM operations. |


### ML-KEM provider

The `mlkem` provider (version 1.0, CID 4098) implements the FIPS 203 ML-KEM algorithm
using [mlkem-native](https://github.com/pq-code-package/mlkem-native) v2.1.0.
It is asymmetric and supports only the KEM operation pair. It reports
`capability_flags = 0`, `pad_apply = false`, and `pad_block_size = 1`.
Select the parameter set at
`create()` with `level=512`, `level=768`, or `level=1024` (default: 768).
The level remains fixed for the lifetime of the context. Unknown, duplicate,
or invalid configuration entries are rejected.

| Level | Public key (bytes) | Private key (bytes) | KEM ciphertext (bytes) | Shared secret (bytes) |
|---|---:|---:|---:|---:|
| 512 | 800 | 1632 | 768 | 32 |
| 768 | 1184 | 2400 | 1088 | 32 |
| 1024 | 1568 | 3168 | 1568 | 32 |

To use the provider:

1. Recipient: call `create()` and `rotate()` to generate a key pair. Export
   the public key with `serialize_shareable()`.
2. Sender: create a context with the same level, import the recipient's public
   key with `deserialize_shareable()`, then call `encapsulate()` using the
   output buffer handling described in [§7.15](#715-encapsulate--generate-a-shared-secret).
3. Recipient: call `decapsulate()` with the received KEM ciphertext and the
   private-key context.

Both sides obtain the same shared secret when matching keys and unmodified
ciphertext are used. Use the shared secret in the application protocol; do
not treat the KEM operation as payload encryption or peer authentication.

`serialize_shareable()` exports the raw FIPS 203 encapsulation key.
`serialize_private()` exports the raw expanded FIPS 203 decapsulation key.
There is no additional framing, PEM or ASN.1 encoding. Both imports require
a context created with the matching level. Public-key import removes any
previously installed private key; private-key import restores both keys.
`reset()` clears diagnostics without changing the keys.

The provider is built as `libmlkem_provider.so` by the CRAG Makefile. The
portable C implementation is compiled directly into the provider. OpenSSL
`RAND_priv_bytes()` supplies secure randomness. See
[`man.txt`](c/src/ciphers/mlkem/man.txt) for integration details.

### Testing a provider

A provider should be tested at least for:

- `get_info()` completeness, ABI 3.0, fixed CID, appropriate category and
  explicitly initialized capability flags and padding metadata.
- Vtable validation: all required methods present, complete operation pairs,
  unsupported pairs set to NULL.
- `create()`, `rotate()`, export, import and comparison of shareable state.
- **Symmetric encryption:** encrypt with generated state, create receiver,
  import shareable state, decrypt and compare plaintext.
- **Asymmetric encryption:** import public state to encrypt and matching
  private state to decrypt in separate contexts.
- **KEM:** generate a key pair, export public and private state, import them
  into separate contexts, encapsulate using public state, decapsulate using
  private state and compare the shared secrets.
- Supported private serialization/deserialization and `compare_private()`;
  `NOT_SUPPORTED` behavior when functionality is intentionally absent.
- Output buffer size queries, actual output lengths, undersized buffers, and no writes beyond capacity. For encapsulation, check both output sizes and verify that neither output is written if either buffer is missing or too small.
- Inactive-state failures, malformed shareable/private blobs, invalid framing,
  invalid pointer/length pairs, and configuration rejection.
- Operations between separately created contexts and repeated operations without reinstalling keys.
- **Encryption providers:** encrypt and decrypt payloads, with AAD where supported. Check rejection of incorrect AAD, or the documented behavior for unsupported AAD.
- For payload encryption providers **clearing** `CRAG_CAP_EXTERNAL_INTEGRITY_CHECK`:
  tampered ciphertext, invalid tags, and incorrect supported AAD must be rejected
  without exposing usable plaintext.
- For payload encryption providers **setting** that flag: the application must perform its external integrity check before accepting plaintext and reject it if the check fails.
- **KEM providers:** shared-secret equality for valid ciphertext; incorrect key or
  ciphertext lengths, missing required state, and invalid ciphertext behavior
  according to the algorithm. Do not expect ML-KEM to reject every modified
  ciphertext with a non-OK return code.
- Any CRC/checksum is evaluated as accidental-corruption detection, **not** as a
  substitute for cryptographic authentication.
- Failure-path resource cleanup, sensitive-material handling, and useful error
  diagnostics.

The `test_cipher_provider` utility selects the test path from the provider
metadata and supported vtable operations. The script
[`test_mlkem.sh`](c/src/scripts/test_mlkem.sh) exercises all three ML-KEM levels.

Test application-level integrity checks in the application itself. Provider tests alone cannot establish that the application rejects invalid plaintext. These tests do not replace independent cryptographic review.

