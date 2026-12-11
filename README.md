<p align="left">
  <img src="docs/media/ecosteer-logo.png" alt="Ecosteer logo" width="220">
</p>

# CRAG — Crypto-Agility Framework

A framework for runtime replacement, coexistence, rotation, installation, and
long-term evolution of cryptographic providers.

## Contents

**I. Architecture and Core Concepts**

1. [Overview and scope](#1-overview-and-scope)
2. [Using a provider](#2-using-a-provider)
3. [Shareable state, private state, and cryptographic outputs](#3-shareable-state-private-state-and-cryptographic-outputs)

**II. Provider ABI Reference**

4. [ABI versioning and plugin loading](#4-abi-versioning-and-plugin-loading)
5. [Common types, return codes, and
   utilities](#5-common-types-return-codes-and-utilities)
6. [Provider metadata contract](#6-provider-metadata-contract)
7. [Complete vtable and function
   contracts](#7-complete-vtable-and-function-contracts)
8. [Cross-cutting operational and security
   contracts](#8-cross-cutting-operational-and-security-contracts)

**III. Provider Implementation Guide**

9. [Implementation checklist](#9-implementation-checklist)
10. [Provider classes and validation](#10-provider-classes-and-validation)

---

# I. Architecture and Core Concepts


## 1. Overview and scope

CRAG allows applications to load and switch between different cryptographic providers at runtime through a common C vtable interface. Each provider manages its own cryptographic algorithms, keys, state, and binary formats, allowing applications to change providers without modifying the code that uses them.

Once a provider is loaded, the host retrieves its vtable and fixed **CID** (`cid`), creates an instance, and uses the provider API for encryption, decryption, key encapsulation, key decapsulation, state management, serialization, comparison, and diagnostics.

The interface supports several provider classes:

- Symmetric padded block-cipher providers.
- Symmetric non-padded stream-like providers.
- Symmetric authenticated-encryption (AEAD) providers.
- Asymmetric encryption providers, including hybrid constructions.
- Key Encapsulation Mechanism (KEM) providers, such as ML-KEM.


**Scope and assurance.** CRAG is a cryptographic agility framework. Included cipher 
implementations primarily demonstrate interoperability under a common ABI; their presence 
does not guarantee security or production suitability. Users are responsible for evaluating 
the selected providers and their suitability for the intended application.

## 2. Using a provider


Each provider exposes a static vtable (`dvco_cipher_provider_api_t`). Its `get_info()` function reports the ABI version, provider identity, CID, category and capability flags, and padding requirements. These properties belong to the provider implementation and are shared by all its instances. Supported cryptographic operations are identified by the non-NULL function pointers in the vtable (see [§7](#7-complete-vtable-and-function-contracts)).

Each instance has its own context (`dvco_cipher_ctx_t *`), containing configuration, cryptographic state, temporary data, and error information. The context is opaque and is managed through the provider API.

A typical lifecycle is:

1. `create()` establishes a context which may require key generation or installation before it can perform cryptographic operations.
2. `rotate()` activates fresh state, or an applicable `deserialize_*()` method
   installs previously serialized state.
3. Call the supported cryptographic operations (`encrypt()`/`decrypt()` or
   `encapsulate()`/`decapsulate()`) and serialization or comparison methods
   when their required state is present.
4. `reset()` may clear or reinitialize provider-defined runtime state without
   destroying the instance.
5. `destroy()` releases resources and invalidates the handle.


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


**ABI compatibility.** Providers and host applications **MUST** use compatible ABI versions. Different major versions cannot be mixed, while minor versions may introduce backward-compatible changes. ABI 3.0 adds `encapsulate()` and `decapsulate()` after `last_error()`. The original method signatures and order are unchanged. Providers compiled for ABI 2.0 must not be loaded as ABI 3.0 providers; rebuild them against the new header.

**Known limitation.** The current plugin interface cannot check ABI compatibility before calling `get_info()`. An incompatible provider may therefore overwrite the caller's metadata buffer.


### Plugin entry point

Every plugin shared library must export the canonical function and symbol:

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
output pointer. The loader resolves the **exact** exported symbol indicated by
`DVCO_CIPHER_PROVIDER_GET_API_SYMBOL`. The version-negotiation limitation above
applies even when this symbol is found successfully.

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
`dvco_kv_t` carries a caller-owned provider-specific configuration key/value pair. 
`create()` accepts an optional array of configuration parameters. 
Each provider implementation defines which parameters are supported and how unknown parameters are handled.


`dvco_buf_t` is a structure used to manage output buffers. It contains three fields:
- `data`: pointer to the output buffer.
- `cap`: total capacity of the buffer, in bytes.
- `len`: number of bytes written, or the required buffer size when querying.
For a single output buffer, the caller sets `data = NULL` to query the required size. For `encapsulate()`, both output data pointers must be NULL to query both sizes. The provider must never write beyond `cap`.

For details on how providers report the required buffer size and write their output, see
[§8](#8-cross-cutting-operational-and-security-contracts).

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

The CID occupies 2 bytes in big-endian order. The remaining bytes contain data whose format is defined by the provider. No IID is included.

- **`dvco_cp_build_keyfield_payload()`:** Combines the CID and opaque data into an output buffer. The required size is `2 + opaque_len`. Supports the standard two-call buffer sizing convention. Returns `DVCO_CP_ERR_INVALID_ARG` for invalid arguments or length overflow, and `DVCO_CP_ERR_BUFFER_TOO_SMALL` if the output buffer is insufficient. `opaque` may be `NULL` only when `opaque_len == 0`.

- **`dvco_cp_parse_keyfield_payload()`:** Extracts the CID and returns a pointer to the opaque data. The input must contain at least 2 bytes. Returns `DVCO_CP_ERR_PARSE` if it is too short, or `DVCO_CP_ERR_INVALID_ARG` for invalid pointers. No memory is allocated or copied: the returned pointer refers directly to the original input buffer.


## 6. Provider metadata contract


`get_info()` fills the caller-provided `dvco_cipher_provider_info_t` structure with the following metadata:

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

On success, all fields must be initialized. The three string fields belong to the provider and must remain valid for its lifetime. The caller must not modify or free them.

The `cid` must be unique within the interoperability domain. CRAG does not assign CIDs automatically.

### Category flags

`category_flags` is a `uint16_t` bitmask telling the caller how to handle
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
characteristics and obligations; it is not a per-message authentication result.
ABI 3.0 defines:

```c
#define CRAG_CAP_EXTERNAL_INTEGRITY_CHECK (UINT64_C(1) << 0)
```


The `CRAG_CAP_EXTERNAL_INTEGRITY_CHECK` flag determines how the caller must handle decrypted plaintext:

- **Set:** the provider does not guarantee cryptographic integrity verification. The caller **MUST** perform an external integrity check before accepting or processing the plaintext and reject it if the check fails.
- **Clear:** successful `decrypt()` guarantees that the provider has cryptographically verified plaintext integrity. Authentication failures **MUST** cause decryption to fail without exposing unauthenticated plaintext.

Every provider **MUST explicitly initialize `capability_flags`**, even when its value is zero. This flag applies only to payload decryption. KEM-only providers set it to zero; this says nothing about the validity of a KEM ciphertext or confirmation of a shared secret. For providers supporting payload decryption, the flag must reflect actual decryption behavior, not assumptions based on the algorithm or category.

The caller **MUST** interpret these flags only when using compatible, trusted ABI metadata. Unknown capability bits provide no additional security guarantees. Any `decrypt()` failure requires plaintext rejection.

**Important:** CRCs and checksums detect accidental corruption but do not provide cryptographic authentication. They cannot replace authentication or override a cryptographic verification failure.



### Padding metadata

`pad_apply` and `pad_block_size` tell the host application whether it must handle plaintext padding:

- **`pad_apply == true`:** the host must apply PKCS#7 padding before `encrypt()` and remove it after `decrypt()`, using the block size specified by `pad_block_size`.
- **`pad_apply == false`:** the host must not apply external padding. The provider handles input according to its implementation, which may include internal padding.

These fields must reflect actual payload padding behavior. KEM-only providers
set `pad_apply = false`; `pad_block_size` is not used.

## 7. Complete vtable and function contracts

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

Method-specific responsibilities follow. The [cross-cutting
contracts](#8-cross-cutting-operational-and-security-contracts) for buffers,
framing, reusable state, AAD, padding, integrity, and error classification apply
to these methods without being repeated at every entry.


### 7.1 `get_info()` — provider metadata

- Fills the caller-provided `dvco_cipher_provider_info_t` structure with provider metadata. It can be called without creating a provider instance.
- On success, returns `DVCO_CP_OK` and initializes all metadata fields, including explicitly setting `capability_flags`. Returns `DVCO_CP_ERR_INVALID_ARG` if `out_info == NULL`.

For metadata fields and their interpretation, see [§6](#6-provider-metadata-contract).

### 7.2 `create()` — context creation

- **Inputs:** optional caller-owned `cfg` array of `dvco_kv_t`, `cfg_count`, and
  `out_ctx` receiving the opaque context. `cfg == NULL` is valid for zero entries.
- **Configuration:** the host passes key/value settings without interpreting them.
  Each provider documents recognized keys, invalid values, and whether unknown
  keys are ignored or rejected.
- **On success:** return `DVCO_CP_OK` and assign a valid, initialized context to
  `*out_ctx`. It may remain inactive pending `rotate()` or appropriate
  deserialization.
- **On failure:** return a non-OK code, leave `*out_ctx == NULL`, and release any
  partial allocation. A partially constructed context must not escape.
- **Ownership:** the caller holds an opaque provider-owned instance handle and
  must eventually invoke `destroy()`.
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
- The **exact post-reset state must be documented**. Reset should be conservative;
  it should not silently generate fresh cryptographic state, which belongs to
  `rotate()`.
- Typical errors: `INVALID_ARG` for `ctx == NULL`; `BAD_STATE` when the reset is
  not valid in the current state.

### 7.5 `rotate()` — fresh activation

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
- Must implement the standard `dvco_buf_t` two-call sizing pattern described in
  [§8](#8-cross-cutting-operational-and-security-contracts).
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

- Parses and validates a candidate `blob[0..blob_len)` and compares it
  **semantically** with the installed shareable state; this can support
  validation, duplicate detection, and consistency checking.
- Returns `DVCO_CP_OK` on a match and a non-OK code for malformed or nonmatching
  content. Use `PARSE` for malformed/structurally inconsistent blobs. A
  well-formed mismatch should use a documented, consistent non-OK result; if this
  implementation uses `PARSE` for mismatch, document that choice.
- Return `BAD_STATE` if no comparable shareable state is installed.

### 7.9 `serialize_private()` — optional local export

- Serializes provider-defined private state for persistence or recovery; the
  representation may coincide with or differ entirely from shareable state.
- Its *functionality* is optional: returning `DVCO_CP_ERR_NOT_SUPPORTED` is valid.
  When implemented, it must follow the standard `dvco_buf_t` two-call sizing
  contract. An unsupported operation has no size-query obligation.
- Private data may contain secret keys or other local-only material and must be
  handled accordingly.

### 7.10 `deserialize_private()` — optional local import

- Validates and installs private state from the supplied blob, yielding the
  provider-defined usable state on success.
- Its functionality is optional and may return `DVCO_CP_ERR_NOT_SUPPORTED`.
- For asymmetric providers, this installs private state needed for decryption
  or decapsulation. It is not equivalent to installing a public shareable blob.
  The provider documents any required context configuration and whether the
  corresponding public state is restored as well.
- Typical errors: `INVALID_ARG`, `PARSE`, `BAD_STATE`, `NOT_SUPPORTED`.

### 7.11 `compare_private()` — optional private comparison

- Checks semantic equivalence of a supplied private blob to the installed private
  state, analogous to `compare_shareable()` but according to the private
  serialization format.
- An unimplemented feature may return
  `DVCO_CP_ERR_NOT_SUPPORTED`.
- Invalid or malformed blobs and missing comparison state should be handled
  consistently with the provider's documented comparison/error policy.

### 7.12 `encrypt()` — provider-owned ciphertext

- Available only when the encryption/decryption pair is supported. This method encrypts payload bytes; it is not a KEM operation.
- `ctx` must have encryption-capable state: a symmetric key, an asymmetric public
  key, or the provider's documented equivalent. Inactive state must be rejected.
- `in_data`/`in_len` hold plaintext; `aad`/`aad_len` hold optional associated
  data; `out` describes opaque ciphertext output. If `in_len > 0`, `in_data`
  cannot be `NULL`.
- The provider chooses the complete ciphertext representation, including any IV,
  nonce, tag, tweak, mode header, or length encoding. The host must not rewrite
  this format.
- Must implement the common two-call output-sizing pattern and keep installed
  state reusable after each call.
- AAD handling must follow the provider's documented policy (supported, ignored by
  design, or rejected with `NOT_SUPPORTED`); see
  [§8](#8-cross-cutting-operational-and-security-contracts).
- Typical errors: `INVALID_ARG`, `BAD_STATE`, `NOT_SUPPORTED`, `BUFFER_TOO_SMALL`,
  `ALLOC`, `CRYPTO`.

### 7.13 `decrypt()` — plaintext and verification

- Available only when the encryption/decryption pair is supported.
- Requires decrypt-capable context state, such as a symmetric key or the
  corresponding asymmetric private key. Input is the opaque ciphertext produced by
  the same provider's `encrypt()`; `aad` is optional according to provider policy.
- **Must accept exactly the provider-defined ciphertext format emitted by the
  corresponding `encrypt()`**, without outer-layer reinterpretation or
  normalization.
- Must support the two-call `dvco_buf_t` sizing pattern. Sizing may conservatively
  report an upper bound when validation, framing, or padding prevents knowing
  final plaintext length in advance; a size query does **not** mean authentication
  or decryption has succeeded.
- Before accepting decrypted plaintext, the caller **MUST** follow the `CRAG_CAP_EXTERNAL_INTEGRITY_CHECK` requirements defined in [§6](#6-provider-metadata-contract).
- For AEAD providers, `decrypt()` **MUST** return `DVCO_CP_ERR_CRYPTO` if authentication fails, including verification of supported AAD, and **MUST NOT** expose unauthenticated plaintext.

### 7.14 `last_error()` — diagnostics

- Returns the most recent context-specific, provider-owned **read-only**
  diagnostic string, or `NULL` if none is available. The caller must not free or
  modify it.
- The string can be overwritten by later provider operations; providers should
  update it on meaningful non-OK results whenever a context exists. Exact
  thread-safety is provider-defined.
- It cannot report a `create()` failure that happened before any context was
  produced unless a provider separately implements an out-of-band diagnostic
  mechanism.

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
- On success, both `len` fields contain the actual output sizes. The caller
  owns both buffers.
- Typical errors: `INVALID_ARG`, `BAD_STATE`, `BUFFER_TOO_SMALL`, `ALLOC`, `CRYPTO`.

Send the KEM ciphertext to the recipient. Keep the shared secret confidential.

### 7.16 `decapsulate()` — recover a shared secret

Available only when the KEM operation pair is supported.

- `private_ctx` must contain the matching private key.
- `kem_ciphertext` and `kem_ciphertext_len` specify the ciphertext received
  from the encapsulating party.
- `out_shared_secret` follows the standard two-call sizing convention.
  A size query does not perform decapsulation.
- Use separate, non-overlapping input and output buffers.
- On success, the caller receives the shared secret. On failure, do not use the
  output. The provider rejects invalid ciphertext lengths with `DVCO_CP_ERR_PARSE`.
- Typical errors: `INVALID_ARG`, `BAD_STATE`, `PARSE`, `BUFFER_TOO_SMALL`,
  `ALLOC`, `CRYPTO`.

**ML-KEM:** A modified ciphertext of the expected length may result in a
different shared secret without a decapsulation error (implicit rejection).
Successful decapsulation does not confirm that both parties have the same
secret.

Key derivation, key confirmation, peer authentication and secure-session
establishment are the responsibility of the calling application or protocol,
not the KEM provider.

## 8. Cross-cutting operational and security contracts

### 8.1 Buffer ownership and two-call sizing

The following single-output methods must support the standard sizing pattern
when implemented: `serialize_shareable()`, `encrypt()`, `decrypt()`,
`serialize_private()`, and `decapsulate()`. Private serialization may return
`NOT_SUPPORTED`; an unsupported method has no sizing obligation.
For the two-output `encapsulate()` method, see [§7.15](#715-encapsulate--generate-a-shared-secret).

1. Initialize `dvco_buf_t out = {0}` and call the method with `out.data == NULL`.
2. The method returns `DVCO_CP_OK` and sets `out.len` to the required size (for
   `decrypt()`, potentially a safe upper bound).
3. Allocate at least that many bytes, set `out.data` and `out.cap`, and call the
   method again.
4. On success, the method sets `out.len` to the actual bytes written.

If `out.data != NULL` and `out.cap` is insufficient, the method must set `out.len`
to the required capacity and return `DVCO_CP_ERR_BUFFER_TOO_SMALL`. It must never
write beyond `out.cap`. The buffer belongs to the caller; the provider fills it
but does not transfer ownership of the caller's allocation. Querying capacity is
not proof of cryptographic success, valid framing, or successful authentication.
Decrypt output and failure handling remain subject to
[§7.13](#713-decrypt--plaintext-and-verification). KEM ciphertext and shared
secret output must not be confused; keep shared secrets confidential and wipe
them when no longer needed.

### 8.2 Activation, reusable context, and serialization

Operations must reject missing, inactive, or inappropriate state rather than
accidentally using unrelated previously configured values. `rotate()` establishes
fresh state for supported cryptographic operations; a deserializer installs
the state needed for the operations defined by the provider's blob format.
Public asymmetric state alone cannot enable decryption or decapsulation.
Supported serialization must accurately reflect the installed state.

Supported cryptographic operations (`encrypt()`, `decrypt()`, `encapsulate()`,
and `decapsulate()`) **must not consume or invalidate the installed
cryptographic material**. Once a context has been made usable through `create()`,
`rotate()`, `deserialize_shareable()`, or `deserialize_private()`, it must remain
valid and reusable across subsequent operations without requiring the caller to
reinstall keys or provider state after every message. The provider must
encapsulate and safely manage any per-message counter, IV, nonce, tweak, temporary
state, padding, or authentication work; before returning it must restore
externally visible state or leave the instance in a valid reusable state.

`serialize_shareable()` and `deserialize_shareable()` must agree on the
provider-defined blob format and any required context configuration, including
its length encoding (if present) and effective cryptographic parameters. The
same applies to the optional private-state pair.
`compare_shareable()` and `compare_private()` should compare semantic equality,
not merely assume raw blob byte identity when the format permits multiple
representations of equivalent state. Providers must validate blob structure and
lengths before installation or comparison.


### 8.3 AAD handling

AAD (Additional Authenticated Data) applies only to payload encryption and decryption and is optional. Each provider must document whether it supports AAD, ignores it, or rejects it with `DVCO_CP_ERR_NOT_SUPPORTED`. The same policy must apply to `encrypt()` and `decrypt()`.

If `aad_len > 0`, the caller must provide a non-NULL `aad` pointer. Providers that authenticate AAD must reject decryption when the supplied AAD differs from the original. Providers that ignore AAD must not claim to authenticate it.

### 8.4 Error-state and diagnostic policy

On failure, providers must return an appropriate error code and must not report incomplete or 
unauthenticated output as valid. Providers should clear sensitive data when appropriate and 
provide useful diagnostics through `last_error()` when a context exists.

---

# III. Provider Implementation Guide

## 9. Implementation checklist


Use this checklist when implementing or reviewing a provider. The detailed contracts are documented in [Part II — Provider ABI Reference](#ii-provider-abi-reference).

1. **Identity and metadata.** Choose a fixed, interoperably unique CID. Set
   provider name/version/description and ABI 3.0. Initialize all metadata fields.
   Set the category according to the shareable/private state. Set
   `CRAG_CAP_EXTERNAL_INTEGRITY_CHECK` according to actual payload decryption
   behavior; KEM-only providers set `capability_flags` to zero and disable padding.
2. **Vtable.** Explicitly initialize all 16 members. Supply at least one
   complete cryptographic operation pair. Set both members of an unsupported
   pair to NULL; implement the remaining methods according to their contracts.
3. **Opaque instance.** Define the context behind `dvco_cipher_ctx_t`, containing
   runtime cryptographic state, configuration resolved at `create()`, and
   contextual diagnostics. Preserve the required creation/failure ownership
   contract.
4. **Activation.** Document whether `create()` is immediately operational or needs
   `rotate()`/deserialization, and consistently reject inactive operations with
   `BAD_STATE`.
5. **Shareable serialization.** Document fields, lengths, key/parameter
   representation, required context configuration (if any), and which operations
   the imported state enables.
6. **Private serialization.** Specify whether it is supported and, if so, whether
   its format is identical, related, or distinct from shareable material. Protect
   private keys and other secrets and document persistence/recovery use.
7. **Cryptographic operations.** Document payload ciphertext framing or KEM
   ciphertext and shared-secret formats and sizes. Corresponding operations must
   accept each other's ciphertext formats. Keep installed state reusable.
8. **AAD and padding.** For payload encryption providers, document AAD support
   and make padding metadata match actual behavior.
9. **Output sizing.** Implement the `dvco_buf_t` two-call pattern and
   `BUFFER_TOO_SMALL` for every supported output operation, including both
   outputs of encapsulation; report actual lengths and never exceed capacity.
10. **Input validation.** Check NULL pointers, length combinations, blob
    structure, state prerequisites, and provider-specific algorithm constraints.
    Distinguish invalid arguments, parsing, and cryptographic failures.
11. **Sensitive-data cleanup.** Wipe secrets where appropriate; avoid leaks,
    incomplete initialization, and publishing half-written state as success.
12. **Diagnostics.** Maintain useful `last_error()` text on meaningful failures
    when a context is available.
13. **Interoperability and assurance.** Test supported operations, lifecycle,
    metadata, serialization, comparison, sizing, invalid input and error
    handling as described in [§10](#10-provider-classes-and-validation).

## 10. Provider classes and validation

### Class-specific implementation considerations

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
   two-output sizing convention.
3. Recipient: call `decapsulate()` with the received KEM ciphertext and the
   private-key context.

Both sides obtain the same shared secret when matching keys and unmodified
ciphertext are used. Use the shared secret in the calling protocol; do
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

### Minimum validation matrix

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
- Two-call output sizing, exact/upper-bound sizing as applicable, undersized
  buffers, buffer ownership and no overrun; for encapsulation, verify both
  queried lengths, missing/undersized output handling and no partial output.
- Inactive-state failures, malformed shareable/private blobs, invalid framing,
  invalid pointer/length pairs, and configuration rejection.
- Interoperability between independently created contexts, and repeated
  operations without forced key reinstallation.
- **Encryption providers:** payload round-trips, supported AAD round-trips and
  incorrect-AAD rejection; documented rejection or ignoring of AAD where applicable.
- For payload encryption providers **clearing** `CRAG_CAP_EXTERNAL_INTEGRITY_CHECK`:
  tampered ciphertext, invalid tags, and incorrect supported AAD must be rejected
  without exposing usable plaintext.
- For payload encryption providers **setting** that flag: the consuming
  upper-layer path must apply its external integrity check before accepting
  plaintext, and must reject failure.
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

Testing upper-layer enforcement requires access to the relevant consuming
application; the provider library and test utilities alone cannot prove
application acceptance policy. Tests of example cipher implementations also do not
replace independent cryptographic review.

