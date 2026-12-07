<p align="left">
  <img src="docs/media/ecosteer-logo.png" alt="Ecosteer logo" width="220">
</p>

# CRAG — Crypto-Agility Framework

A framework for runtime replacement, coexistence, rotation, installation, and
long-term evolution of cryptographic providers.

## Contents

**I. Architecture and Core Concepts**

1. [Overview and scope](#1-overview-and-scope)
2. [Provider model and lifecycle](#2-provider-model-and-lifecycle)
3. [Shareable, private, and ciphertext
   representations](#3-shareable-private-and-ciphertext-representations)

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

Once a provider is loaded, the host retrieves its vtable and fixed **CID** (`cid`), creates an instance, and uses the provider API for encryption, decryption, state management, serialization, comparison, and diagnostics.

The existing interface accommodates several encryption-provider classes:

- Symmetric padded block-cipher providers.
- Symmetric non-padded stream-like providers.
- Symmetric authenticated-encryption (AEAD) providers.
- Asymmetric encryption providers, including hybrid constructions.


**Scope and assurance.** CRAG is a cryptographic agility framework. Included cipher 
implementations primarily demonstrate interoperability under a common ABI; their presence 
does not guarantee security or production suitability. Users are responsible for evaluating 
the selected providers and their suitability for the intended application.

## 2. Provider model and lifecycle


Each provider exposes a static vtable (`dvco_cipher_provider_api_t`). Its `get_info()` function reports the ABI version, provider identity, CID, category and capability flags, and padding requirements. These properties belong to the provider implementation and are shared by all its instances.

Each instance has its own context (`dvco_cipher_ctx_t *`), containing configuration, cryptographic state, temporary data, and error information. The context is opaque and is managed through the provider API.

A typical lifecycle is:

1. `create()` establishes a context which may require key generation or installation before it can encrypt or decrypt data.
2. `rotate()` activates fresh state, or an applicable `deserialize_*()` method
   installs previously serialized state.
3. `encrypt()`, `decrypt()`, and comparison/serialization operations run only when
   their required state is present.
4. `reset()` may clear or reinitialize provider-defined runtime state without
   destroying the instance.
5. `destroy()` releases resources and invalidates the handle.


## 3. Shareable, private, and ciphertext representations

CRAG distinguishes three types of binary data: shareable state, private state, and ciphertext. Their internal binary formats are defined by the provider and are not prescribed by the CRAG ABI:

| Representation | Purpose | Typical contents and treatment |
|---|---|---|
| **Shareable** | Material propagated by a host application to reconstruct the provider-defined recipient operation state. | Cryptographic material that can be transferred between provider instances. It may contain secret symmetric keys or public asymmetric keys. When containing secret material, it must be protected accordingly. |
| **Private** | Local persistence, recovery, or implementation-defined private workflows. Functionality is optional. | Local state, such as private keys, seeds, or configuration parameters. |
| **Ciphertext** | Output of `encrypt()`, accepted by the corresponding `decrypt()`. | Provider-defined IV/nonce, authentication tag, tweak, header, lengths, and encrypted bytes. It is not a shareable/private state blob. |


**Shareable state does not always enable both encryption and decryption.** For symmetric providers, it typically 
contains the key needed for both operations. For asymmetric providers, it may contain only a public key, 
which enables encryption but not decryption. Whether shareable state enables encryption, decryption, or both 
depends on the provider implementation.

A shareable blob must contain everything the receiving provider instance needs to perform its intended operation, 
without depending on the sender's local configuration.

**Encryption and decryption compatibility.** The ciphertext format is defined by the provider. Its `decrypt()` function must understand the format produced by `encrypt()`.

---

# II. Provider ABI Reference

## 4. ABI versioning and plugin loading

The public header `c/include/ciphers/cipher_provider.h` currently defines:

```c
#define DVCO_CIPHER_PROVIDER_API_VERSION_MAJOR 2u
#define DVCO_CIPHER_PROVIDER_API_VERSION_MINOR 0u
```


**ABI compatibility.** Providers and host applications **MUST** use compatible ABI versions. Different major versions cannot be mixed, while minor versions may introduce backward-compatible changes. ABI 2.0 added `capability_flags` to the metadata structure, making it incompatible with ABI 1.x.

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
The caller can set `data = NULL` to query the required buffer size before allocating memory. The provider must never write beyond `cap`.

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
| `BUFFER_TOO_SMALL` | Caller output capacity is insufficient; report required length. |
| `PARSE` | Malformed shareable/private blob or ciphertext framing. |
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

`category_flags` is a `uint16_t` bitmask describing the provider's **operation
model**, distinct from its security guarantees:

```c
#define CRAG_PROVIDER_CATEGORY_MASK         0x00FFu
#define CRAG_PROVIDER_CATEGORY_VARIANT_MASK 0xFF00u
#define CRAG_PROVIDER_CATEGORY_UNSPECIFIED  0x0000u
#define CRAG_PROVIDER_CATEGORY_SYMMETRIC    0x0001u
#define CRAG_PROVIDER_CATEGORY_ASYMMETRIC   0x0002u
```


The lower 8 bits of `category_flags` identify the provider category (`SYMMETRIC`, `ASYMMETRIC`, or `UNSPECIFIED`). The upper 8 bits are reserved for variants whose meaning is not defined by the ABI. Current providers do not use these variant bits.

Each provider must declare the category that matches its implementation.


### Capability flags and integrity guarantee

`capability_flags` is a **64-bit provider-level bitmask** describing
characteristics and obligations; it is not a per-message authentication result.
ABI 2.0 defines:

```c
#define CRAG_CAP_EXTERNAL_INTEGRITY_CHECK (UINT64_C(1) << 0)
```


The `CRAG_CAP_EXTERNAL_INTEGRITY_CHECK` flag determines how the caller must handle decrypted plaintext:

- **Set:** the provider does not guarantee cryptographic integrity verification. The caller **MUST** perform an external integrity check before accepting or processing the plaintext and reject it if the check fails.
- **Clear:** successful `decrypt()` guarantees that the provider has cryptographically verified plaintext integrity. Authentication failures **MUST** cause decryption to fail without exposing unauthenticated plaintext.

Every provider **MUST explicitly initialize `capability_flags`**, even when its value is zero. The flag must reflect the provider's actual behavior, not assumptions based on the cipher algorithm or category.

The caller **MUST** interpret these flags only when using compatible, trusted ABI 2.0 metadata. Unknown capability bits provide no additional security guarantees. Any `decrypt()` failure requires plaintext rejection.

**Important:** CRCs and checksums detect accidental corruption but do not provide cryptographic authentication. They cannot replace authentication or override a cryptographic verification failure.



### Padding metadata

`pad_apply` and `pad_block_size` tell the host application whether it must handle plaintext padding:

- **`pad_apply == true`:** the host must apply PKCS#7 padding before `encrypt()` and remove it after `decrypt()`, using the block size specified by `pad_block_size`.
- **`pad_apply == false`:** the host must not apply external padding. The provider handles input according to its implementation, which may include internal padding.

These fields must reflect the actual padding behavior of the provider.

## 7. Complete vtable and function contracts

The full `dvco_cipher_provider_api_t` interface in `cipher_provider.h` consists of
**14 methods**. The declarations below reproduce the published method signatures
and order; there is no separate per-instance provider-specific vtable layout.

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
} dvco_cipher_provider_api_t;
```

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
- On success, `encrypt()` must be usable; `serialize_shareable()` must export the
  new corresponding shareable representation; supported `serialize_private()` must
  export matching private state.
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
- The imported state determines which operations the instance can perform. For example, an RSA public key enables encryption but not decryption.
- The imported key and parameters take precedence over local key-generation settings. `serialize_shareable()` and `compare_shareable()` should reflect the imported state.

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
- For RSA examples, this is the route for installing decrypt-capable private key
  material; it is not equivalent to installing a public shareable blob.
- Typical errors: `INVALID_ARG`, `PARSE`, `BAD_STATE`, `NOT_SUPPORTED`.

### 7.11 `compare_private()` — optional private comparison

- Checks semantic equivalence of a supplied private blob to the installed private
  state, analogous to `compare_shareable()` but according to the private
  serialization format.
- The slot is part of ABI 2.0; an unimplemented feature may return
  `DVCO_CP_ERR_NOT_SUPPORTED`.
- Invalid or malformed blobs and missing comparison state should be handled
  consistently with the provider's documented comparison/error policy.

### 7.12 `encrypt()` — provider-owned ciphertext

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

## 8. Cross-cutting operational and security contracts

### 8.1 Buffer ownership and two-call sizing

The following *implemented* output methods must support the standard sizing
pattern: `serialize_shareable()`, `encrypt()`, `decrypt()`, and
`serialize_private()` **when supported**. Private serialization may return
`NOT_SUPPORTED`; the vtable slot remains present but an unsupported method has no
sizing obligation.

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
[§7.13](#713-decrypt--plaintext-and-verification).

### 8.2 Activation, reusable context, and serialization

Operations must reject missing, inactive, or inappropriate state rather than
accidentally using unrelated previously configured values. `rotate()` establishes
fresh state for encryption; a deserializer establishes only the operation
capability specified by its blob format. A public RSA shareable key never grants
decryption. Supported serialization must accurately reflect the installed,
effective state.

`encrypt()` and `decrypt()` **must not consume or invalidate the installed
cryptographic material**. Once a context has been made usable through `create()`,
`rotate()`, `deserialize_shareable()`, or `deserialize_private()`, it must remain
valid and reusable across subsequent operations without requiring the caller to
reinstall keys or provider state after every message. The provider must
encapsulate and safely manage any per-message counter, IV, nonce, tweak, temporary
state, padding, or authentication work; before returning it must restore
externally visible state or leave the instance in a valid reusable state.

`serialize_shareable()` and `deserialize_shareable()` must agree on the
provider-defined blob format, including its length encoding and effective
cryptographic parameters. The same applies to the optional private-state pair.
`compare_shareable()` and `compare_private()` should compare semantic equality,
not merely assume raw blob byte identity when the format permits multiple
representations of equivalent state. Providers must validate blob structure and
lengths before installation or comparison.


### 8.3 AAD handling

AAD (Additional Authenticated Data) is optional. Each provider must document whether it supports AAD, ignores it, or rejects it with `DVCO_CP_ERR_NOT_SUPPORTED`. The same policy must apply to `encrypt()` and `decrypt()`.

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
   provider name/version/description and ABI 2.0. Fully initialize every
   `get_info()` member, including `category_flags`, `capability_flags`,
   `pad_apply`, and `pad_block_size`. Explicitly set
   `CRAG_CAP_EXTERNAL_INTEGRITY_CHECK` when decryption does not cryptographically
   verify integrity; clear it only when authentication failures are rejected and
   no unauthenticated plaintext escapes.
2. **Opaque instance.** Define the context behind `dvco_cipher_ctx_t`, containing
   runtime cryptographic state, configuration resolved at `create()`, and
   contextual diagnostics. Preserve the required creation/failure ownership
   contract.
3. **Activation.** Document whether `create()` is immediately operational or needs
   `rotate()`/deserialization, and consistently reject inactive operations with
   `BAD_STATE`.
4. **Shareable serialization.** Document fields, lengths, key/parameter
   representation, and intended recipient operation. Installing shareable state
   must reconstruct its effective meaning from the blob alone; symmetric state may
   enable decryption, asymmetric public state may enable encryption only.
5. **Private serialization.** Specify whether it is supported and, if so, whether
   its format is identical, related, or distinct from shareable material. Protect
   private keys and other secrets and document persistence/recovery use.
6. **Ciphertext framing and context reuse.** Document how IVs, nonces, tags,
   tweaks, lengths, or other framing are represented. `decrypt()` must accept the
   format emitted by `encrypt()`; neither operation may consume installed state or
   require reinstalling material before the next message.
7. **AAD.** State whether associated data is supported, intentionally ignored, or
   rejected; follow the same policy for encryption and decryption and validate
   supported AAD consistently.
8. **Padding.** Make `pad_apply`/`pad_block_size` match real outer-layer
   responsibilities and any underlying library behavior.
9. **Output sizing.** Implement the `dvco_buf_t` two-call pattern and
   `BUFFER_TOO_SMALL` for every supported output operation; report actual lengths
   and never exceed capacity.
10. **Input validation.** Check NULL pointers, length combinations, blob
    structure, state prerequisites, and provider-specific algorithm constraints.
    Distinguish invalid arguments, parsing, and cryptographic failures.
11. **Sensitive-data cleanup.** Wipe secrets where appropriate; avoid leaks,
    incomplete initialization, and publishing half-written state as success.
12. **Diagnostics.** Maintain useful `last_error()` text on meaningful failures
    when a context is available.
13. **Interoperability and assurance.** Test the lifecycle, metadata,
    serialization, comparison, sizing, malformed input, supported AAD, ciphertext
    round-trips, authentication failures, and capability-driven upper-layer policy
    described in [§10](#10-provider-classes-and-validation).

## 10. Provider classes and validation

### Class-specific implementation considerations

| Provider class | Main choices and risks | Integrity capability requirement |
|---|---|---|
| **Padded block cipher** | Padding ownership, block size, IV framing, library-side padding, malformed framing and decryption behavior. | Set `CRAG_CAP_EXTERNAL_INTEGRITY_CHECK` unless successful decryption verifies integrity cryptographically. |
| **Non-padded stream-like** | Nonce/IV format, approximate plaintext-to-ciphertext expansion, mode/counter behavior, absence of outer padding. | Set the flag unless successful decryption cryptographically verifies integrity. |
| **AEAD** | Provider-owned nonce/tag framing; AAD policy; parsing vs authentication failure; plaintext must not be exposed if authentication fails. | Clear the flag **only if** `decrypt()` actually enforces cryptographic integrity before success; otherwise set it. |
| **Asymmetric encryption** | Public shareable material versus private decrypt-capable state; key-generation/rotation; size or padding limits and any hybrid envelope framing. | Declare flags according to *actual* decryption integrity, including any authenticated hybrid component. |


### Minimum validation matrix

A provider should be tested at least for:

- `get_info()` completeness, ABI 2.0, fixed CID, appropriate category and
  explicitly initialized capability flags and padding metadata.
- `create()` → `rotate()` → `serialize_shareable()` → `encrypt()`, including
  repeated encryption on one active context.
- **Symmetric:** create receiver → `deserialize_shareable()` → `decrypt()`, and
  compare serialized shareable state.
- **Asymmetric:** create/import public shareable key → `encrypt()`; independently
  generate or import matching **private** state → `decrypt()`.
- Supported private serialization/deserialization and `compare_private()`;
  `NOT_SUPPORTED` behavior when functionality is intentionally absent.
- Two-call output sizing, exact/upper-bound sizing as applicable, undersized
  buffers, buffer ownership and no overrun.
- Inactive-state failures, malformed shareable/private blobs, invalid framing,
  invalid pointer/length pairs, and configuration rejection.
- Ciphertext round-trips, interoperability between independently created contexts,
  and valid repeated operations without forced key reinstallation.
- Supported AAD round-trips and incorrect-AAD rejection; documented rejection or
  ignoring of AAD where applicable.
- For providers **clearing** `CRAG_CAP_EXTERNAL_INTEGRITY_CHECK`: tampered
  ciphertext, invalid tags, and incorrect supported AAD must be rejected without
  exposing usable plaintext.
- For providers **setting** that flag: the consuming upper-layer path must
  actually apply its external integrity check before accepting plaintext, and must
  reject failure.
- Any CRC/checksum is evaluated as accidental-corruption detection, **not** as a
  substitute for cryptographic authentication.
- Failure-path resource cleanup, sensitive-material handling, and useful error
  diagnostics.

Testing upper-layer enforcement requires access to the relevant consuming
application; the provider library and test utilities alone cannot prove
application acceptance policy. Tests of example cipher implementations also do not
replace independent cryptographic review.

