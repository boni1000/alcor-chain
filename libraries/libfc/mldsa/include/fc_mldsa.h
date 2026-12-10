/* alcor-chain: ML-DSA (FIPS 204) verification, C interface to the vendored mldsa-native. Used only by fc
 * (fc/crypto/mldsa.hpp); contracts reach it through the mldsa_verify host function. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* FIPS 204, table 2: sizes in bytes. The three parameter sets have different public key sizes, so the key size
 * alone says which one a key belongs to. */
#define FC_MLDSA44_PUBLIC_KEY_SIZE 1312
#define FC_MLDSA44_SIGNATURE_SIZE  2420
#define FC_MLDSA65_PUBLIC_KEY_SIZE 1952
#define FC_MLDSA65_SIGNATURE_SIZE  3309
#define FC_MLDSA87_PUBLIC_KEY_SIZE 2592
#define FC_MLDSA87_SIGNATURE_SIZE  4627
#define FC_MLDSA_MAX_CONTEXT_SIZE  255

#define FC_MLDSA_VALID          0
#define FC_MLDSA_INVALID        (-1)
#define FC_MLDSA_OUT_OF_MEMORY  (-2)

/* Verifies sig over msg with context string ctx (pure ML-DSA, FIPS 204 algorithm 3) under the public key pub.
 * The parameter set follows from pub_size; sig_size must match it and ctx_size must be at most 255.
 *
 * Returns FC_MLDSA_VALID, FC_MLDSA_INVALID (bad signature, sizes that match no parameter set, context too long), or
 * FC_MLDSA_OUT_OF_MEMORY if the working buffers could not be allocated. The last one says nothing about the
 * signature: the caller must not treat it as invalid. */
int fc_mldsa_verify(const uint8_t *msg, size_t msg_size, const uint8_t *ctx, size_t ctx_size, const uint8_t *sig,
                    size_t sig_size, const uint8_t *pub, size_t pub_size);

/* On x86-64 the AVX2 code is used when the CPU has AVX2 and POPCNT (checked once at startup), else portable C. Same
 * answers. */
int fc_mldsa_avx2_available(void); /* 1 if this CPU could run the AVX2 code */
int fc_mldsa_avx2_in_use(void);    /* 1 if verification uses it */
/* For tests only, with no verification running on other threads: 0 forces portable C, 1 turns AVX2 back on if the
 * CPU has it. Returns fc_mldsa_avx2_in_use(). */
int fc_mldsa_set_avx2(int enabled);

#ifdef __cplusplus
}
#endif
