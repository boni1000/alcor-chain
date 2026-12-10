/* alcor-chain: ML-DSA (FIPS 204) verification for the mldsa_verify host function.
 *
 * mldsa-native v2.0.0 (submodule mldsa-native/), built from its single-file source once per parameter set
 * (ML-DSA-44, ML-DSA-65, ML-DSA-87) in this one compilation unit, as its examples/monolithic_build_multilevel_native
 * does; mldsa-native's assembly is the second compilation unit (mldsa_native_asm.S). The configuration is
 * fc_mldsa_config.h: verification only, heap buffers, and on x86-64 the AVX2 code chosen at run time. */

#include <stdlib.h>

#include "fc_mldsa.h"

/* ML-DSA-44, with the code shared by all levels (FIPS 202, polynomial arithmetic, the AVX2 backend) */
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED

/* ML-DSA-65 and ML-DSA-87 reuse the shared code */
#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET

/* the public API of each level, for the calls below */
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H
#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

_Static_assert(MLDSA44_PUBLICKEYBYTES == FC_MLDSA44_PUBLIC_KEY_SIZE && MLDSA44_BYTES == FC_MLDSA44_SIGNATURE_SIZE,
               "ML-DSA-44 sizes");
_Static_assert(MLDSA65_PUBLICKEYBYTES == FC_MLDSA65_PUBLIC_KEY_SIZE && MLDSA65_BYTES == FC_MLDSA65_SIGNATURE_SIZE,
               "ML-DSA-65 sizes");
_Static_assert(MLDSA87_PUBLICKEYBYTES == FC_MLDSA87_PUBLIC_KEY_SIZE && MLDSA87_BYTES == FC_MLDSA87_SIGNATURE_SIZE,
               "ML-DSA-87 sizes");

/* ---------- AVX2 or portable ---------- */

int fc_mldsa_avx2 = 0;

static int cpu_has_avx2(void)
{
#if defined(MLD_CONFIG_CUSTOM_CAPABILITY_FUNC)
  /* GCC and Clang: CPUID leaf 7 for AVX2, and XGETBV for the OS saving the YMM registers. mldsa-native's AVX2
   * code also runs POPCNT (popcntl in the rej_uniform assembly, used to expand the matrix in every verify), its
   * only instruction outside AVX2, so both are required: a VM can report AVX2 while hiding POPCNT. */
  __builtin_cpu_init();
  return __builtin_cpu_supports("avx2") && __builtin_cpu_supports("popcnt") ? 1 : 0;
#else
  return 0;
#endif
}

/* once, before main(): nodeos starts its threads later, so they all read a settled value */
__attribute__((constructor)) static void fc_mldsa_init(void) { fc_mldsa_avx2 = cpu_has_avx2(); }

int fc_mldsa_avx2_available(void) { return cpu_has_avx2(); }

int fc_mldsa_set_avx2(int enabled)
{
  fc_mldsa_avx2 = enabled && cpu_has_avx2();
  return fc_mldsa_avx2;
}

int fc_mldsa_avx2_in_use(void) { return fc_mldsa_avx2; }

/* ---------- verify ---------- */

static int result(int rc)
{
  if (rc == 0)
    return FC_MLDSA_VALID;
  if (rc == MLD_ERR_OUT_OF_MEMORY)
    return FC_MLDSA_OUT_OF_MEMORY;
  return FC_MLDSA_INVALID;
}

int fc_mldsa_verify(const uint8_t *msg, size_t msg_size, const uint8_t *ctx, size_t ctx_size, const uint8_t *sig,
                    size_t sig_size, const uint8_t *pub, size_t pub_size)
{
  if (ctx_size > FC_MLDSA_MAX_CONTEXT_SIZE)
    return FC_MLDSA_INVALID;
  switch (pub_size)
  {
    case FC_MLDSA44_PUBLIC_KEY_SIZE:
      if (sig_size != FC_MLDSA44_SIGNATURE_SIZE)
        return FC_MLDSA_INVALID;
      return result(fc_mldsa_impl44_verify(sig, msg, msg_size, ctx, ctx_size, pub));
    case FC_MLDSA65_PUBLIC_KEY_SIZE:
      if (sig_size != FC_MLDSA65_SIGNATURE_SIZE)
        return FC_MLDSA_INVALID;
      return result(fc_mldsa_impl65_verify(sig, msg, msg_size, ctx, ctx_size, pub));
    case FC_MLDSA87_PUBLIC_KEY_SIZE:
      if (sig_size != FC_MLDSA87_SIGNATURE_SIZE)
        return FC_MLDSA_INVALID;
      return result(fc_mldsa_impl87_verify(sig, msg, msg_size, ctx, ctx_size, pub));
    default:
      return FC_MLDSA_INVALID;
  }
}
