/* alcor-chain: mldsa-native configuration for fc, shared by mldsa_verify.c and mldsa-native's assembly
 * (CMake passes MLD_CONFIG_FILE="fc_mldsa_config.h" to both).
 *
 *  - verification only: no key generation, no signing, so no randomness is linked in;
 *  - working buffers on the heap, 32-byte aligned for the AVX2 code, not on the stack: a host function runs on
 *    whatever stack the WebAssembly runtime is using, and ML-DSA-87 verification needs tens of KB of buffers;
 *  - on x86-64, mldsa-native's AVX2 code (hand-written assembly) is built in and chosen at run time, only if the CPU
 *    has AVX2 and POPCNT, which the assembly also uses (fc_mldsa_avx2, set once at startup from CPUID). The C code
 *    itself is compiled without -mavx2, so a node on any other CPU never executes an AVX2 or POPCNT instruction.
 *    Both paths give the same answer; the unit tests check that on every test vector and on random changes to valid
 *    signatures. */
#ifndef MLD_CONFIG_H
#define MLD_CONFIG_H

#ifndef MLD_CONFIG_PARAMETER_SET
#define MLD_CONFIG_PARAMETER_SET 44
#endif

#define MLD_CONFIG_NAMESPACE_PREFIX fc_mldsa_impl
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API

#if defined(__x86_64__) && defined(__ELF__)
/* the backend is normally included only when the compiler targets AVX2 (__AVX2__); here it is included always and
 * guarded at run time by mld_sys_check_capability below */
#define MLD_SYS_X86_64_AVX2
#define MLD_CONFIG_USE_NATIVE_BACKEND_ARITH
#define MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202
#define MLD_CONFIG_ARITH_BACKEND_FILE "native/meta.h"
#define MLD_CONFIG_FIPS202_BACKEND_FILE "fips202/native/auto.h"
#define MLD_CONFIG_CUSTOM_CAPABILITY_FUNC
#endif

#if !defined(__ASSEMBLER__)
#include <stdlib.h>

#define MLD_CONFIG_CUSTOM_ALLOC_FREE
#define MLD_CUSTOM_ALLOC(v, T, N) T *(v) = (T *)aligned_alloc(MLD_DEFAULT_ALIGN, MLD_ALIGN_UP(sizeof(T) * (N)))
#define MLD_CUSTOM_FREE(v, T, N) free(v)

#if defined(MLD_CONFIG_CUSTOM_CAPABILITY_FUNC)
#include "src/sys.h"
/* 1 if the AVX2 code is used: set once at startup from CPUID (fc_mldsa_set_avx2 changes it, for tests only) */
extern int fc_mldsa_avx2;
static MLD_INLINE int mld_sys_check_capability(mld_sys_cap cap)
{
  return cap == MLD_SYS_CAP_X86_64_AVX2 && fc_mldsa_avx2;
}
#endif
#endif /* !__ASSEMBLER__ */

#endif /* !MLD_CONFIG_H */
