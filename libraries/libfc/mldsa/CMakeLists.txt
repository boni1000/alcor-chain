# mldsa-native for ML-DSA (FIPS 204) and the mldsa_verify host function.
#
# Consensus code: signature verification must give the same answer on every node, so mldsa-native is vendored as a
# submodule pinned to one release (mldsa-native/ = tag v2.0.0, commit 834a90d5e846ffa1e1611bd24e160bb2e9b86d35),
# compiled here and linked statically. mldsa-native is the PQ Code Package's ML-DSA (Linux Foundation; Apache-2.0
# OR ISC OR MIT); its C code carries CBMC proofs of memory safety and type safety, and its x86-64 AVX2 assembly
# HOL-Light proofs for several routines.
#
# Verification only: no key generation, no signing, no randomness. On x86-64 the AVX2 assembly is built in and used
# only if the CPU has AVX2, checked once at startup; the C code is compiled without -mavx2, so it runs on any x86-64
# CPU. Configuration: fc_mldsa_config.h, shared by the C file and the assembly.

enable_language(ASM)

set(MLDSA_NATIVE_SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/mldsa-native/mldsa)

if(NOT EXISTS ${MLDSA_NATIVE_SOURCE_DIR}/mldsa_native.c)
   message(FATAL_ERROR "mldsa-native submodule missing: run `git submodule update --init libraries/libfc/mldsa/mldsa-native`")
endif()

add_library(mldsa STATIC mldsa_verify.c ${MLDSA_NATIVE_SOURCE_DIR}/mldsa_native_asm.S)
target_include_directories(mldsa PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${MLDSA_NATIVE_SOURCE_DIR}
                                 PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(mldsa PRIVATE MLD_CONFIG_FILE="fc_mldsa_config.h")
# the assembly holds the routines of all three parameter sets
set_source_files_properties(${MLDSA_NATIVE_SOURCE_DIR}/mldsa_native_asm.S PROPERTIES
                            COMPILE_DEFINITIONS MLD_CONFIG_MULTILEVEL_WITH_SHARED)
# C11 for aligned_alloc (the AVX2 code needs 32-byte aligned buffers)
set_target_properties(mldsa PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON POSITION_INDEPENDENT_CODE ON)
