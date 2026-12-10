#pragma once
/**
 * alcor-chain: ML-DSA (FIPS 204) signature verification, for the mldsa_verify host function.
 *
 * Pure ML-DSA with a context string (FIPS 204 algorithm 3), the form wallets sign with: @noble/post-quantum,
 * liboqs, and the QRL Web3 Wallet (ML-DSA-87, context "ZOND"). Verification is mldsa-native v2.0.0, vendored and
 * pinned (libraries/libfc/mldsa): its AVX2 code on x86-64 CPUs that have AVX2 and POPCNT, else portable C. Both
 * give the same answer; the choice is made once at startup.
 *
 * The three parameter sets have different public key sizes, so the key's size says which one it is; the
 * signature must then have that parameter set's size.
 */
#include <cstddef>
#include <cstdint>

namespace fc::mldsa {

   struct parameter_set {
      uint32_t level;            ///< 44, 65 or 87
      size_t   public_key_size;
      size_t   signature_size;
   };

   /// FIPS 204, table 2
   constexpr parameter_set ml_dsa_44{44, 1312, 2420};
   constexpr parameter_set ml_dsa_65{65, 1952, 3309};
   constexpr parameter_set ml_dsa_87{87, 2592, 4627};
   constexpr size_t        max_context_size = 255;

   /**
    * True if sig is a valid ML-DSA signature of msg with context ctx under pub.
    *
    * False if it is not, or if pub has no parameter set's size, sig has the wrong size for it, or ctx is longer than
    * 255 bytes. Throws std::bad_alloc if verification could not get its working memory: that is never reported as
    * an invalid signature, because another node would not reach the same answer.
    */
   bool verify( const char* msg, size_t msg_size, const char* ctx, size_t ctx_size,
                const char* sig, size_t sig_size, const char* pub, size_t pub_size );

   /// True if verification uses the AVX2 code (x86-64 CPU with AVX2 and POPCNT), false for portable C.
   bool avx2_in_use();

   /// True if this CPU could run the AVX2 code.
   bool avx2_available();

   /// Tests only, with no verification running on other threads: false forces portable C, true turns the AVX2 code
   /// back on if the CPU has it. Returns avx2_in_use().
   bool set_avx2_for_testing( bool enabled );

} // namespace fc::mldsa
