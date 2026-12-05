#include <fc/crypto/mldsa.hpp>

#include <fc_mldsa.h>

#include <new>

namespace fc::mldsa {

   static_assert( ml_dsa_44.public_key_size == FC_MLDSA44_PUBLIC_KEY_SIZE && ml_dsa_44.signature_size == FC_MLDSA44_SIGNATURE_SIZE );
   static_assert( ml_dsa_65.public_key_size == FC_MLDSA65_PUBLIC_KEY_SIZE && ml_dsa_65.signature_size == FC_MLDSA65_SIGNATURE_SIZE );
   static_assert( ml_dsa_87.public_key_size == FC_MLDSA87_PUBLIC_KEY_SIZE && ml_dsa_87.signature_size == FC_MLDSA87_SIGNATURE_SIZE );
   static_assert( max_context_size == FC_MLDSA_MAX_CONTEXT_SIZE );

   bool verify( const char* msg, size_t msg_size, const char* ctx, size_t ctx_size,
                const char* sig, size_t sig_size, const char* pub, size_t pub_size ) {
      const int rc = fc_mldsa_verify( reinterpret_cast<const uint8_t*>(msg), msg_size,
                                      reinterpret_cast<const uint8_t*>(ctx), ctx_size,
                                      reinterpret_cast<const uint8_t*>(sig), sig_size,
                                      reinterpret_cast<const uint8_t*>(pub), pub_size );
      if( rc == FC_MLDSA_OUT_OF_MEMORY )
         throw std::bad_alloc();
      return rc == FC_MLDSA_VALID;
   }

   bool avx2_in_use() { return fc_mldsa_avx2_in_use() != 0; }

   bool avx2_available() { return fc_mldsa_avx2_available() != 0; }

   bool set_avx2_for_testing( bool enabled ) { return fc_mldsa_set_avx2( enabled ? 1 : 0 ) != 0; }

} // namespace fc::mldsa
