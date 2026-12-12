// alcor-chain: the mldsa_verify host function (ML-DSA, FIPS 204) and its protocol feature MLDSA_VERIFY.

#include <eosio/chain/protocol_feature_manager.hpp>
#include <eosio/testing/tester.hpp>

#include <fc/crypto/hex.hpp>
#include <fc/crypto/mldsa.hpp>
#include <fc/io/json.hpp>
#include <fc/variant_object.hpp>

#include <boost/test/unit_test.hpp>

#include <random>

#include <test-data.hpp>

using namespace eosio;
using namespace eosio::chain;
using namespace eosio::testing;

namespace {

   // mldsa_verify called by a contract. Action data: i32 expected result, u32 context size, u32 signature size,
   // u32 public key size, then the context, the signature, the public key and the message (the rest).
   const char mldsa_verify_wast[] = R"=====(
(module
 (import "env" "action_data_size" (func $action_data_size (result i32)))
 (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
 (import "env" "eosio_assert" (func $eosio_assert (param i32 i32)))
 (import "env" "mldsa_verify" (func $mldsa_verify (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
 (memory $0 3)
 (data (i32.const 0) "mldsa_verify returned an unexpected result\00")
 (export "apply" (func $apply))
 (func $apply (param $receiver i64) (param $account i64) (param $action i64)
  (local $size i32) (local $ctx i32) (local $sig i32) (local $pub i32) (local $msg i32)
  (set_local $size (call $action_data_size))
  (drop (call $read_action_data (i32.const 64) (get_local $size)))
  (set_local $ctx (i32.const 80))
  (set_local $sig (i32.add (get_local $ctx) (i32.load (i32.const 68))))
  (set_local $pub (i32.add (get_local $sig) (i32.load (i32.const 72))))
  (set_local $msg (i32.add (get_local $pub) (i32.load (i32.const 76))))
  (call $eosio_assert
   (i32.eq
    (call $mldsa_verify
     (get_local $msg) (i32.sub (i32.add (i32.const 64) (get_local $size)) (get_local $msg))
     (get_local $ctx) (i32.load (i32.const 68))
     (get_local $sig) (i32.load (i32.const 72))
     (get_local $pub) (i32.load (i32.const 76)))
    (i32.load (i32.const 64)))
   (i32.const 0))
 )
)
)=====";

   using bytes = std::vector<char>;

   bytes unhex(const std::string& hex) {
      bytes b(hex.size() / 2);
      if (!b.empty())
         fc::from_hex(hex, b.data(), b.size());
      return b;
   }

   bytes verify_call(int32_t expected, const bytes& ctx, const bytes& sig, const bytes& pub, const bytes& msg) {
      bytes data(16);
      const uint32_t ctx_size = ctx.size(), sig_size = sig.size(), pub_size = pub.size();
      std::memcpy(data.data(), &expected, 4);
      std::memcpy(data.data() + 4, &ctx_size, 4);
      std::memcpy(data.data() + 8, &sig_size, 4);
      std::memcpy(data.data() + 12, &pub_size, 4);
      for (const auto* part : {&ctx, &sig, &pub, &msg})
         data.insert(data.end(), part->begin(), part->end());
      return data;
   }

   struct mldsa_tester : validating_tester {
      mldsa_tester() {
         create_accounts({"mldsa"_n});
         produce_block();
      }
      void activate() {
         preactivate_builtin_protocol_features({builtin_protocol_feature_t::mldsa_verify});
         produce_block();
         set_code("mldsa"_n, mldsa_verify_wast);
         produce_block();
      }
      transaction_trace_ptr call(const bytes& data) {
         signed_transaction trx;
         trx.actions.emplace_back(vector<permission_level>{{"mldsa"_n, config::active_name}}, "mldsa"_n, "verify"_n, data);
         set_transaction_headers(trx);
         trx.sign(get_private_key("mldsa"_n, "active"), get_chain_id());
         return push_transaction(trx);
      }
   };

   // Test vectors from @noble/post-quantum (tools/mldsa-oracle/gen.mjs): for every case the result the host function
   // must give, and whether the signature itself is valid (it differs only for messages over the 64 KiB limit).
   struct corpus_case {
      uint32_t    level;
      std::string name;
      int32_t     expect;
      bool        noble_valid;
      bytes       msg, ctx, sig, pub;
   };

   std::vector<corpus_case> load_corpus() {
      const auto corpus = fc::json::from_file(std::string(UNITTEST_TEST_DATA_DIR) + "/mldsa-oracle/corpus.json").get_object();
      BOOST_REQUIRE_EQUAL(corpus["max_message_size"].as_uint64(), config::mldsa_verify_max_message_size);
      const auto& keys = corpus["keys"].get_object();
      std::vector<corpus_case> cases;
      for (const auto& item : corpus["cases"].get_array()) {
         const auto& c = item.get_object();
         corpus_case cc{static_cast<uint32_t>(c["level"].as_uint64()), c["case"].as_string(),
                        static_cast<int32_t>(c["expect"].as_int64()), c["noble_valid"].as_bool()};
         if (c.contains("msg_repeat")) {
            const auto& r = c["msg_repeat"].get_array();
            cc.msg = bytes(r[1].as_uint64(), unhex(r[0].as_string()).at(0));
         } else {
            cc.msg = unhex(c["msg"].as_string());
         }
         cc.ctx = unhex(c["ctx"].as_string());
         cc.sig = unhex(c["sig"].as_string());
         cc.pub = unhex(c.contains("pub") ? c["pub"].as_string() : keys[std::to_string(cc.level)].as_string());
         cases.push_back(std::move(cc));
      }
      return cases;
   }

   const corpus_case& find_case(const std::vector<corpus_case>& cases, uint32_t level, const std::string& name) {
      for (const auto& c : cases)
         if (c.level == level && c.name == name)
            return c;
      BOOST_FAIL("no corpus case " << level << " / " << name);
      throw;
   }

   auto unexpected = eosio_assert_message_is("mldsa_verify returned an unexpected result");

   // the code paths to test: AVX2 (if this CPU has it) and portable C; the guard puts back the startup choice
   struct implementation_guard {
      bool startup = fc::mldsa::avx2_in_use();
      ~implementation_guard() { fc::mldsa::set_avx2_for_testing(startup); }
   };
   std::vector<bool> implementations() {
      if (fc::mldsa::avx2_available())
         return {true, false};
      BOOST_TEST_MESSAGE("this CPU has no AVX2: only portable C is tested");
      return {false};
   }
   const char* name_of(bool avx2) { return avx2 ? "AVX2" : "portable C"; }

} // namespace

BOOST_AUTO_TEST_SUITE(mldsa_verify_tests)

// Without MLDSA_VERIFY a contract that imports mldsa_verify cannot be set; after activation it can.
BOOST_AUTO_TEST_CASE(needs_the_protocol_feature) try {
   mldsa_tester t;
   BOOST_CHECK_EXCEPTION(t.set_code("mldsa"_n, mldsa_verify_wast), wasm_exception,
                         fc_exception_message_is("env.mldsa_verify unresolveable"));

   const auto digest = t.control->get_protocol_feature_manager().get_builtin_digest(builtin_protocol_feature_t::mldsa_verify);
   BOOST_REQUIRE(digest);
   BOOST_TEST_MESSAGE("MLDSA_VERIFY feature digest " << digest->str());
   BOOST_CHECK(!t.control->is_builtin_activated(builtin_protocol_feature_t::mldsa_verify));

   t.activate();
   BOOST_CHECK(t.control->is_builtin_activated(builtin_protocol_feature_t::mldsa_verify));
   const auto cases = load_corpus();
   const auto& c = find_case(cases, 44, "short message");
   t.call(verify_call(0, c.ctx, c.sig, c.pub, c.msg));
   // the contract checks the result: a wrong expectation fails the action
   BOOST_CHECK_EXCEPTION(t.call(verify_call(-1, c.ctx, c.sig, c.pub, c.msg)), eosio_assert_message_exception, unexpected);
   t.produce_block();
} FC_LOG_AND_RETHROW()

// Every corpus case, directly through fc and through a contract on the chain (validating_tester replays each block
// on a second node, which must reach the same results), with the AVX2 code and with portable C.
BOOST_AUTO_TEST_CASE(noble_corpus) try {
   implementation_guard guard;
   mldsa_tester t;
   t.activate();
   const auto cases = load_corpus();
   BOOST_CHECK_EQUAL(cases.size(), 60u);
   for (bool avx2 : implementations()) {
      BOOST_REQUIRE_EQUAL(fc::mldsa::set_avx2_for_testing(avx2), avx2);
      std::map<uint32_t, size_t> valid, invalid;
      size_t in_block = 0;
      for (const auto& c : cases) {
         BOOST_TEST_CONTEXT(name_of(avx2) << " / ML-DSA-" << c.level << " / " << c.name) {
            BOOST_CHECK_EQUAL(fc::mldsa::verify(c.msg.data(), c.msg.size(), c.ctx.data(), c.ctx.size(),
                                                c.sig.data(), c.sig.size(), c.pub.data(), c.pub.size()), c.noble_valid);
            t.call(verify_call(c.expect, c.ctx, c.sig, c.pub, c.msg));
            ++(c.expect == 0 ? valid : invalid)[c.level];
         }
         if (++in_block == 8) {
            t.produce_block();
            in_block = 0;
         }
      }
      t.produce_block();
      for (uint32_t level : {44u, 65u, 87u}) {
         BOOST_TEST_MESSAGE(name_of(avx2) << ", ML-DSA-" << level << ": " << valid[level] << " valid, " << invalid[level] << " invalid");
         BOOST_CHECK_GT(valid[level], 0u);
         BOOST_CHECK_GT(invalid[level], 0u);
      }
   }
} FC_LOG_AND_RETHROW()

// The AVX2 code and portable C must give the same answer on every input: random changes to valid signatures
// (single bits, whole bytes, the hint section at the end), keys and messages, a fixed seed so a failure repeats.
BOOST_AUTO_TEST_CASE(avx2_and_portable_agree) try {
   implementation_guard guard;
   if (!fc::mldsa::avx2_available()) {
      BOOST_TEST_MESSAGE("this CPU has no AVX2: nothing to compare");
      return;
   }
   const auto cases = load_corpus();
   std::vector<const corpus_case*> bases;
   for (const auto& c : cases)
      if (c.expect == 0 && c.msg.size() < 1024)
         bases.push_back(&c);
   std::mt19937 rnd(20261204);
   auto pick = [&](size_t n) { return std::uniform_int_distribution<size_t>(0, n - 1)(rnd); };
   size_t total = 0, valid = 0;
   for (size_t i = 0; i < 6000; ++i) {
      const auto& b = *bases[pick(bases.size())];
      bytes sig = b.sig, pub = b.pub, msg = b.msg;
      switch (pick(6)) {
         case 0: sig[pick(sig.size())] ^= char(1 << pick(8)); break;
         case 1: sig[pick(sig.size())] = char(pick(256)); break;
         case 2: for (size_t k = 0, n = 1 + pick(3); k < n; ++k) sig[sig.size() - 1 - pick(100)] = char(pick(256)); break;
         case 3: pub[pick(pub.size())] ^= char(1 << pick(8)); break;
         case 4: if (!msg.empty()) msg[pick(msg.size())] ^= 1; break;
         default: break; // unchanged: valid on both
      }
      auto run = [&](bool avx2) {
         fc::mldsa::set_avx2_for_testing(avx2);
         return fc::mldsa::verify(msg.data(), msg.size(), b.ctx.data(), b.ctx.size(), sig.data(), sig.size(), pub.data(), pub.size());
      };
      const bool a = run(true), p = run(false);
      BOOST_REQUIRE_MESSAGE(a == p, "AVX2 and portable C disagree on change " << i << " of ML-DSA-" << b.level << " / " << b.name);
      ++total;
      valid += a;
   }
   BOOST_TEST_MESSAGE("AVX2 and portable C agree on " << total << " changed signatures (" << valid << " valid)");
} FC_LOG_AND_RETHROW()

// Sizes that match no parameter set, a signature of another parameter set, a context over 255 bytes: -1, never a trap.
BOOST_AUTO_TEST_CASE(sizes) try {
   mldsa_tester t;
   t.activate();
   const auto cases = load_corpus();
   const auto& c44 = find_case(cases, 44, "short message");
   const auto& c65 = find_case(cases, 65, "short message");
   const auto& c87 = find_case(cases, 87, "short message");

   for (const auto* c : {&c44, &c65, &c87}) {
      BOOST_TEST_CONTEXT("ML-DSA-" << c->level) {
         const bytes short_sig(c->sig.begin(), c->sig.end() - 1);
         bytes long_sig = c->sig;
         long_sig.push_back(0);
         const bytes short_pub(c->pub.begin(), c->pub.end() - 1);
         bytes long_pub = c->pub;
         long_pub.push_back(0);
         t.call(verify_call(-1, c->ctx, short_sig, c->pub, c->msg));
         t.call(verify_call(-1, c->ctx, long_sig, c->pub, c->msg));
         t.call(verify_call(-1, c->ctx, c->sig, short_pub, c->msg));
         t.call(verify_call(-1, c->ctx, c->sig, long_pub, c->msg));
      }
   }
   // a valid signature of one parameter set under a key of another
   t.call(verify_call(-1, c44.ctx, c87.sig, c44.pub, c44.msg));
   t.call(verify_call(-1, c87.ctx, c44.sig, c87.pub, c87.msg));
   t.call(verify_call(-1, c65.ctx, c65.sig, c87.pub, c65.msg));
   // nothing at all
   t.call(verify_call(-1, {}, {}, {}, {}));
   t.produce_block();

   // context: 255 bytes is the longest FIPS 204 allows (signed in the corpus); 256 is refused before verifying
   const auto& c255 = find_case(cases, 44, "255-byte context, the longest FIPS 204 allows");
   t.call(verify_call(0, c255.ctx, c255.sig, c255.pub, c255.msg));
   bytes ctx256 = c255.ctx;
   ctx256.push_back(0);
   t.call(verify_call(-1, ctx256, c255.sig, c255.pub, c255.msg));
   BOOST_CHECK(!fc::mldsa::verify(c255.msg.data(), c255.msg.size(), ctx256.data(), ctx256.size(),
                                  c255.sig.data(), c255.sig.size(), c255.pub.data(), c255.pub.size()));
   t.produce_block();
} FC_LOG_AND_RETHROW()

// An empty context (ctx_len 0) whose pointer lies inside, at the end of, or beyond the contract's linear memory.
// Action data: i32 expected result, u32 context pointer, u32 signature size, u32 public key size, u32 mode
// (0 = mldsa_verify with ctx_len 0, 1 = sha256 of 0 bytes at that pointer), then the signature, the public key and
// the message (the rest).
namespace {
   const char ctx_ptr_wast[] = R"=====(
(module
 (import "env" "action_data_size" (func $action_data_size (result i32)))
 (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
 (import "env" "eosio_assert" (func $eosio_assert (param i32 i32)))
 (import "env" "sha256" (func $sha256 (param i32 i32 i32)))
 (import "env" "mldsa_verify" (func $mldsa_verify (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
 (memory $0 3)
 (data (i32.const 0) "mldsa_verify returned an unexpected result\00")
 (export "apply" (func $apply))
 (func $apply (param $receiver i64) (param $account i64) (param $action i64)
  (local $size i32) (local $sig i32) (local $pub i32) (local $msg i32)
  (set_local $size (call $action_data_size))
  (drop (call $read_action_data (i32.const 64) (get_local $size)))
  (block $not_sha
   (br_if $not_sha (i32.ne (i32.load (i32.const 80)) (i32.const 1)))
   (call $sha256 (i32.load (i32.const 68)) (i32.const 0) (i32.const 1024))
   (return))
  (set_local $sig (i32.const 84))
  (set_local $pub (i32.add (get_local $sig) (i32.load (i32.const 72))))
  (set_local $msg (i32.add (get_local $pub) (i32.load (i32.const 76))))
  (call $eosio_assert
   (i32.eq
    (call $mldsa_verify
     (get_local $msg) (i32.sub (i32.add (i32.const 64) (get_local $size)) (get_local $msg))
     (i32.load (i32.const 68)) (i32.const 0)
     (get_local $sig) (i32.load (i32.const 72))
     (get_local $pub) (i32.load (i32.const 76)))
    (i32.load (i32.const 64)))
   (i32.const 0))
 )
)
)=====";

   bytes ctx_ptr_call(uint32_t mode, int32_t expected, uint32_t ctx_ptr,
                      const bytes& sig, const bytes& pub, const bytes& msg) {
      bytes data(20);
      const uint32_t sig_size = sig.size(), pub_size = pub.size();
      std::memcpy(data.data(), &expected, 4);
      std::memcpy(data.data() + 4, &ctx_ptr, 4);
      std::memcpy(data.data() + 8, &sig_size, 4);
      std::memcpy(data.data() + 12, &pub_size, 4);
      std::memcpy(data.data() + 16, &mode, 4);
      for (const auto* part : {&sig, &pub, &msg})
         data.insert(data.end(), part->begin(), part->end());
      return data;
   }
} // namespace

// An empty context may point anywhere up to the end of linear memory, the end included; one byte further traps before
// mldsa_verify runs ("access violation"). That is Spring's check of every span argument: sha256 over 0 bytes at the
// same pointers behaves the same way, on the interpreter, JIT and OC alike. antelope-rust applies the same rule
// (agreed 10 Dec 2026), so a contract gets the same result on both.
BOOST_AUTO_TEST_CASE(empty_context_pointer) try {
   mldsa_tester t;
   t.activate();
   t.create_accounts({"ctxptr"_n});
   t.produce_block();
   t.set_code("ctxptr"_n, ctx_ptr_wast);
   t.produce_block();
   const auto cases = load_corpus();
   const auto& c = find_case(cases, 44, "short message");
   BOOST_REQUIRE(c.ctx.empty());
   BOOST_REQUIRE_EQUAL(c.expect, 0);
   auto push = [&](uint32_t mode, uint32_t ptr) {
      signed_transaction trx;
      trx.actions.emplace_back(vector<permission_level>{{"ctxptr"_n, config::active_name}}, "ctxptr"_n, "verify"_n,
                               ctx_ptr_call(mode, 0, ptr, c.sig, c.pub, c.msg));
      t.set_transaction_headers(trx);
      trx.sign(t.get_private_key("ctxptr"_n, "active"), t.get_chain_id());
      t.push_transaction(trx);
   };
   const uint32_t memory_size = 3 * 64 * 1024; // (memory $0 3)
   for (uint32_t ptr : {0u, 84u, memory_size - 1, memory_size}) {
      BOOST_TEST_CONTEXT("pointer " << ptr) {
         push(0, ptr); // the contract asserts that mldsa_verify returned 0: the signature verifies
         push(1, ptr);
      }
   }
   auto access_violation = fc_exception_message_starts_with("access violation");
   for (uint32_t ptr : {memory_size + 1, 4 * 64 * 1024u, 0x7fffffffu, 0xffffffffu}) {
      BOOST_TEST_CONTEXT("pointer " << ptr) {
         BOOST_CHECK_EXCEPTION(push(0, ptr), wasm_execution_error, access_violation);
         BOOST_CHECK_EXCEPTION(push(1, ptr), wasm_execution_error, access_violation);
      }
   }
   t.produce_block();
} FC_LOG_AND_RETHROW()

// Cases from antelope-rust's parity suite (crates/core/antelope-chain/tests/alcor_mldsa_ed25519_parity.rs,
// v0.1.0-beta.13) that the tests above did not cover: a contract without a memory section, overlapping spans, and
// signatures with a 32-byte prefix. Spring gives the same results on the interpreter, JIT and OC (checked 12 Dec 2026).
namespace {
   // No memory section: mldsa_verify(0, 0, 0, 0, 0, 0, 0, 0), result dropped (antelope-rust's contract).
   const char no_memory_wast[] = R"=====(
(module
 (import "env" "mldsa_verify" (func $mldsa_verify (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
 (export "apply" (func $apply))
 (func $apply (param $receiver i64) (param $account i64) (param $action i64)
  (drop (call $mldsa_verify (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)
                            (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))
 )
)
)=====";

   // Raw pointers. Action data, read to offset 64: i32 expected result, then msg_ptr, msg_len, ctx_ptr, ctx_len,
   // sig_ptr, sig_len, pub_ptr, pub_len (u32), then a payload that lands at offset 100 (antelope-rust's layout).
   const char rawcall_wast[] = R"=====(
(module
 (import "env" "action_data_size" (func $action_data_size (result i32)))
 (import "env" "read_action_data" (func $read_action_data (param i32 i32) (result i32)))
 (import "env" "eosio_assert" (func $eosio_assert (param i32 i32)))
 (import "env" "mldsa_verify" (func $mldsa_verify (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
 (memory $0 3)
 (data (i32.const 0) "mldsa_verify returned an unexpected result\00")
 (export "apply" (func $apply))
 (func $apply (param $receiver i64) (param $account i64) (param $action i64)
  (drop (call $read_action_data (i32.const 64) (call $action_data_size)))
  (call $eosio_assert
   (i32.eq
    (call $mldsa_verify
     (i32.load (i32.const 68)) (i32.load (i32.const 72)) (i32.load (i32.const 76)) (i32.load (i32.const 80))
     (i32.load (i32.const 84)) (i32.load (i32.const 88)) (i32.load (i32.const 92)) (i32.load (i32.const 96)))
    (i32.load (i32.const 64)))
   (i32.const 0))
 )
)
)=====";

   struct span_args { uint32_t msg_ptr, msg_len, ctx_ptr, ctx_len, sig_ptr, sig_len, pub_ptr, pub_len; };

   bytes rawcall(int32_t expected, const span_args& a, const bytes& payload) {
      bytes data(36);
      std::memcpy(data.data(), &expected, 4);
      const uint32_t v[8] = {a.msg_ptr, a.msg_len, a.ctx_ptr, a.ctx_len, a.sig_ptr, a.sig_len, a.pub_ptr, a.pub_len};
      std::memcpy(data.data() + 4, v, 32);
      data.insert(data.end(), payload.begin(), payload.end());
      return data;
   }

   void push_action(mldsa_tester& t, name acct, const bytes& data) {
      signed_transaction trx;
      trx.actions.emplace_back(vector<permission_level>{{acct, config::active_name}}, acct, "verify"_n, data);
      t.set_transaction_headers(trx);
      trx.sign(t.get_private_key(acct, "active"), t.get_chain_id());
      t.push_transaction(trx);
   }
} // namespace

// Without a memory section even zero-length spans at 0 fail Spring's span check: "access violation", before
// mldsa_verify runs. antelope-rust traps as well.
BOOST_AUTO_TEST_CASE(parity_no_memory_section) try {
   mldsa_tester t;
   t.activate();
   t.create_accounts({"nomem"_n});
   t.produce_block();
   t.set_code("nomem"_n, no_memory_wast);
   t.produce_block();
   BOOST_CHECK_EXCEPTION(push_action(t, "nomem"_n, {}), wasm_execution_error,
                         fc_exception_message_starts_with("access violation"));
} FC_LOG_AND_RETHROW()

// Two non-empty spans that share a byte trap before mldsa_verify runs ("pointers not allowed to alias", Spring's
// check of every host function with span arguments); an empty span may sit anywhere. antelope-rust: the same.
BOOST_AUTO_TEST_CASE(parity_overlapping_spans) try {
   mldsa_tester t;
   t.activate();
   t.create_accounts({"rawcall"_n});
   t.produce_block();
   t.set_code("rawcall"_n, rawcall_wast);
   t.produce_block();
   const auto cases = load_corpus();
   const auto& c = find_case(cases, 44, "short message");
   BOOST_REQUIRE(c.ctx.empty());
   BOOST_REQUIRE_LT(c.msg.size(), 156u);
   const uint32_t m = c.msg.size(), s = c.sig.size(), p = c.pub.size();
   bytes payload(4096 - 100 + p, 0); // msg at 100, sig at 256, pub at 4096
   std::copy(c.msg.begin(), c.msg.end(), payload.begin());
   std::copy(c.sig.begin(), c.sig.end(), payload.begin() + (256 - 100));
   std::copy(c.pub.begin(), c.pub.end(), payload.begin() + (4096 - 100));
   auto call = [&](int32_t expected, const span_args& a) { push_action(t, "rawcall"_n, rawcall(expected, a, payload)); };

   call(0, {100, m, 0, 0, 256, s, 4096, p});        // separate spans: the signature verifies
   call(0, {100, m, 100, 0, 256, s, 4096, p});      // an empty context on the first byte of the message
   call(-1, {100, m, 100 + m, 2, 256, s, 4096, p}); // a context right after the message: no overlap, wrong context
   t.produce_block();

   auto alias = fc_exception_message_is("pointers not allowed to alias");
   const std::vector<std::pair<const char*, span_args>> overlapping = {
      {"context inside the message", {100, m, 100, 2, 256, s, 4096, p}},
      {"context inside the public key", {100, m, 4096, 2, 256, s, 4096, p}},
      {"public key starts on the signature's last byte", {100, m, 0, 0, 256, s, 256 + s - 1, p}},
      {"message and signature are the same span", {256, s, 0, 0, 256, s, 4096, p}},
   };
   for (const auto& [label, a] : overlapping)
      BOOST_TEST_CONTEXT(label) { BOOST_CHECK_EXCEPTION(call(-1, a), wasm_exception, alias); }
   t.produce_block();
} FC_LOG_AND_RETHROW()

// antelope-rust's "key_hint-prefixed" signatures: 32 zero bytes before a valid signature. A wrong size: -1, no trap.
BOOST_AUTO_TEST_CASE(parity_prefixed_signature) try {
   mldsa_tester t;
   t.activate();
   const auto cases = load_corpus();
   for (uint32_t level : {44u, 65u, 87u}) {
      const auto& c = find_case(cases, level, "short message");
      bytes hinted(32, 0);
      hinted.insert(hinted.end(), c.sig.begin(), c.sig.end());
      BOOST_TEST_CONTEXT("ML-DSA-" << level) { t.call(verify_call(-1, c.ctx, hinted, c.pub, c.msg)); }
   }
   t.produce_block();
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_SUITE_END()
