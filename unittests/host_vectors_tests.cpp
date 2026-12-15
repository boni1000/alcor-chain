// alcor-chain: the host-function test vectors shared with antelope-rust (drafts 1 and 2 of the format).
//
// The files in unittests/test-data/host-vectors are copied, unchanged, from eosrio/antelope-rust commit
// f440a21792cd20f4b56777bd5e3e7fc931f05387, crates/core/antelope-chain/tests/fixtures/host-vectors (MIT, LICENSE in
// that folder). Their README.md there describes the format. This runner follows its rules:
//  1. a file whose schema_version it does not know is refused;
//  2. it runs on the runtime the test is started with (--eos-vm, --eos-vm-jit, --eos-vm-oc) and checks that this is
//     the runtime the chain uses, with no OC tier-up. In tests eos-vm-oc compiles every contract before it runs it
//     and fails if it cannot (eosvmoc_instantiated_module::apply), so a run cannot fall back to another runtime;
//  3. every case is a real contract call on the chain; validating_tester replays every block on a second node;
//  4. an unknown field, blob or source name fails the load;
//  5. the files are pinned by sha256 below; nothing is downloaded.
//
// Each case gets its own contract: the arguments are i32.const values in the call, so the runner passes exactly the
// pointers and lengths the case gives. The whole linear memory reaches the contract through read_action_data: the
// case's bytes at the addresses the case (or the placement below) gives, zero in the parts of a span the case gives
// no bytes for, and 0xa5 everywhere else. The contract compares the result with the expected one; on a difference,
// or when a trap was expected, it reports what came back with eosio_assert_code (the result as an unsigned 32-bit
// number, or void_code). After an expected return it prints the whole memory, and the runner compares every byte:
// the output spans with the case's outputs, everything else with what was there before the call.
//
// Placed spans (the runner chooses the address) are run twice: packed upwards from address 1 (odd, unaligned,
// spans touching), and packed downwards so that the last one ends at the end of memory. The outcome must not
// depend on the choice.
//
// Calls run in a speculative (pending) block, so a case marked applies_to "speculative" holds here, and one marked
// "block_validation" is refused. A chain starts with PREACTIVATE_FEATURE only, plus the feature the file names:
// recover_key.json and assert_recover_key.json need a chain without WEBAUTHN_KEY.

#include <eosio/chain/genesis_intrinsics.hpp>
#include <eosio/chain/protocol_feature_manager.hpp>
#include <eosio/testing/tester.hpp>

#include <fc/crypto/hex.hpp>
#include <fc/crypto/sha256.hpp>
#include <fc/io/json.hpp>
#include <fc/variant_object.hpp>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>

#include <test-data.hpp>

using namespace eosio;
using namespace eosio::chain;
using namespace eosio::testing;

namespace {

using bytes = std::vector<char>;

// sha256 of each file as copied. A new copy of a file must be reviewed and its hash changed here.
const std::map<std::string, std::string> pinned_files = {
   {"alt_bn128_add.json",       "86da91506c203b7442dfd328283e74c12aded9111cb52a1432ef085abdf58882"},
   {"alt_bn128_mul.json",       "5b4f6368062995c8728d97086ce87e9df8cefe23a450dcc8fd931c38a13a5a19"},
   {"alt_bn128_pair.json",      "866e683ee1f3e57abd0904fc2d859739a9416db046316e0350d723f9ce2a4206"},
   {"assert_recover_key.json",  "4237d0c8152f40fac90f6de74466daac46383ccba60509591b7ee9988ac4f9ce"},
   {"assert_ripemd160.json",    "c44f3d9c3807454219e333c1cebaa4e31257c9d6bf4f210f73f00b022463476c"},
   {"assert_sha1.json",         "0f5a4ef1143a18287c9ce0655207dfaff5e124c316e47c64c3624f0559383596"},
   {"assert_sha256.json",       "38dc6a16568c9f10cc2542c303f9b408cc2788af7fbdc6922aea44a7460bf494"},
   {"assert_sha512.json",       "bbc9dfcc02bf543abc32361b3e419c76b806649dfad8fb1eb3e12ce18cce5856"},
   {"blake2_f.json",            "bdd4f4a88a0c8c4962699ec977f3a679b05a41aa486d7a2d235cc29704cf6b52"},
   {"bls_fp_exp.json",          "a51e1714c8ea963a91c5dcfe0adf72d8eb80ab375b3bb502868318f86c69f123"},
   {"bls_fp_mod.json",          "3717213e3afdfc9b97857a25bf43fa44fb6a2fcf015c5cd2958c51c1eba3d24f"},
   {"bls_fp_mul.json",          "82278e0bf646ef6c0ca8e8486c6c81462f8bcc7ecf92ace3a32d7b36f97bb4a1"},
   {"bls_g1_add.json",          "ea2d72e9d6065dcbbd6d37aa1b4a480839bfd48eff14ab55bbc8ae383985d8ff"},
   {"bls_g1_map.json",          "226d84742484e6210ce29e8b790b330ea94c5d68309af27b9585ec5adb940a79"},
   {"bls_g1_weighted_sum.json", "5a4faf07d7c86712b86f5756993ddc56526effe987ae5ee99117fd7f82ce7c45"},
   {"bls_g2_add.json",          "63de2d563c90c96139885fb8294bdfd32d5e12a09202135708b233e3fc6bdabf"},
   {"bls_g2_map.json",          "9238987934c78e5cfa5480b25714887c86771889e7117ee1ff02e373a1c46698"},
   {"bls_g2_weighted_sum.json", "b703c7b0b354d857c75776eff3f4b4fb77be4729c08e3748347a451185218462"},
   {"bls_pairing.json",         "abbd82b9068943eae918082bd94aac05cc830ec05a5e5b283fb4de16a6fe6f2b"},
   {"ed25519_verify.json",      "4cdd6d9b4f7e285ba705389eacda0f223a2258be9009cd53ff20d773f40e9400"},
   {"k1_recover.json",          "b6ba14596f050de75771202fac2f5e07efe0763e9fa778abc2722690924f9925"},
   {"mldsa_verify.json",        "a0923aebcd584a1d7a712967250ed61c61f884162dd9ed74914ee9acd7988beb"},
   {"mod_exp.json",             "2a301b7015b9ca85b8f03a0b591fede5a920718526b008429e695269fecab028"},
   {"recover_key.json",         "80f0dfd857cacca596fbf4e95428c67c4afbe90f8bb41f70a77cdbbc286b1cc6"},
   {"ripemd160.json",           "ee471b9240d62f6ce81e4fd0b093e5644fdc91e5ac5013e5df3f7e1acc60d3e1"},
   {"sha1.json",                "1d60ee7ebdbdeac9c9adc601d83cc79ab5f020050f6903847e60b7f48c3ec28b"},
   {"sha256.json",              "4598251733b3bda501227deab42e82431a514b0c71dcc6bcbb613db6f77de546"},
   {"sha3.json",                "626b037b9a62d40b67b050b19ed8a7ea8e5ed5882ed2af8cccbbd1d08ce75898"},
   {"sha512.json",              "7a7cb5509fcba7b172b76c6342cb37f363fcb4ce478c7c95a0c10108b4dd68c0"},
};

// This node's own table of the host functions the files describe.
struct host_function {
   size_t                                    i32_params;
   bool                                      returns_i32; // false: void
   std::optional<builtin_protocol_feature_t> feature;     // none: available from genesis
};
constexpr auto crypto_primitives = builtin_protocol_feature_t::crypto_primitives;
constexpr auto bls_primitives    = builtin_protocol_feature_t::bls_primitives;
const std::map<std::string, host_function> host_functions = {
   {"mldsa_verify",        {8, true, builtin_protocol_feature_t::mldsa_verify}},
   {"ed25519_verify",      {6, true, std::nullopt}},
   {"sha1",                {3, false, std::nullopt}},
   {"sha256",              {3, false, std::nullopt}},
   {"sha512",              {3, false, std::nullopt}},
   {"ripemd160",           {3, false, std::nullopt}},
   {"assert_sha1",         {3, false, std::nullopt}},
   {"assert_sha256",       {3, false, std::nullopt}},
   {"assert_sha512",       {3, false, std::nullopt}},
   {"assert_ripemd160",    {3, false, std::nullopt}},
   {"recover_key",         {5, true, std::nullopt}},
   {"assert_recover_key",  {5, false, std::nullopt}},
   {"sha3",                {5, false, crypto_primitives}},
   {"blake2_f",            {12, true, crypto_primitives}},
   {"mod_exp",             {8, true, crypto_primitives}},
   {"k1_recover",          {6, true, crypto_primitives}},
   {"alt_bn128_add",       {6, true, crypto_primitives}},
   {"alt_bn128_mul",       {6, true, crypto_primitives}},
   {"alt_bn128_pair",      {2, true, crypto_primitives}},
   {"bls_g1_add",          {6, true, bls_primitives}},
   {"bls_g2_add",          {6, true, bls_primitives}},
   {"bls_g1_weighted_sum", {7, true, bls_primitives}},
   {"bls_g2_weighted_sum", {7, true, bls_primitives}},
   {"bls_pairing",         {7, true, bls_primitives}},
   {"bls_g1_map",          {4, true, bls_primitives}},
   {"bls_g2_map",          {4, true, bls_primitives}},
   {"bls_fp_mod",          {4, true, bls_primitives}},
   {"bls_fp_mul",          {6, true, bls_primitives}},
   {"bls_fp_exp",          {6, true, bls_primitives}},
};

struct vector_file_error : std::runtime_error {
   using std::runtime_error::runtime_error;
};
void require(bool ok, const std::string& what) {
   if (!ok)
      throw vector_file_error(what);
}

// ---- loading a file ------------------------------------------------------------------------------------------

void check_keys(const fc::variant_object& o, const std::set<std::string>& allowed, const std::set<std::string>& required,
                const std::string& where) {
   for (const auto& e : o)
      require(allowed.count(e.key()), where + ": unknown field \"" + e.key() + "\"");
   for (const auto& r : required)
      require(o.contains(r.c_str()), where + ": missing field \"" + r + "\"");
}

const fc::variant_object& object_at(const fc::variant& v, const std::string& where) {
   require(v.is_object(), where + ": must be an object");
   return v.get_object();
}

const std::string& string_at(const fc::variant& v, const std::string& where) {
   require(v.is_string(), where + ": must be a string");
   return v.get_string();
}

int64_t integer_at(const fc::variant& v, const std::string& where) {
   require(v.is_int64() || v.is_uint64(), where + ": must be an integer");
   if (v.is_uint64())
      require(v.as_uint64() <= uint64_t(std::numeric_limits<int64_t>::max()), where + ": too large");
   return v.as_int64();
}

// an integer, or a decimal string (the format's i64 form)
int64_t number_at(const fc::variant& v, const std::string& where) {
   if (!v.is_string())
      return integer_at(v, where);
   const auto& s = v.get_string();
   require(!s.empty() && std::all_of(s.begin() + (s[0] == '-'), s.end(), [](char c) { return c >= '0' && c <= '9'; }) &&
           s != "-", where + ": not a decimal integer");
   return std::stoll(s);
}

bytes hex_at(const fc::variant& v, const std::string& where) {
   const auto& h = string_at(v, where);
   require(h.size() % 2 == 0 && std::all_of(h.begin(), h.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }),
           where + ": not lowercase hex of even length");
   bytes b(h.size() / 2);
   if (!b.empty())
      fc::from_hex(h, b.data(), b.size());
   return b;
}

bytes bytes_at(const fc::variant& v, const std::map<std::string, bytes>& blobs, const std::string& where) {
   const auto& o = object_at(v, where);
   require(o.size() == 1, where + ": a byte string has exactly one of hex, blob, repeat, concat");
   if (o.contains("hex"))
      return hex_at(o["hex"], where + ".hex");
   if (o.contains("blob")) {
      const auto& name = string_at(o["blob"], where + ".blob");
      const auto it = blobs.find(name);
      require(it != blobs.end(), where + ": unknown blob \"" + name + "\"");
      return it->second;
   }
   if (o.contains("repeat")) {
      const auto& r = object_at(o["repeat"], where + ".repeat");
      check_keys(r, {"byte", "count"}, {"byte", "count"}, where + ".repeat");
      const auto b = hex_at(r["byte"], where + ".repeat.byte");
      require(b.size() == 1, where + ".repeat.byte: must be one byte");
      const auto count = integer_at(r["count"], where + ".repeat.count");
      require(count >= 0 && count <= 64 * 1024 * 1024, where + ".repeat.count: out of range");
      return bytes(count, b[0]);
   }
   if (o.contains("concat")) {
      require(o["concat"].is_array(), where + ".concat: must be an array");
      const auto& parts = o["concat"].get_array();
      require(parts.size() >= 2, where + ".concat: needs at least two parts");
      bytes out;
      for (size_t i = 0; i < parts.size(); ++i) {
         const auto p = bytes_at(parts[i], blobs, where + ".concat[" + std::to_string(i) + "]");
         out.insert(out.end(), p.begin(), p.end());
      }
      return out;
   }
   throw vector_file_error(where + ": unknown byte string form \"" + o.begin()->key() + "\"");
}

struct memory_spec {
   bool     none  = false;
   uint32_t pages = 0;
   uint64_t size() const { return uint64_t(pages) * 65536; }
};

memory_spec memory_at(const fc::variant& v, const std::string& where) {
   if (v.is_string()) {
      require(v.get_string() == "none", where + ": the only string form is \"none\"");
      return {true, 0};
   }
   const auto& o = object_at(v, where);
   check_keys(o, {"pages"}, {"pages"}, where);
   const auto pages = integer_at(o["pages"], where + ".pages");
   require(pages >= 1 && pages <= 528, where + ".pages: must be 1 to 528");
   return {false, uint32_t(pages)};
}

struct arg_spec {
   std::string             name, kind; // kind: span, out_span, i32, i64
   std::optional<uint32_t> fixed;      // a span of this many bytes, passed as a pointer only
   bool is_span() const { return kind == "span" || kind == "out_span"; }
};

struct arg_input {
   // span
   std::optional<uint32_t> ptr, len;
   std::optional<bytes>    data;
   // scalar
   int64_t value = 0;
};

struct expect_spec {
   std::optional<int64_t>  ret;     // none on a void return or a trap
   std::string             trap;    // access_violation, aliasing, other; empty: the call returns
   std::string             note;    // why a trap of kind other is expected
   std::map<size_t, bytes> outputs; // by argument: the whole output span after the call
   bool returns() const { return trap.empty(); }
};

struct vector_case {
   std::string            id, source, source_kind;
   memory_spec            memory;
   std::vector<arg_input> inputs; // in argument order
   expect_spec            expect;
};

struct vector_file {
   std::string                        function, module;
   int64_t                            schema_version = 0;
   std::vector<std::string>           params;
   bool                               is_void = false;
   std::string                        activation_kind, feature_name, feature_digest, before;
   std::vector<arg_spec>              args;
   std::map<std::string, std::string> source_kinds;
   std::vector<vector_case>           cases;
};

const std::set<std::string> source_kind_names = {"standard", "oracle", "rule", "observed"};

vector_file load(const fc::variant& root) {
   const auto& top = object_at(root, "file");
   check_keys(top, {"$schema", "schema_version", "function", "module", "signature", "activation", "args", "memory",
                    "limits", "blobs", "sources", "cases"},
              {"schema_version", "function", "signature", "activation", "args", "memory", "sources", "cases"}, "file");
   vector_file f;
   f.schema_version = integer_at(top["schema_version"], "schema_version");
   require(f.schema_version == 1 || f.schema_version == 2, "schema_version: this runner knows versions 1 and 2 only");
   const bool v2 = f.schema_version == 2;
   f.function = string_at(top["function"], "function");
   f.module   = top.contains("module") ? string_at(top["module"], "module") : "env";

   const auto& sig = object_at(top["signature"], "signature");
   check_keys(sig, {"params", "result"}, {"params", "result"}, "signature");
   require(sig["params"].is_array(), "signature.params: must be an array");
   for (const auto& p : sig["params"].get_array()) {
      f.params.push_back(string_at(p, "signature.params[]"));
      require(f.params.back() == "i32" || f.params.back() == "i64", "signature.params: i32 or i64 only");
   }
   f.is_void = sig["result"].is_null();
   require(!f.is_void || v2, "signature.result: null needs schema_version 2");
   if (!f.is_void)
      require(string_at(sig["result"], "signature.result") == "i32", "signature.result: this runner handles i32 and void only");

   const auto& act = object_at(top["activation"], "activation");
   f.activation_kind = string_at(act["kind"], "activation.kind");
   if (f.activation_kind == "protocol_feature") {
      check_keys(act, {"kind", "feature_name", "feature_digest", "before"}, {"kind", "feature_digest", "before"}, "activation");
      if (act.contains("feature_name"))
         f.feature_name = string_at(act["feature_name"], "activation.feature_name");
      f.feature_digest = string_at(act["feature_digest"], "activation.feature_digest");
      f.before         = string_at(act["before"], "activation.before");
      require(f.before == "setcode_rejected", "activation.before: unknown value \"" + f.before + "\"");
   } else {
      require(f.activation_kind == "genesis", "activation.kind: unknown value \"" + f.activation_kind + "\"");
      check_keys(act, {"kind", "note"}, {"kind"}, "activation");
   }

   require(top["args"].is_array() && top["args"].get_array().size() >= 1, "args: must be a non-empty array");
   size_t wasm_params = 0;
   std::set<std::string> arg_names;
   for (const auto& a : top["args"].get_array()) {
      const auto& o = object_at(a, "args[]");
      check_keys(o, {"name", "kind", "note", "fixed_bytes"}, {"name", "kind"}, "args[]");
      arg_spec s{string_at(o["name"], "args[].name"), string_at(o["kind"], "args[].kind"), std::nullopt};
      require(arg_names.insert(s.name).second, "args: \"" + s.name + "\" twice");
      require(s.kind == "span" || s.kind == "out_span" || s.kind == "i32" || s.kind == "i64",
              "args." + s.name + ": unknown kind \"" + s.kind + "\"");
      if (o.contains("fixed_bytes")) {
         const auto n = integer_at(o["fixed_bytes"], "args." + s.name + ".fixed_bytes");
         require(v2 && s.is_span() && n >= 1 && n <= int64_t(0xffffffff),
                 "args." + s.name + ": fixed_bytes needs schema_version 2, a span and a positive width");
         s.fixed = uint32_t(n);
      }
      wasm_params += s.is_span() && !s.fixed ? 2 : 1;
      f.args.push_back(s);
   }
   require(wasm_params == f.params.size(), "args: do not match signature.params");
   {
      size_t i = 0;
      for (const auto& a : f.args) {
         if (a.is_span()) {
            const size_t n = a.fixed ? 1 : 2;
            require(std::all_of(f.params.begin() + i, f.params.begin() + i + n, [](const auto& p) { return p == "i32"; }),
                    "args." + a.name + ": a span takes i32 params");
            i += n;
         } else {
            require(f.params[i] == a.kind, "args." + a.name + ": does not match its param type");
            i += 1;
         }
      }
   }

   const auto default_memory = memory_at(top["memory"], "memory");

   if (top.contains("limits"))
      object_at(top["limits"], "limits"); // informative, not read

   std::map<std::string, bytes> blobs;
   if (top.contains("blobs"))
      for (const auto& b : object_at(top["blobs"], "blobs"))
         blobs[b.key()] = hex_at(b.value(), "blobs." + b.key());

   for (const auto& s : object_at(top["sources"], "sources")) {
      const auto& o = object_at(s.value(), "sources." + s.key());
      check_keys(o, {"kind", "ref"}, {"kind", "ref"}, "sources." + s.key());
      const auto& kind = string_at(o["kind"], "sources." + s.key() + ".kind");
      require(source_kind_names.count(kind), "sources." + s.key() + ".kind: unknown value \"" + kind + "\"");
      require(!string_at(o["ref"], "sources." + s.key() + ".ref").empty(), "sources." + s.key() + ".ref: empty");
      f.source_kinds[s.key()] = kind;
   }
   require(!f.source_kinds.empty(), "sources: empty");

   require(top["cases"].is_array() && !top["cases"].get_array().empty(), "cases: must be a non-empty array");
   std::set<std::string> ids;
   for (const auto& cv : top["cases"].get_array()) {
      const auto& c = object_at(cv, "cases[]");
      check_keys(c, {"id", "description", "tags", "applies_to", "memory", "inputs", "expect", "source"}, {"id", "inputs", "expect", "source"}, "cases[]");
      vector_case vc;
      vc.id = string_at(c["id"], "cases[].id");
      const std::string where = "case " + vc.id;
      require(!vc.id.empty() && ids.insert(vc.id).second, where + ": empty or repeated id");
      if (c.contains("description"))
         string_at(c["description"], where + ".description");
      if (c.contains("tags")) {
         require(c["tags"].is_array(), where + ".tags: must be an array");
         std::set<std::string> tags;
         for (const auto& t : c["tags"].get_array())
            require(tags.insert(string_at(t, where + ".tags[]")).second, where + ".tags: repeated tag");
      }
      if (c.contains("applies_to")) {
         require(v2, where + ".applies_to: needs schema_version 2");
         require(string_at(c["applies_to"], where + ".applies_to") == "speculative",
                 where + ".applies_to: this runner makes its calls in a speculative block only");
      }
      vc.source = string_at(c["source"], where + ".source");
      const auto sk = f.source_kinds.find(vc.source);
      require(sk != f.source_kinds.end(), where + ": unknown source \"" + vc.source + "\"");
      vc.source_kind = sk->second;
      vc.memory = c.contains("memory") ? memory_at(c["memory"], where + ".memory") : default_memory;

      const auto& in = object_at(c["inputs"], where + ".inputs");
      for (const auto& e : in)
         require(arg_names.count(e.key()), where + ".inputs: \"" + e.key() + "\" is not an argument of the function");
      for (const auto& a : f.args) {
         require(in.contains(a.name.c_str()), where + ".inputs: argument \"" + a.name + "\" missing");
         const std::string w = where + ".inputs." + a.name;
         const auto& o = object_at(in[a.name], w);
         arg_input ai;
         if (a.is_span()) {
            check_keys(o, {"data", "ptr", "len"}, {}, w);
            require(!a.fixed || !o.contains("len"), w + ": a span of fixed width takes no len");
            require(o.contains("data") || (o.contains("ptr") && (a.fixed || o.contains("len"))), w + ": needs data, or ptr and len");
            require(!o.contains("len") || o.contains("ptr"), w + ": len without ptr");
            auto u32 = [&](const char* k) {
               const auto v = integer_at(o[k], w + "." + k);
               require(v >= 0 && v <= int64_t(0xffffffff), w + "." + k + ": not a u32");
               return uint32_t(v);
            };
            if (o.contains("ptr"))
               ai.ptr = u32("ptr");
            if (o.contains("len"))
               ai.len = u32("len");
            if (o.contains("data"))
               ai.data = bytes_at(o["data"], blobs, w + ".data");
            require(!a.fixed || !ai.data || ai.data->size() == *a.fixed, w + ".data: not as wide as the span");
            if (a.fixed)
               ai.len = *a.fixed;
            else if (!ai.len)
               ai.len = uint32_t(ai.data->size());
         } else {
            check_keys(o, {"value"}, {"value"}, w);
            ai.value = number_at(o["value"], w + ".value");
            if (a.kind == "i32")
               require(ai.value >= std::numeric_limits<int32_t>::min() && ai.value <= int64_t(0xffffffff), w + ".value: not an i32");
         }
         vc.inputs.push_back(std::move(ai));
      }

      const auto& ex = object_at(c["expect"], where + ".expect");
      if (ex.contains("return")) {
         check_keys(ex, {"return", "outputs"}, {"return"}, where + ".expect");
         require(ex["return"].is_null() == f.is_void, where + ".expect.return: does not match signature.result");
         if (!f.is_void) {
            vc.expect.ret = number_at(ex["return"], where + ".expect.return");
            require(*vc.expect.ret >= std::numeric_limits<int32_t>::min() && *vc.expect.ret <= std::numeric_limits<int32_t>::max(),
                    where + ".expect.return: not an i32");
         }
         static const fc::variant_object no_outputs;
         const auto& outs = ex.contains("outputs") ? object_at(ex["outputs"], where + ".expect.outputs") : no_outputs;
         for (size_t i = 0; i < f.args.size(); ++i) {
            if (f.args[i].kind != "out_span")
               continue;
            const std::string w = where + ".expect.outputs." + f.args[i].name;
            require(outs.contains(f.args[i].name.c_str()), w + ": missing");
            auto b = hex_at(outs[f.args[i].name], w);
            require(b.size() == *vc.inputs[i].len, w + ": must cover the whole span");
            vc.expect.outputs[i] = std::move(b);
         }
         require(outs.size() == vc.expect.outputs.size(), where + ".expect.outputs: names something that is not an out_span");
      } else {
         check_keys(ex, {"trap", "note"}, {"trap"}, where + ".expect");
         vc.expect.trap = string_at(ex["trap"], where + ".expect.trap");
         require(vc.expect.trap == "access_violation" || vc.expect.trap == "aliasing" || vc.expect.trap == "other",
                 where + ".expect.trap: unknown kind \"" + vc.expect.trap + "\"");
         if (vc.expect.trap == "other")
            require(ex.contains("note"), where + ".expect: a trap of kind other needs a note");
         if (ex.contains("note"))
            vc.expect.note = string_at(ex["note"], where + ".expect.note");
      }
      f.cases.push_back(std::move(vc));
   }
   return f;
}

std::string read_file(const std::string& path) {
   std::ifstream in(path, std::ios::binary);
   BOOST_REQUIRE_MESSAGE(in, "cannot read " << path);
   std::stringstream ss;
   ss << in.rdbuf();
   return ss.str();
}

const std::string vectors_dir = std::string(UNITTEST_TEST_DATA_DIR) + "/host-vectors/";

fc::variant read_pinned(const std::string& file_name) {
   const auto content = read_file(vectors_dir + file_name);
   const auto pin     = pinned_files.find(file_name);
   BOOST_REQUIRE_MESSAGE(pin != pinned_files.end(), file_name << " is not pinned");
   BOOST_REQUIRE_EQUAL(fc::sha256::hash(content.data(), content.size()).str(), pin->second);
   return fc::json::from_string(content);
}

// ---- one call ------------------------------------------------------------------------------------------------

struct call_plan {
   std::string          layout; // explicit, low, high
   std::vector<int64_t> params; // wasm params in order
   memory_spec          memory;
   bytes                before; // the whole memory, written by read_action_data
   bytes                after;  // the whole memory after an expected return
};

struct range {
   uint64_t start, end;
};

// whether a span [at, at + n) would touch a non-empty range; an empty span may not sit strictly inside one
bool conflicts(uint64_t at, uint64_t n, const std::vector<range>& used, uint64_t& skip_to_end, uint64_t& skip_to_start) {
   for (const auto& r : used) {
      if (r.end <= r.start)
         continue;
      const bool hit = n > 0 ? (at < r.end && r.start < at + n) : (r.start < at && at < r.end);
      if (hit) {
         skip_to_end   = r.end;
         skip_to_start = r.start;
         return true;
      }
   }
   return false;
}

call_plan plan(const vector_file& f, const vector_case& c, const std::string& layout) {
   call_plan p;
   p.layout = layout;
   p.memory = c.memory;
   const uint64_t size = c.memory.size();

   std::vector<range> used;
   std::vector<size_t> placed;
   for (size_t i = 0; i < f.args.size(); ++i) {
      if (!f.args[i].is_span())
         continue;
      const auto& in = c.inputs[i];
      if (in.ptr) {
         const uint64_t n = std::max<uint64_t>(*in.len, in.data ? in.data->size() : 0);
         used.push_back({*in.ptr, *in.ptr + n});
      } else {
         placed.push_back(i);
      }
   }
   std::map<size_t, uint32_t> at;
   if (!placed.empty()) {
      require(!c.memory.none, "case " + c.id + ": a placed span needs memory");
      if (layout == "low") {
         uint64_t cursor = 1;
         for (size_t i : placed) {
            const uint64_t n = c.inputs[i].data->size();
            uint64_t e = 0, s = 0;
            while (conflicts(cursor, n, used, e, s))
               cursor = e;
            require(cursor + n <= size, "case " + c.id + ": the placed spans do not fit");
            at[i] = uint32_t(cursor);
            used.push_back({cursor, cursor + n});
            cursor += n;
         }
      } else {
         uint64_t cursor = size;
         for (auto it = placed.rbegin(); it != placed.rend(); ++it) {
            const uint64_t n = c.inputs[*it].data->size();
            require(cursor >= n, "case " + c.id + ": the placed spans do not fit");
            uint64_t e = 0, s = 0;
            while (conflicts(cursor - n, n, used, e, s)) {
               cursor = s;
               require(cursor >= n, "case " + c.id + ": the placed spans do not fit");
            }
            at[*it] = uint32_t(cursor - n);
            used.push_back({cursor - n, cursor});
            cursor -= n;
         }
      }
   }

   // memory: 0xa5 outside the spans, zero inside them, then explicit data in argument order (a later span's bytes
   // win where two overlap), then placed data
   bytes mem(size, char(0xa5));
   for (const auto& r : used)
      std::fill(mem.begin() + std::min(r.start, size), mem.begin() + std::min(r.end, size), 0);
   auto write = [&](uint64_t addr, const bytes& d) {
      if (addr + d.size() <= size) // written only if it fits inside memory
         std::copy(d.begin(), d.end(), mem.begin() + addr);
   };
   for (size_t i = 0; i < f.args.size(); ++i)
      if (f.args[i].is_span() && c.inputs[i].ptr && c.inputs[i].data)
         write(*c.inputs[i].ptr, *c.inputs[i].data);
   for (const auto& [i, a] : at)
      write(a, *c.inputs[i].data);
   p.before = mem;

   for (size_t i = 0; i < f.args.size(); ++i) {
      const auto& in = c.inputs[i];
      if (f.args[i].is_span()) {
         const uint32_t ptr = in.ptr ? *in.ptr : at.at(i);
         p.params.push_back(ptr);
         if (!f.args[i].fixed)
            p.params.push_back(*in.len);
         if (const auto out = c.expect.outputs.find(i); out != c.expect.outputs.end()) {
            require(uint64_t(ptr) + out->second.size() <= size, "case " + c.id + ": an output span is outside memory");
            write(ptr, out->second);
         }
      } else {
         p.params.push_back(in.value);
      }
   }
   p.after = std::move(mem);
   return p;
}

// what the contract reports when a void function returned although a trap was expected
constexpr uint64_t void_code = uint64_t(1) << 32;

std::string wast_for(const vector_file& f, const call_plan& p, const expect_spec& expected) {
   std::ostringstream w;
   w << "(module\n"
     << " (import \"env\" \"read_action_data\" (func $read_action_data (param i32 i32) (result i32)))\n"
     << " (import \"env\" \"eosio_assert_code\" (func $eosio_assert_code (param i32 i64)))\n"
     << " (import \"env\" \"printhex\" (func $printhex (param i32 i32)))\n"
     << " (import \"" << f.module << "\" \"" << f.function << "\" (func $f (param";
   for (const auto& t : f.params)
      w << " " << t;
   w << ")" << (f.is_void ? "" : " (result i32)") << "))\n";
   if (!p.memory.none)
      w << " (memory $0 " << p.memory.pages << ")\n";
   w << " (export \"apply\" (func $apply))\n"
     << " (func $apply (param $receiver i64) (param $account i64) (param $action i64)\n"
     << "  (local $r i32)\n";
   if (!p.memory.none)
      w << "  (drop (call $read_action_data (i32.const 0) (i32.const " << p.memory.size() << ")))\n";
   w << (f.is_void ? "  (call $f" : "  (set_local $r (call $f");
   for (size_t i = 0; i < f.params.size(); ++i) {
      if (f.params[i] == "i32")
         w << " (i32.const " << int32_t(uint32_t(p.params[i])) << ")";
      else
         w << " (i64.const " << p.params[i] << ")";
   }
   w << (f.is_void ? ")\n" : "))\n");
   if (expected.ret)
      w << "  (block $ok\n"
        << "   (br_if $ok (i32.eq (get_local $r) (i32.const " << int32_t(*expected.ret) << ")))\n"
        << "   (call $eosio_assert_code (i32.const 0) (i64.extend_u/i32 (get_local $r))))\n";
   else if (!expected.returns() && f.is_void)
      w << "  (call $eosio_assert_code (i32.const 0) (i64.const " << void_code << "))\n";
   else if (!expected.returns()) // a trap was expected: any return is reported
      w << "  (call $eosio_assert_code (i32.const 0) (i64.extend_u/i32 (get_local $r)))\n";
   if (expected.returns() && !p.memory.none)
      w << "  (call $printhex (i32.const 0) (i32.const " << p.memory.size() << "))\n";
   w << " )\n)\n";
   return w.str();
}

struct outcome {
   bool                   returned = false;
   std::optional<int64_t> ret;           // none on a void return
   std::string            trap, message;
   std::string            memory;        // where memory is not as expected after the call; empty: nowhere
};

std::string describe_return(const std::optional<int64_t>& ret) {
   return ret ? "return " + std::to_string(*ret) : "return (void)";
}

std::string describe(const outcome& o) {
   if (o.returned)
      return describe_return(o.ret) + (o.memory.empty() ? "" : ", but memory differs: " + o.memory);
   return "trap " + o.trap + " (\"" + o.message + "\")";
}

std::string describe(const expect_spec& e) {
   if (e.returns())
      return describe_return(e.ret) + (e.outputs.empty() ? "" : " with output");
   return "trap " + e.trap + (e.note.empty() ? "" : " [" + e.note + "]");
}

// empty when the printed memory is the expected one
std::string memory_difference(const std::string& printed_hex, const bytes& expected) {
   if (printed_hex.size() != expected.size() * 2)
      return "printed " + std::to_string(printed_hex.size() / 2) + " bytes of " + std::to_string(expected.size());
   const auto expected_hex = fc::to_hex(expected.data(), expected.size());
   size_t count = 0, first = 0;
   for (size_t i = expected.size(); i-- > 0;)
      if (printed_hex.compare(2 * i, 2, expected_hex, 2 * i, 2) != 0) {
         ++count;
         first = i;
      }
   if (count == 0)
      return "";
   return std::to_string(count) + " bytes, the first at " + std::to_string(first) + " (0x" + printed_hex.substr(2 * first, 2) +
          ", expected 0x" + expected_hex.substr(2 * first, 2) + ")";
}

outcome run_call(validating_tester& t, name account, const call_plan& p, const expect_spec& expected) {
   try {
      BOOST_REQUIRE(t.control->is_speculative_block());
      signed_transaction trx;
      trx.actions.emplace_back(vector<permission_level>{{account, config::active_name}}, account, "call"_n, p.before);
      t.set_transaction_headers(trx);
      trx.sign(t.get_private_key(account, "active"), t.get_chain_id());
      const auto trace = t.push_transaction(trx);
      BOOST_REQUIRE(expected.returns()); // when a trap is expected the contract always asserts
      outcome o;
      o.returned = true;
      o.ret      = expected.ret;
      o.memory   = memory_difference(trace->action_traces.at(0).console, p.after);
      return o;
   } catch (const fc::exception& e) {
      const auto msg = e.top_message();
      const std::string code_prefix = "assertion failure with error code: ";
      outcome o;
      if (e.code() == eosio_assert_code_exception::code_value && msg.rfind(code_prefix, 0) == 0) {
         // the contract's report: the result as an unsigned 32-bit number, or void_code
         const auto code = std::stoull(msg.substr(code_prefix.size()));
         o.returned = true;
         if (code != void_code)
            o.ret = int64_t(int32_t(uint32_t(code)));
         return o;
      }
      // the chain refused the transaction, or a limit of the test chain ended the call: not an outcome of the function
      const auto family = e.code() / 10000;
      BOOST_REQUIRE_MESSAGE(family != transaction_exception::code_value / 10000 && family != resource_exhausted_exception::code_value / 10000,
                            "the call did not run to its end: " << e.name() << ": " << msg);
      o.message = std::string(e.name()) + ": " + msg;
      o.trap = msg.rfind("access violation", 0) == 0 ? "access_violation" : msg == "pointers not allowed to alias" ? "aliasing" : "other";
      return o;
   }
}

bool matches(const expect_spec& e, const outcome& o) {
   return e.returns() ? (o.returned && o.ret == e.ret && o.memory.empty()) : (!o.returned && o.trap == e.trap);
}

std::string runtime_name(wasm_interface::vm_type v) {
   switch (v) {
      case wasm_interface::vm_type::eos_vm:     return "eos-vm";
      case wasm_interface::vm_type::eos_vm_jit: return "eos-vm-jit";
      case wasm_interface::vm_type::eos_vm_oc:  return "eos-vm-oc";
   }
   return "unknown";
}

// Rule 2: the runtime asked for on the command line is the one the chain runs, with no OC tier-up.
std::string checked_runtime(const validating_tester& t) {
   const auto& cfg = t.get_config();
   BOOST_REQUIRE(cfg.eosvmoc_tierup == wasm_interface::vm_oc_enable::oc_none);
   const auto name = runtime_name(cfg.wasm_runtime);
   for (const char* flag : {"--eos-vm", "--eos-vm-jit", "--eos-vm-oc"})
      if (base_tester::arguments_contains(flag))
         BOOST_REQUIRE_EQUAL(std::string(flag + 2), name);
   return name;
}

const name account = "hostvec"_n;

// Checks the file's description of the function against this node, and readies a chain on which it can be called.
void prepare_chain(validating_tester& t, const vector_file& f) {
   const auto fn = host_functions.find(f.function);
   BOOST_REQUIRE_MESSAGE(fn != host_functions.end(), "no host function " << f.function << " in this node's table");
   BOOST_REQUIRE_EQUAL(f.module, "env");
   BOOST_REQUIRE(f.params == std::vector<std::string>(fn->second.i32_params, "i32"));
   BOOST_REQUIRE_EQUAL(!f.is_void, fn->second.returns_i32);

   t.create_accounts({account});
   t.produce_block();
   BOOST_REQUIRE(!t.control->is_builtin_activated(builtin_protocol_feature_t::webauthn_key));

   if (f.activation_kind == "protocol_feature") {
      BOOST_REQUIRE_MESSAGE(fn->second.feature, f.function << " is from genesis on this node, the file says protocol feature");
      const auto digest = t.control->get_protocol_feature_manager().get_builtin_digest(*fn->second.feature);
      BOOST_REQUIRE(digest);
      BOOST_REQUIRE_EQUAL(f.feature_digest, digest->str());
      if (!f.feature_name.empty())
         BOOST_REQUIRE_EQUAL(f.feature_name, std::string(builtin_protocol_feature_codename(*fn->second.feature)));
      // before activation: a contract importing the function cannot be set
      BOOST_REQUIRE(!t.control->is_builtin_activated(*fn->second.feature));
      const auto& c = f.cases.front();
      BOOST_CHECK_EXCEPTION(t.set_code(account, wast_for(f, plan(f, c, "low"), c.expect).c_str()), wasm_exception,
                            fc_exception_message_is(f.module + "." + f.function + " unresolveable"));
      t.preactivate_builtin_protocol_features({*fn->second.feature});
      t.produce_block();
      BOOST_REQUIRE(t.control->is_builtin_activated(*fn->second.feature));
   } else {
      BOOST_REQUIRE_MESSAGE(!fn->second.feature, f.function << " needs a protocol feature on this node, the file says genesis");
      BOOST_REQUIRE(std::any_of(genesis_intrinsics.begin(), genesis_intrinsics.end(),
                                [&](const char* n) { return f.function == n; }));
   }
}

void run_file(const std::string& file_name) {
   const auto f = load(read_pinned(file_name));
   BOOST_REQUIRE_EQUAL(file_name, f.function + ".json");

   validating_tester t({}, nullptr, setup_policy::preactivate_feature_and_new_bios);
   const auto runtime = checked_runtime(t);
   prepare_chain(t, f);

   std::map<std::string, std::pair<size_t, size_t>> by_source_kind; // calls passed, calls run
   size_t cases_passed = 0, calls = 0;
   std::string current_wast;
   for (const auto& c : f.cases) {
      bool has_placed = false;
      for (size_t i = 0; i < f.args.size(); ++i)
         has_placed |= f.args[i].is_span() && !c.inputs[i].ptr;
      std::vector<std::string> layouts = has_placed ? std::vector<std::string>{"low", "high"} : std::vector<std::string>{"explicit"};
      bool case_ok = true;
      for (const auto& layout : layouts) {
         BOOST_TEST_CONTEXT(runtime << " / " << f.function << " / " << c.id << " / " << layout) {
            const auto p = plan(f, c, layout);
            const auto wast = wast_for(f, p, c.expect);
            if (wast != current_wast) {
               t.set_code(account, wast.c_str());
               current_wast = wast;
            }
            // every call in a block of its own: the two layouts of a case send the same action data, and a
            // contract may be set again later, so the same transaction must not repeat within a block
            t.produce_block();
            const auto o  = run_call(t, account, p, c.expect);
            const bool ok = matches(c.expect, o);
            BOOST_TEST_MESSAGE("case " << runtime << " " << f.function << " " << c.id << " [" << layout << ", " << c.source_kind
                               << "]: expected " << describe(c.expect) << ", got " << describe(o) << (ok ? "" : "  <-- DIFFERENT"));
            BOOST_CHECK_MESSAGE(ok, "expected " << describe(c.expect) << ", got " << describe(o));
            auto& k = by_source_kind[c.source_kind];
            k.first += ok;
            ++k.second;
            case_ok &= ok;
            ++calls;
         }
      }
      cases_passed += case_ok;
   }
   t.produce_block();
   std::ostringstream summary;
   for (const auto& [kind, n] : by_source_kind)
      summary << " " << kind << " " << n.first << "/" << n.second;
   BOOST_TEST_MESSAGE("summary " << runtime << " " << file_name << ": " << cases_passed << " of " << f.cases.size()
                      << " cases as expected, " << calls << " calls; calls by source kind:" << summary.str());
   BOOST_CHECK_EQUAL(cases_passed, f.cases.size());
}

// a changed copy of a loaded file, for the loader tests
fc::variant with_case_change(const fc::variant& root, size_t index, const std::function<void(fc::mutable_variant_object&)>& change) {
   fc::mutable_variant_object top(root.get_object());
   auto cases = top["cases"].get_array();
   fc::mutable_variant_object c(cases.at(index).get_object());
   change(c);
   cases[index] = fc::variant(c);
   top["cases"] = fc::variant(cases);
   return fc::variant(top);
}

bool refused(const fc::variant& v) {
   try {
      load(v);
   } catch (const vector_file_error& e) {
      BOOST_TEST_MESSAGE("refused: " << e.what());
      return true;
   } catch (const fc::exception& e) {
      BOOST_TEST_MESSAGE("refused: " << e.top_message());
      return true;
   }
   return false;
}

} // namespace

BOOST_AUTO_TEST_SUITE(host_vectors_tests)

#define HOST_VECTOR_FILE(FUNCTION)                  \
   BOOST_AUTO_TEST_CASE(FUNCTION##_file) try {      \
      run_file(#FUNCTION ".json");                  \
   } FC_LOG_AND_RETHROW()

HOST_VECTOR_FILE(mldsa_verify)
HOST_VECTOR_FILE(ed25519_verify)
HOST_VECTOR_FILE(sha1)
HOST_VECTOR_FILE(sha256)
HOST_VECTOR_FILE(sha512)
HOST_VECTOR_FILE(ripemd160)
HOST_VECTOR_FILE(assert_sha1)
HOST_VECTOR_FILE(assert_sha256)
HOST_VECTOR_FILE(assert_sha512)
HOST_VECTOR_FILE(assert_ripemd160)
HOST_VECTOR_FILE(recover_key)
HOST_VECTOR_FILE(assert_recover_key)
HOST_VECTOR_FILE(sha3)
HOST_VECTOR_FILE(blake2_f)
HOST_VECTOR_FILE(mod_exp)
HOST_VECTOR_FILE(k1_recover)
HOST_VECTOR_FILE(alt_bn128_add)
HOST_VECTOR_FILE(alt_bn128_mul)
HOST_VECTOR_FILE(alt_bn128_pair)
HOST_VECTOR_FILE(bls_g1_add)
HOST_VECTOR_FILE(bls_g2_add)
HOST_VECTOR_FILE(bls_g1_weighted_sum)
HOST_VECTOR_FILE(bls_g2_weighted_sum)
HOST_VECTOR_FILE(bls_pairing)
HOST_VECTOR_FILE(bls_g1_map)
HOST_VECTOR_FILE(bls_g2_map)
HOST_VECTOR_FILE(bls_fp_mod)
HOST_VECTOR_FILE(bls_fp_mul)
HOST_VECTOR_FILE(bls_fp_exp)

BOOST_AUTO_TEST_CASE(every_pinned_file_has_a_host_function) {
   BOOST_CHECK_EQUAL(pinned_files.size(), host_functions.size());
   for (const auto& [file, hash] : pinned_files)
      BOOST_CHECK_MESSAGE(host_functions.count(file.substr(0, file.size() - 5)), file);
}

// The runner sees a wrong expectation: each change below makes a passing case fail.
BOOST_AUTO_TEST_CASE(runner_reports_wrong_expectations) try {
   auto run_one = [](const vector_file& f, const vector_case& c, const std::function<void(expect_spec&, call_plan&)>& change) {
      validating_tester t({}, nullptr, setup_policy::preactivate_feature_and_new_bios);
      checked_runtime(t);
      prepare_chain(t, f);
      expect_spec e = c.expect;
      auto p = plan(f, c, "low");
      change(e, p);
      t.set_code(account, wast_for(f, p, e).c_str());
      t.produce_block();
      const auto o = run_call(t, account, p, e);
      BOOST_TEST_MESSAGE("expected " << describe(e) << ", got " << describe(o));
      return matches(e, o);
   };
   auto first = [](const vector_file& f, const std::function<bool(const vector_case&)>& wanted) {
      const auto it = std::find_if(f.cases.begin(), f.cases.end(), wanted);
      BOOST_REQUIRE(it != f.cases.end());
      return *it;
   };
   const auto returns = [](const vector_case& c) { return c.expect.returns(); };
   const auto traps   = [](const vector_case& c) { return !c.expect.returns() && !c.memory.none; };

   for (const char* file : {"sha256.json", "blake2_f.json"}) {
      const auto   f   = load(read_pinned(file));
      const auto   c   = first(f, returns);
      const size_t arg = c.expect.outputs.begin()->first;
      const size_t n   = c.expect.outputs.begin()->second.size();
      size_t at_param = 0;
      for (size_t i = 0; i < arg; ++i)
         at_param += f.args[i].is_span() && !f.args[i].fixed ? 2 : 1;
      BOOST_CHECK(run_one(f, c, [](auto&, auto&) {}));
      BOOST_CHECK(!run_one(f, c, [&](auto&, auto& p) { p.after[p.params[at_param]] ^= 1; }));         // first output byte
      BOOST_CHECK(!run_one(f, c, [&](auto&, auto& p) { p.after[p.params[at_param] + n - 1] ^= 1; })); // last output byte
      BOOST_CHECK(!run_one(f, c, [&](auto&, auto& p) { p.after[p.params[at_param] + n] ^= 1; }));     // the byte after it
      BOOST_CHECK(!run_one(f, c, [&](auto&, auto& p) { p.after[p.after.size() - 1] ^= 1; }));         // far from any span
      BOOST_CHECK(!run_one(f, c, [](auto& e, auto&) { e = expect_spec{}; e.trap = "other"; }));       // a trap, not a return
      if (!f.is_void)
         BOOST_CHECK(!run_one(f, c, [](auto& e, auto&) { e.ret = *e.ret - 1; }));
      const auto trap_case = first(f, traps);
      BOOST_CHECK(run_one(f, trap_case, [](auto&, auto&) {}));
      BOOST_CHECK(!run_one(f, trap_case, [&](auto& e, auto&) { e = expect_spec{}; if (!f.is_void) e.ret = 0; })); // a return, not a trap
      BOOST_CHECK(!run_one(f, trap_case, [](auto& e, auto&) { e.trap = e.trap == "other" ? "aliasing" : "other"; }));
   }
} FC_LOG_AND_RETHROW()

// Rules 1 and 4: the loader refuses an unknown schema_version, unknown fields, unknown blob and source names,
// repeated ids, inputs that do not match the arguments, and hex that is not lowercase.
BOOST_AUTO_TEST_CASE(loader_refuses_bad_files) try {
   const auto root = read_pinned("mldsa_verify.json");
   BOOST_REQUIRE(!refused(root));
   const auto& cases = root.get_object()["cases"].get_array();

   {
      fc::mutable_variant_object top(root.get_object());
      top["schema_version"] = 3;
      BOOST_CHECK(refused(fc::variant(top)));
   }
   {
      fc::mutable_variant_object top(root.get_object());
      top["extra"] = 1;
      BOOST_CHECK(refused(fc::variant(top)));
   }
   BOOST_CHECK(refused(with_case_change(root, 0, [](auto& c) { c["extra"] = 1; })));
   BOOST_CHECK(refused(with_case_change(root, 0, [](auto& c) { c["source"] = "nobody"; })));
   BOOST_CHECK(refused(with_case_change(root, 1, [](auto& c) {
      fc::mutable_variant_object in(c["inputs"].get_object());
      in["sig"] = fc::mutable_variant_object()("data", fc::mutable_variant_object()("blob", "no_such_blob"));
      c["inputs"] = fc::variant(in);
   })));
   BOOST_CHECK(refused(with_case_change(root, 1, [&](auto& c) { c["id"] = cases[0].get_object()["id"]; })));
   BOOST_CHECK(refused(with_case_change(root, 1, [](auto& c) {
      fc::mutable_variant_object in(c["inputs"].get_object());
      in["extra_arg"] = fc::mutable_variant_object()("data", fc::mutable_variant_object()("hex", ""));
      c["inputs"] = fc::variant(in);
   })));
   BOOST_CHECK(refused(with_case_change(root, 1, [](auto& c) {
      fc::mutable_variant_object in(c["inputs"].get_object());
      in.erase("ctx");
      c["inputs"] = fc::variant(in);
   })));
   BOOST_CHECK(refused(with_case_change(root, 1, [](auto& c) {
      fc::mutable_variant_object in(c["inputs"].get_object());
      in["msg"] = fc::mutable_variant_object()("data", fc::mutable_variant_object()("hex", "6A"));
      c["inputs"] = fc::variant(in);
   })));
   BOOST_CHECK(refused(with_case_change(root, 1, [](auto& c) {
      c["expect"] = fc::mutable_variant_object()("trap", "other");
   })));
   BOOST_CHECK(refused(with_case_change(root, 0, [](auto& c) { c["applies_to"] = "speculative"; }))); // not in version 1
} FC_LOG_AND_RETHROW()

// The same for what version 2 added. sha256: data (span), hash_val (out_span of 32 bytes), void.
BOOST_AUTO_TEST_CASE(loader_refuses_bad_version_2_files) try {
   using mvo = fc::mutable_variant_object;
   const auto root = read_pinned("sha256.json");
   BOOST_REQUIRE(!refused(root));
   BOOST_REQUIRE(root["cases"].get_array()[0]["expect"].get_object().contains("outputs"));
   const std::string hash = root["cases"].get_array()[0]["expect"]["outputs"]["hash_val"].get_string();

   auto with_top = [&](const char* key, const fc::variant& v) {
      mvo top(root.get_object());
      top[key] = v;
      return fc::variant(top);
   };
   auto with_input = [&](const char* arg, const fc::variant& v) {
      return with_case_change(root, 0, [&](auto& c) {
         mvo in(c["inputs"].get_object());
         in[arg]     = v;
         c["inputs"] = fc::variant(in);
      });
   };
   auto with_expect = [&](const fc::variant& v) { return with_case_change(root, 0, [&](auto& c) { c["expect"] = v; }); };
   auto with_arg = [&](size_t index, const char* kind, int64_t fixed_bytes) {
      auto args = root["args"].get_array();
      mvo  a(args.at(index).get_object());
      a["kind"]        = kind;
      a["fixed_bytes"] = fixed_bytes;
      args[index]      = fc::variant(a);
      return with_top("args", fc::variant(args));
   };

   // control: the same helpers with the file's own values load
   BOOST_CHECK(!refused(with_input("hash_val", mvo()("ptr", 256))));
   BOOST_CHECK(!refused(with_expect(mvo()("return", fc::variant())("outputs", mvo()("hash_val", hash)))));
   BOOST_CHECK(!refused(with_arg(1, "out_span", 32)));
   BOOST_CHECK(!refused(with_case_change(root, 0, [](auto& c) { c["applies_to"] = "speculative"; })));

   BOOST_CHECK(refused(with_top("schema_version", 1)));
   BOOST_CHECK(refused(with_case_change(root, 0, [](auto& c) { c["applies_to"] = "block_validation"; })));
   BOOST_CHECK(refused(with_input("hash_val", mvo()("ptr", 256)("len", 32))));                              // len on a fixed span
   BOOST_CHECK(refused(with_input("hash_val", mvo()("ptr", 256)("data", mvo()("hex", hash.substr(2))))));   // 31 bytes
   BOOST_CHECK(refused(with_input("data", mvo()("ptr", 256))));                                             // ptr alone, variable span
   BOOST_CHECK(refused(with_arg(1, "out_span", 0)));
   BOOST_CHECK(refused(with_arg(1, "i32", 32)));
   BOOST_CHECK(refused(with_expect(mvo()("outputs", mvo()("hash_val", hash)))));                            // no return
   BOOST_CHECK(refused(with_expect(mvo()("return", 0)("outputs", mvo()("hash_val", hash)))));               // a value from a void function
   BOOST_CHECK(refused(with_expect(mvo()("return", fc::variant()))));                                       // output missing
   BOOST_CHECK(refused(with_expect(mvo()("return", fc::variant())("outputs", mvo()("hash_val", hash.substr(2))))));
   BOOST_CHECK(refused(with_expect(mvo()("return", fc::variant())("outputs", mvo()("hash_val", hash)("data", "00")))));
   BOOST_CHECK(refused(with_expect(mvo()("trap", "aliasing")("outputs", mvo()("hash_val", hash)))));
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_SUITE_END()
