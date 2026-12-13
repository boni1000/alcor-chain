// alcor-chain: the host-function test vectors shared with antelope-rust (draft 1 of the format).
//
// The files in unittests/test-data/host-vectors are copied, unchanged, from eosrio/antelope-rust tag v0.1.0-beta.14
// (commit eed7eddf2a8a2234afb46811242804616b3010bb), crates/core/antelope-chain/tests/fixtures/host-vectors (MIT,
// LICENSE in that folder). Their README.md there describes the format. This runner follows its rules:
//  1. a file whose schema_version it does not know is refused;
//  2. it runs on the runtime the test is started with (--eos-vm, --eos-vm-jit, --eos-vm-oc) and checks that this is
//     the runtime the chain uses, with no OC tier-up. In tests eos-vm-oc compiles every contract before it runs it
//     and fails if it cannot (eosvmoc_instantiated_module::apply), so a run cannot fall back to another runtime;
//  3. every case is a real contract call on the chain; validating_tester replays every block on a second node;
//  4. an unknown field, blob or source name fails the load;
//  5. the files are pinned by sha256 below; nothing is downloaded.
//
// Each case gets its own contract: the arguments are i32.const values in the call, so the runner passes exactly the
// pointers and lengths the case gives, and the case's bytes reach linear memory through read_action_data, written
// at the addresses the case (or the placement below) gives. Nothing else is written to memory. The contract
// compares the result with the expected one; on a difference, or when a trap was expected, it reports the result
// with eosio_assert_code (the code is the result as an unsigned 32-bit number).
//
// Placed spans (the runner chooses the address) are run twice: packed upwards from address 1 (odd, unaligned,
// spans touching), and packed downwards so that the last one ends at the end of memory. The outcome must not
// depend on the choice.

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
   {"mldsa_verify.json",   "a0923aebcd584a1d7a712967250ed61c61f884162dd9ed74914ee9acd7988beb"},
   {"ed25519_verify.json", "4cdd6d9b4f7e285ba705389eacda0f223a2258be9009cd53ff20d773f40e9400"},
};

// This node's own table of the host functions the files describe.
struct host_function {
   std::string                               module;
   std::vector<std::string>                  params;
   std::string                               result;
   std::optional<builtin_protocol_feature_t> feature; // none: available from genesis
};
const std::map<std::string, host_function> host_functions = {
   {"mldsa_verify",   {"env", std::vector<std::string>(8, "i32"), "i32", builtin_protocol_feature_t::mldsa_verify}},
   {"ed25519_verify", {"env", std::vector<std::string>(6, "i32"), "i32", std::nullopt}},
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
   std::string name, kind; // kind: span, out_span, i32, i64
};

struct arg_input {
   // span
   std::optional<uint32_t> ptr, len;
   std::optional<bytes>    data;
   // scalar
   int64_t value = 0;
};

struct expect_spec {
   std::optional<int64_t> ret;
   std::string            trap; // access_violation, aliasing, other
};

struct vector_case {
   std::string            id, source, source_kind;
   memory_spec            memory;
   std::vector<arg_input> inputs; // in argument order
   expect_spec            expect;
};

struct vector_file {
   std::string                        function, module;
   std::vector<std::string>           params;
   std::string                        result;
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
   require(integer_at(top["schema_version"], "schema_version") == 1, "schema_version: this runner knows version 1 only");

   vector_file f;
   f.function = string_at(top["function"], "function");
   f.module   = top.contains("module") ? string_at(top["module"], "module") : "env";

   const auto& sig = object_at(top["signature"], "signature");
   check_keys(sig, {"params", "result"}, {"params", "result"}, "signature");
   require(sig["params"].is_array(), "signature.params: must be an array");
   for (const auto& p : sig["params"].get_array()) {
      f.params.push_back(string_at(p, "signature.params[]"));
      require(f.params.back() == "i32" || f.params.back() == "i64", "signature.params: i32 or i64 only");
   }
   require(!sig["result"].is_null(), "signature.result: this runner handles functions with an i32 result only");
   f.result = string_at(sig["result"], "signature.result");
   require(f.result == "i32", "signature.result: this runner handles functions with an i32 result only");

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
      check_keys(o, {"name", "kind", "note"}, {"name", "kind"}, "args[]");
      arg_spec s{string_at(o["name"], "args[].name"), string_at(o["kind"], "args[].kind")};
      require(arg_names.insert(s.name).second, "args: \"" + s.name + "\" twice");
      require(s.kind == "span" || s.kind == "out_span" || s.kind == "i32" || s.kind == "i64",
              "args." + s.name + ": unknown kind \"" + s.kind + "\"");
      require(s.kind != "out_span", "args." + s.name + ": out_span is not supported by this runner yet");
      wasm_params += s.kind == "span" ? 2 : 1;
      f.args.push_back(s);
   }
   require(wasm_params == f.params.size(), "args: do not match signature.params");
   {
      size_t i = 0;
      for (const auto& a : f.args) {
         if (a.kind == "span") {
            require(f.params[i] == "i32" && f.params[i + 1] == "i32", "args." + a.name + ": a span takes two i32 params");
            i += 2;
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
      check_keys(c, {"id", "description", "tags", "memory", "inputs", "expect", "source"}, {"id", "inputs", "expect", "source"}, "cases[]");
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
         if (a.kind == "span") {
            check_keys(o, {"data", "ptr", "len"}, {}, w);
            require(o.contains("data") || (o.contains("ptr") && o.contains("len")), w + ": needs data, or ptr and len");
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
         require(!ex.contains("outputs"), where + ".expect.outputs: out_span is not supported by this runner yet");
         vc.expect.ret = number_at(ex["return"], where + ".expect.return");
         require(*vc.expect.ret >= std::numeric_limits<int32_t>::min() && *vc.expect.ret <= std::numeric_limits<int32_t>::max(),
                 where + ".expect.return: not an i32");
      } else {
         check_keys(ex, {"trap", "note"}, {"trap"}, where + ".expect");
         vc.expect.trap = string_at(ex["trap"], where + ".expect.trap");
         require(vc.expect.trap == "access_violation" || vc.expect.trap == "aliasing" || vc.expect.trap == "other",
                 where + ".expect.trap: unknown kind \"" + vc.expect.trap + "\"");
         if (vc.expect.trap == "other")
            require(ex.contains("note"), where + ".expect: a trap of kind other needs a note");
         if (ex.contains("note"))
            string_at(ex["note"], where + ".expect.note");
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
   uint32_t             image_at = 0;
   bytes                image;   // written at image_at by read_action_data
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
      if (f.args[i].kind != "span")
         continue;
      const auto& in = c.inputs[i];
      if (in.ptr) {
         const uint64_t n = std::max<uint64_t>(in.len.value_or(0), in.data ? in.data->size() : 0);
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

   // memory image: explicit data in argument order (a later span's bytes win where two overlap), then placed data
   bytes mem(size, 0);
   uint64_t lo = size, hi = 0;
   auto write = [&](uint64_t addr, const bytes& d) {
      if (d.empty() || addr + d.size() > size)
         return; // written only if it fits inside memory
      std::copy(d.begin(), d.end(), mem.begin() + addr);
      lo = std::min(lo, addr);
      hi = std::max(hi, addr + d.size());
   };
   for (size_t i = 0; i < f.args.size(); ++i)
      if (f.args[i].kind == "span" && c.inputs[i].ptr && c.inputs[i].data)
         write(*c.inputs[i].ptr, *c.inputs[i].data);
   for (const auto& [i, a] : at)
      write(a, *c.inputs[i].data);
   if (lo < hi) {
      p.image_at = uint32_t(lo);
      p.image.assign(mem.begin() + lo, mem.begin() + hi);
   }

   for (size_t i = 0; i < f.args.size(); ++i) {
      const auto& in = c.inputs[i];
      if (f.args[i].kind == "span") {
         const uint32_t ptr = in.ptr ? *in.ptr : at.at(i);
         const uint32_t len = in.len ? *in.len : uint32_t(in.data->size());
         p.params.push_back(ptr);
         p.params.push_back(len);
      } else {
         p.params.push_back(in.value);
      }
   }
   return p;
}

std::string wast_for(const vector_file& f, const call_plan& p, const std::optional<int64_t>& expected) {
   std::ostringstream w;
   w << "(module\n"
     << " (import \"env\" \"read_action_data\" (func $read_action_data (param i32 i32) (result i32)))\n"
     << " (import \"env\" \"eosio_assert_code\" (func $eosio_assert_code (param i32 i64)))\n"
     << " (import \"" << f.module << "\" \"" << f.function << "\" (func $f (param";
   for (const auto& t : f.params)
      w << " " << t;
   w << ") (result i32)))\n";
   if (!p.memory.none)
      w << " (memory $0 " << p.memory.pages << ")\n";
   w << " (export \"apply\" (func $apply))\n"
     << " (func $apply (param $receiver i64) (param $account i64) (param $action i64)\n"
     << "  (local $r i32)\n";
   if (!p.image.empty())
      w << "  (drop (call $read_action_data (i32.const " << int32_t(p.image_at) << ") (i32.const " << int32_t(p.image.size()) << ")))\n";
   w << "  (set_local $r (call $f";
   for (size_t i = 0; i < f.params.size(); ++i) {
      if (f.params[i] == "i32")
         w << " (i32.const " << int32_t(uint32_t(p.params[i])) << ")";
      else
         w << " (i64.const " << p.params[i] << ")";
   }
   w << "))\n";
   if (expected)
      w << "  (block $ok\n"
        << "   (br_if $ok (i32.eq (get_local $r) (i32.const " << int32_t(*expected) << ")))\n"
        << "   (call $eosio_assert_code (i32.const 0) (i64.extend_u/i32 (get_local $r))))\n";
   else // a trap was expected: any return is reported
      w << "  (call $eosio_assert_code (i32.const 0) (i64.extend_u/i32 (get_local $r)))\n";
   w << " )\n)\n";
   return w.str();
}

struct outcome {
   std::optional<int64_t> ret;
   std::string            trap, message;
};

std::string describe(const outcome& o) {
   if (o.ret)
      return "return " + std::to_string(*o.ret);
   return "trap " + o.trap + (o.message.empty() ? "" : " (\"" + o.message + "\")");
}

std::string describe(const expect_spec& e) {
   return e.ret ? "return " + std::to_string(*e.ret) : "trap " + e.trap;
}

outcome run_call(validating_tester& t, name account, const call_plan& p, const std::optional<int64_t>& expected) {
   try {
      signed_transaction trx;
      trx.actions.emplace_back(vector<permission_level>{{account, config::active_name}}, account, "call"_n, p.image);
      t.set_transaction_headers(trx);
      trx.sign(t.get_private_key(account, "active"), t.get_chain_id());
      t.push_transaction(trx);
      BOOST_REQUIRE(expected); // without an expected value the contract always asserts
      return {expected, "", ""};
   } catch (const fc::exception& e) {
      const auto msg = e.top_message();
      const std::string code_prefix = "assertion failure with error code: ";
      if (e.code() == eosio_assert_code_exception::code_value && msg.rfind(code_prefix, 0) == 0) {
         // the contract's report: the result as an unsigned 32-bit number
         const auto code = std::stoull(msg.substr(code_prefix.size()));
         return {int64_t(int32_t(uint32_t(code))), "", ""};
      }
      if (msg.rfind("access violation", 0) == 0)
         return {std::nullopt, "access_violation", msg};
      if (msg == "pointers not allowed to alias")
         return {std::nullopt, "aliasing", msg};
      return {std::nullopt, "other", std::string(e.name()) + ": " + msg};
   }
}

bool matches(const expect_spec& e, const outcome& o) {
   return e.ret ? (o.ret && *o.ret == *e.ret) : (!o.ret && o.trap == e.trap);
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

void run_file(const std::string& file_name) {
   const auto f = load(read_pinned(file_name));
   const auto fn = host_functions.find(f.function);
   BOOST_REQUIRE_MESSAGE(fn != host_functions.end(), "no host function " << f.function << " in this node's table");
   BOOST_REQUIRE_EQUAL(f.module, fn->second.module);
   BOOST_REQUIRE(f.params == fn->second.params);
   BOOST_REQUIRE_EQUAL(f.result, fn->second.result);

   const name account = "hostvec"_n;
   const auto first_plan = plan(f, f.cases.front(), "low");
   const auto first_wast = wast_for(f, first_plan, f.cases.front().expect.ret);

   validating_tester t;
   const auto runtime = checked_runtime(t);
   t.create_accounts({account});
   t.produce_block();

   if (f.activation_kind == "protocol_feature") {
      BOOST_REQUIRE_MESSAGE(fn->second.feature, f.function << " is from genesis on this node, the file says protocol feature");
      const auto digest = t.control->get_protocol_feature_manager().get_builtin_digest(*fn->second.feature);
      BOOST_REQUIRE(digest);
      BOOST_REQUIRE_EQUAL(f.feature_digest, digest->str());
      if (!f.feature_name.empty())
         BOOST_REQUIRE_EQUAL(f.feature_name, std::string(builtin_protocol_feature_codename(*fn->second.feature)));
      // before activation: a contract importing the function cannot be set
      BOOST_REQUIRE(!t.control->is_builtin_activated(*fn->second.feature));
      BOOST_CHECK_EXCEPTION(t.set_code(account, first_wast.c_str()), wasm_exception,
                            fc_exception_message_is(f.module + "." + f.function + " unresolveable"));
      t.preactivate_builtin_protocol_features({*fn->second.feature});
      t.produce_block();
      BOOST_REQUIRE(t.control->is_builtin_activated(*fn->second.feature));
   } else {
      BOOST_REQUIRE_MESSAGE(!fn->second.feature, f.function << " needs a protocol feature on this node, the file says genesis");
      BOOST_REQUIRE(std::any_of(genesis_intrinsics.begin(), genesis_intrinsics.end(),
                                [&](const char* n) { return f.function == n; }));
   }

   std::map<std::string, std::pair<size_t, size_t>> by_source_kind; // calls passed, calls run
   size_t cases_passed = 0, calls = 0;
   std::string current_wast;
   for (const auto& c : f.cases) {
      bool has_placed = false;
      for (size_t i = 0; i < f.args.size(); ++i)
         has_placed |= f.args[i].kind == "span" && !c.inputs[i].ptr;
      std::vector<std::string> layouts = has_placed ? std::vector<std::string>{"low", "high"} : std::vector<std::string>{"explicit"};
      bool case_ok = true;
      for (const auto& layout : layouts) {
         BOOST_TEST_CONTEXT(runtime << " / " << f.function << " / " << c.id << " / " << layout) {
            const auto p = plan(f, c, layout);
            const auto wast = wast_for(f, p, c.expect.ret);
            if (wast != current_wast) {
               t.set_code(account, wast.c_str());
               current_wast = wast;
            }
            // every call in a block of its own: the two layouts of a case send the same action data, and a
            // contract may be set again later, so the same transaction must not repeat within a block
            t.produce_block();
            const auto o  = run_call(t, account, p, c.expect.ret);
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

BOOST_AUTO_TEST_CASE(mldsa_verify_file) try {
   run_file("mldsa_verify.json");
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_CASE(ed25519_verify_file) try {
   run_file("ed25519_verify.json");
} FC_LOG_AND_RETHROW()

// Rules 1 and 4: the loader refuses an unknown schema_version, unknown fields, unknown blob and source names,
// repeated ids, inputs that do not match the arguments, and hex that is not lowercase.
BOOST_AUTO_TEST_CASE(loader_refuses_bad_files) try {
   const auto root = read_pinned("mldsa_verify.json");
   BOOST_REQUIRE(!refused(root));
   const auto& cases = root.get_object()["cases"].get_array();

   {
      fc::mutable_variant_object top(root.get_object());
      top["schema_version"] = 2;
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
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_SUITE_END()
