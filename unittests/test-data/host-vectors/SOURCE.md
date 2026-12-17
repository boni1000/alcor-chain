# Where these files come from

Copied unchanged from [eosrio/antelope-rust](https://github.com/eosrio/antelope-rust), commit
`2648dd0535464966cb3880593cff60fad5bc3514` (17 Dec 2026, after tag `v0.2.0-beta.2`), folder
`crates/core/antelope-chain/tests/fixtures/host-vectors`. MIT licence, see `LICENSE`.

Eight more vector files are in that folder: `bip340_verify.json`, `ed25519_point_add.json`, `ed25519_verify_batch.json`,
`ed25519_weighted_sum.json`, `fndsa_verify.json`, `lms_verify.json`, `secp256k1_point_add.json` and
`secp256k1_weighted_sum.json`. This node does not have those functions, so they are not copied.

| File | sha256 |
|---|---|
| `alt_bn128_add.json` | `86da91506c203b7442dfd328283e74c12aded9111cb52a1432ef085abdf58882` |
| `alt_bn128_mul.json` | `5b4f6368062995c8728d97086ce87e9df8cefe23a450dcc8fd931c38a13a5a19` |
| `alt_bn128_pair.json` | `866e683ee1f3e57abd0904fc2d859739a9416db046316e0350d723f9ce2a4206` |
| `assert_recover_key.json` | `b65bf3cdd14d044114bc98bd120b3a41c36065016d7c046fb914151f146eebed` |
| `assert_recover_key_webauthn.json` | `8d5ce59f88005c4e361828891e604b3a738ed539ff14fb6fd45b71587411065c` |
| `assert_ripemd160.json` | `c44f3d9c3807454219e333c1cebaa4e31257c9d6bf4f210f73f00b022463476c` |
| `assert_sha1.json` | `0f5a4ef1143a18287c9ce0655207dfaff5e124c316e47c64c3624f0559383596` |
| `assert_sha256.json` | `38dc6a16568c9f10cc2542c303f9b408cc2788af7fbdc6922aea44a7460bf494` |
| `assert_sha512.json` | `bbc9dfcc02bf543abc32361b3e419c76b806649dfad8fb1eb3e12ce18cce5856` |
| `blake2_f.json` | `bdd4f4a88a0c8c4962699ec977f3a679b05a41aa486d7a2d235cc29704cf6b52` |
| `bls_fp_exp.json` | `a51e1714c8ea963a91c5dcfe0adf72d8eb80ab375b3bb502868318f86c69f123` |
| `bls_fp_mod.json` | `3717213e3afdfc9b97857a25bf43fa44fb6a2fcf015c5cd2958c51c1eba3d24f` |
| `bls_fp_mul.json` | `82278e0bf646ef6c0ca8e8486c6c81462f8bcc7ecf92ace3a32d7b36f97bb4a1` |
| `bls_g1_add.json` | `ea2d72e9d6065dcbbd6d37aa1b4a480839bfd48eff14ab55bbc8ae383985d8ff` |
| `bls_g1_map.json` | `226d84742484e6210ce29e8b790b330ea94c5d68309af27b9585ec5adb940a79` |
| `bls_g1_weighted_sum.json` | `f71b1ebda05680ca62f2d7ad7975157c45bf7518a309e7d0105071cc6d8106d3` |
| `bls_g2_add.json` | `63de2d563c90c96139885fb8294bdfd32d5e12a09202135708b233e3fc6bdabf` |
| `bls_g2_map.json` | `9238987934c78e5cfa5480b25714887c86771889e7117ee1ff02e373a1c46698` |
| `bls_g2_weighted_sum.json` | `7709e7549142675e291bd548bfbb8de75953689bd38ad2f6aff0139a4d039e33` |
| `bls_pairing.json` | `cc8bd819c8bacd800dc91c3cd57607a77e1f2ba1108f259f185cd57c02f27284` |
| `ed25519_verify.json` | `4cdd6d9b4f7e285ba705389eacda0f223a2258be9009cd53ff20d773f40e9400` |
| `host-vectors.schema.json` | `c2d53a5930b3521af00e67c0ff2320e9555600fdb55f8c6bd9ec4d2cc1ca5424` |
| `k1_recover.json` | `b6ba14596f050de75771202fac2f5e07efe0763e9fa778abc2722690924f9925` |
| `mldsa_verify.json` | `a0923aebcd584a1d7a712967250ed61c61f884162dd9ed74914ee9acd7988beb` |
| `mod_exp.json` | `52cad4f0bade3217c89e79d3c0634ab0969b59e40875d8067afce28f1946322a` |
| `recover_key.json` | `88a0b605d7812363ad7ad59ddba4789417dd52fe2c03bd8a8b9042e4f6943a7b` |
| `recover_key_webauthn.json` | `efa0102c15faa443e7c3ed9882ce16a4757b340deb83f18676138a1ec544bf35` |
| `ripemd160.json` | `ee471b9240d62f6ce81e4fd0b093e5644fdc91e5ac5013e5df3f7e1acc60d3e1` |
| `sha1.json` | `1d60ee7ebdbdeac9c9adc601d83cc79ab5f020050f6903847e60b7f48c3ec28b` |
| `sha256.json` | `4598251733b3bda501227deab42e82431a514b0c71dcc6bcbb613db6f77de546` |
| `sha3.json` | `626b037b9a62d40b67b050b19ed8a7ea8e5ed5882ed2af8cccbbd1d08ce75898` |
| `sha512.json` | `7a7cb5509fcba7b172b76c6342cb37f363fcb4ce478c7c95a0c10108b4dd68c0` |
| `README.md` | `477ef36a07f692f02e6d7322333f95c2c4a1f43c361a8843974727c95f15c4fb` |

`unittests/host_vectors_tests.cpp` runs the vector files and checks their hashes. To take a newer copy, copy the
files from a pinned commit, review the change, and update the hashes there and here.
