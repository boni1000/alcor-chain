# Where these files come from

Copied unchanged from [eosrio/antelope-rust](https://github.com/eosrio/antelope-rust), tag `v0.1.0-beta.14`
(commit `eed7eddf2a8a2234afb46811242804616b3010bb`), folder
`crates/core/antelope-chain/tests/fixtures/host-vectors`. MIT licence, see `LICENSE`.

| File | sha256 |
|---|---|
| `mldsa_verify.json` | `a0923aebcd584a1d7a712967250ed61c61f884162dd9ed74914ee9acd7988beb` |
| `ed25519_verify.json` | `4cdd6d9b4f7e285ba705389eacda0f223a2258be9009cd53ff20d773f40e9400` |
| `host-vectors.schema.json` | `4f3dbb127ff3e968074ab18bc5b8966f29873f4fa17cbb15c1788b707a70d13c` |
| `README.md` | `cf5fa1f315a1341f7e976e2e96b1b7461fca50c0de0de2f5186ffb217fb78b28` |

`unittests/host_vectors_tests.cpp` runs the two vector files and checks their hashes. To take a newer copy, copy the
files from a pinned commit, review the change, and update the hashes there and here.
