// alcor-chain: test vectors for the mldsa_verify host function, from an independent ML-DSA implementation
// (@noble/post-quantum, the library browser wallets use). Writes unittests/test-data/mldsa-oracle/corpus.json.
//
//   cd tools/mldsa-oracle && npm ci && node gen.mjs
//
// Keys and signatures are deterministic (fixed seeds; signing randomness fixed too), so the file is reproducible.
// For every case the expected result is what @noble/post-quantum's own verify says, except that messages over the
// host function's 64 KiB limit are expected to fail whatever the signature.
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js'
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const out = join(here, '../../unittests/test-data/mldsa-oracle/corpus.json')
const noble = JSON.parse(readFileSync(join(here, 'node_modules/@noble/post-quantum/package.json'), 'utf8')).version

const MAX_MESSAGE = 64 * 1024
const levels = [
  { level: 44, dsa: ml_dsa44, ctilde: 32 },
  { level: 65, dsa: ml_dsa65, ctilde: 48 },
  { level: 87, dsa: ml_dsa87, ctilde: 64 },
]
const text = (s) => utf8ToBytes(s)
const repeat = (byte, size) => new Uint8Array(size).fill(byte)
const edit = (bytes, f) => {
  const b = Uint8Array.from(bytes)
  f(b)
  return b
}

const cases = []
const keys = {}
for (const { level, dsa, ctilde } of levels) {
  const { publicKey, secretKey } = dsa.keygen(sha256(text(`mldsa_verify ${level}`)))
  keys[level] = bytesToHex(publicKey)
  const sign = (msg, context = new Uint8Array(), extraEntropy = false) => dsa.sign(msg, secretKey, { context, extraEntropy })

  const add = (name, { msg, ctx = new Uint8Array(), sig, pub = publicKey, msgRepeat }) => {
    const valid = dsa.verify(sig, msg, pub, { context: ctx })
    const expect = valid && msg.length <= MAX_MESSAGE ? 0 : -1
    const c = { level, case: name, expect, noble_valid: valid, ctx: bytesToHex(ctx), sig: bytesToHex(sig) }
    if (pub !== publicKey) c.pub = bytesToHex(pub) // else the level's key from `keys`
    if (msgRepeat) c.msg_repeat = msgRepeat
    else c.msg = bytesToHex(msg)
    cases.push(c)
  }

  // valid signatures
  const hello = text('hello')
  const helloSig = sign(hello)
  add('empty message, no context', { msg: new Uint8Array(), sig: sign(new Uint8Array()) })
  add('short message', { msg: hello, sig: helloSig })
  const digest = sha256(text('a 32-byte digest, as pqauth signs'))
  const zond = text('ZOND')
  const zondSig = sign(digest, zond)
  add('context "ZOND", as the QRL Web3 Wallet signs', { msg: digest, ctx: zond, sig: zondSig })
  const ctx255 = Uint8Array.from({ length: 255 }, (_, i) => i)
  add('255-byte context, the longest FIPS 204 allows', { msg: hello, ctx: ctx255, sig: sign(hello, ctx255) })
  add('hedged (randomized) signature', { msg: hello, sig: sign(hello, new Uint8Array(), sha256(text('hedged'))) })
  for (const size of [MAX_MESSAGE, MAX_MESSAGE + 1]) {
    const msg = repeat(0x61, size)
    add(size === MAX_MESSAGE ? '64 KiB message, the limit' : '64 KiB + 1 message, over the limit',
        { msg, sig: sign(msg), msgRepeat: ['61', size] })
  }

  // invalid: changed signature, message, context or key
  add('signature: first byte of c~ changed', { msg: hello, sig: edit(helloSig, (b) => { b[0] ^= 1 }) })
  add('signature: a byte of z changed', { msg: hello, sig: edit(helloSig, (b) => { b[ctilde + 500] ^= 0x10 }) })
  add('signature: first z coefficient = gamma1, outside the norm bound', { msg: hello, sig: edit(helloSig, (b) => { b[ctilde] = 0; b[ctilde + 1] = 0; b[ctilde + 2] &= 0xf0 }) })
  add('signature: hint counts not increasing (last byte 0)', { msg: hello, sig: edit(helloSig, (b) => { b[b.length - 1] = 0 }) })
  add('signature: hint count above omega (last byte 255)', { msg: hello, sig: edit(helloSig, (b) => { b[b.length - 1] = 255 }) })
  add('signature: hint positions not increasing', { msg: hello, sig: edit(helloSig, (b) => {
    const omega = { 44: 80, 65: 55, 87: 75 }[level]
    const h = b.length - omega - { 44: 4, 65: 6, 87: 8 }[level]   // first hint position byte
    if (b[b.length - { 44: 4, 65: 6, 87: 8 }[level]] >= 2) { const t = b[h]; b[h] = b[h + 1]; b[h + 1] = t }
    else b[h] ^= 0x80
  }) })
  add('message changed', { msg: text('hellp'), sig: helloSig })
  add('message with a byte added', { msg: text('hello\0'), sig: helloSig })
  add('context changed ("ZONE")', { msg: digest, ctx: text('ZONE'), sig: zondSig })
  add('context dropped', { msg: digest, sig: zondSig })
  add('context added to a signature made without one', { msg: hello, ctx: zond, sig: helloSig })
  add('public key changed', { msg: hello, sig: helloSig, pub: edit(publicKey, (b) => { b[40] ^= 1 }) })
  add("another key's signature", {
    msg: hello,
    sig: dsa.sign(hello, dsa.keygen(sha256(text(`another ${level}`))).secretKey, { extraEntropy: false }),
  })
}

mkdirSync(dirname(out), { recursive: true })
writeFileSync(out, JSON.stringify({
  generator: 'tools/mldsa-oracle/gen.mjs',
  library: `@noble/post-quantum ${noble}`,
  max_message_size: MAX_MESSAGE,
  keys,
  cases,
}, null, 1) + '\n')
const valid = cases.filter((c) => c.expect === 0).length
console.log(`${cases.length} cases (${valid} expected valid, ${cases.length - valid} expected invalid) -> ${out}`)
