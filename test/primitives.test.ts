import { describe, expect, it } from 'vitest'
import {
  base64ToBin,
  bigintToBin,
  binToBase64,
  binToBigint,
  binToUtf8,
  bytesToBin,
  utf8ToBin,
} from '../src/bytes.js'
import { aesCtr, isProbablePrime, modInverse, modPow, randomBits, randomBytes } from '../src/crypto.js'
import { legacyKeyFromR } from '../src/ake.js'
import * as HLP from '../src/helpers.js'
import { fromLegacyBig, legacy, toLegacyBig } from './support.js'

const L = legacy.HLP
const randomBin = (n: number): string => bytesToBin(randomBytes(n))

describe('bytes', () => {
  it('round-trips base64 like Buffer does', () => {
    for (let n = 0; n < 40; n++) {
      const bin = randomBin(n)
      const b64 = binToBase64(bin)
      expect(b64).toBe(Buffer.from(bin, 'latin1').toString('base64'))
      expect(base64ToBin(b64)).toBe(bin)
    }
  })

  it('round-trips UTF-8', () => {
    const text = 'Hola, ¿qué tal? 你好 🔐'
    expect(binToUtf8(utf8ToBin(text))).toBe(text)
    expect(utf8ToBin(text)).toBe(Buffer.from(text, 'utf8').toString('latin1'))
  })

  it('converts bigints to minimal big-endian bytes', () => {
    expect(bigintToBin(0n)).toBe('')
    expect(bigintToBin(1n)).toBe('\x01')
    expect(bigintToBin(0x1234n)).toBe('\x12\x34')
    expect(bigintToBin(1n, 4)).toBe('\x00\x00\x00\x01')
    const n = randomBits(1536)
    expect(binToBigint(bigintToBin(n))).toBe(n)
  })
})

describe('math', () => {
  it('matches the 0.x bigint library', () => {
    const LB = legacy.BigInt as unknown as Record<string, (...a: unknown[]) => unknown>
    for (let i = 0; i < 5; i++) {
      const a = randomBits(512)
      const e = randomBits(320)
      const m = randomBits(512, true) | 1n
      const legacyPow = fromLegacyBig(LB['powMod']!(toLegacyBig(a), toLegacyBig(e), toLegacyBig(m)))
      expect(modPow(a, e, m)).toBe(legacyPow)
    }
  })

  it('inverts modulo a prime', () => {
    const p = 0xffffffffffffffc5n // 2^64 - 59
    const a = 123456789n
    expect((a * modInverse(a, p)) % p).toBe(1n)
  })

  it('tests primality', () => {
    expect(isProbablePrime(0xffffffffffffffc5n, 20)).toBe(true)
    expect(isProbablePrime(0xffffffffffffffc5n * 3n, 20)).toBe(false)
    expect(isProbablePrime(2n ** 127n - 1n, 20)).toBe(true)
  })
})

describe('wire helpers match 0.x byte for byte', () => {
  it('packs MPIs, ints and TLVs', () => {
    for (let i = 0; i < 10; i++) {
      const n = randomBits(1 + i * 150)
      expect(HLP.packMPI(n)).toBe(L['packMPI']!(toLegacyBig(n)))
    }
    expect(HLP.packINT(0xdeadbeef)).toBe(L['packINT']!(0xdeadbeef))
    expect(HLP.packCtr(42)).toBe(L['packCtr']!(42))
    expect(HLP.packTLV(7, 'abc')).toBe(L['packTLV']!(7, 'abc'))
  })

  it('computes the same hashes and MACs', () => {
    const a = randomBin(48)
    const b = randomBin(20)
    expect(HLP.h1(a, b)).toBe(L['h1']!(a, b))
    expect(HLP.h2(a, b)).toBe(L['h2']!(a, b))
    expect(HLP.makeMac(a, b)).toBe(L['makeMac']!(a, b))
    expect(HLP.make1Mac(a, b)).toBe(L['make1Mac']!(a, b))
    const x = randomBits(1500)
    const y = randomBits(1500)
    expect(HLP.smpHash(5, x, y)).toBe(fromLegacyBig(L['smpHash']!(5, toLegacyBig(x), toLegacyBig(y))))
  })

  it('encrypts with AES-128-CTR like 0.x', () => {
    for (const len of [0, 1, 15, 16, 17, 100, 1000]) {
      const msg = randomBin(len)
      const key = randomBin(16)
      const iv = HLP.packCtr(7)
      const legacyCt = L['encryptAes']!(legacy.CryptoJS.enc.Latin1.parse(msg), key, iv)
      expect(aesCtr(msg, key, iv)).toBe(legacyCt)
      expect(aesCtr(aesCtr(msg, key, iv), key, iv)).toBe(msg)
    }
  })

  it('wraps and fragments messages like 0.x', () => {
    const body = randomBin(300)
    const ours = HLP.packINT(0x1234567)
    const theirs = HLP.packINT(0x89abcde)
    const res = HLP.wrapMsg(body, 50, true, ours, theirs)
    const leg = L['wrapMsg']!(body, 50, true, ours, theirs) as [string | null, string | string[]]
    expect(res.error).toBeNull()
    if (res.error === null) expect(res.msg).toEqual(leg[1])
  })
})

describe('AKE key derivation compatibility', () => {
  it("reproduces 0.x's hex round-trip of r, including odd-length hex", () => {
    const CJS = legacy.CryptoJS as unknown as {
      enc: { Hex: { parse(s: string): unknown }; Latin1: { stringify(w: unknown): string } }
    }
    const samples = [randomBits(128, true), randomBits(124, true), randomBits(125, true), 0xabcn]
    for (let i = 0; i < 20; i++) samples.push(randomBits(128))
    for (const r of samples) {
      const expected = CJS.enc.Latin1.stringify(CJS.enc.Hex.parse(legacy.BigInt.bigInt2str(toLegacyBig(r), 16)))
      expect(legacyKeyFromR(r)).toBe(expected)
    }
  })
})
