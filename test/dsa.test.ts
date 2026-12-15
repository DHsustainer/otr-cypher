import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { bytesToBin } from '../src/bytes.js'
import { modPow, randomBytes, sha256Bin } from '../src/crypto.js'
import { DSA } from '../src/index.js'
import { fromLegacyBig, keys, legacy, toLegacyBig } from './support.js'

const libotrKey = (): string => {
  const src = readFileSync(new URL('./libotr/libotr_test_helper.c', import.meta.url), 'utf8')
  const match = /kPrivateKeyData\[\] = "(.*)";/.exec(src)
  if (!match?.[1]) throw new Error('libotr key not found')
  return match[1].replace(/\\"/g, '"').replace(/\\n/g, '\n')
}

describe('DSA', () => {
  it('imports 0.x private keys with identical fingerprints and packing', () => {
    for (const user of ['userA', 'userB'] as const) {
      const old = legacy.keys[user]
      const key = keys[user]
      expect(key.fingerprint()).toBe(old.fingerprint())
      expect(key.packPublic()).toBe(old.packPublic())
      expect(key.packPrivate()).toBe(old.packPrivate())
    }
  })

  it('exports keys that 0.x can import', () => {
    const old = legacy.DSA.parsePrivate(keys.userA.packPrivate())
    expect(old.fingerprint()).toBe(keys.userA.fingerprint())
  })

  it('accepts hex strings and bigints', () => {
    const k = keys.userA
    const hex = new DSA({
      p: k.p.toString(16),
      q: k.q.toString(16),
      g: k.g.toString(16),
      y: k.y.toString(16),
      x: k.x?.toString(16),
    })
    expect(hex.fingerprint()).toBe(k.fingerprint())
  })

  it('produces signatures 0.x verifies, and verifies 0.x signatures', () => {
    for (let i = 0; i < 5; i++) {
      const m = sha256Bin(bytesToBin(randomBytes(64)))

      const [r, s] = keys.userA.sign(m)
      expect(legacy.DSA.verify(legacy.keys.userA, m, toLegacyBig(r), toLegacyBig(s))).toBeTruthy()
      expect(DSA.verify(keys.userA, m, r, s)).toBe(true)

      const [lr, ls] = legacy.keys.userB.sign(m)
      expect(DSA.verify(keys.userB, m, fromLegacyBig(lr), fromLegacyBig(ls))).toBe(true)
    }
  })

  it('rejects tampered signatures', () => {
    const m = sha256Bin('hello')
    const [r, s] = keys.userA.sign(m)
    expect(DSA.verify(keys.userA, sha256Bin('hellp'), r, s)).toBe(false)
    expect(DSA.verify(keys.userA, m, r, s + 1n)).toBe(false)
    expect(DSA.verify(keys.userB, m, r, s)).toBe(false)
    expect(DSA.verify(keys.userA, m, 0n, s)).toBe(false)
  })

  it('parses libotr private key files (0.x only recovered p, g and x)', () => {
    const str = libotrKey()
    const key = DSA.parsePrivate(str, true)
    const field = (name: string): bigint => {
      const m = new RegExp(`\\(${name} #([0-9A-F]+)#\\)`).exec(str)
      if (!m?.[1]) throw new Error(`missing ${name}`)
      return BigInt('0x' + m[1])
    }
    for (const name of ['p', 'q', 'g', 'y', 'x'] as const) expect(key[name]).toBe(field(name))
    expect(modPow(key.g, key.x ?? 0n, key.p)).toBe(key.y)
    expect(legacy.DSA.parsePrivate(str, true)).not.toHaveProperty('q')
  })

  it('strips the private value from public keys', () => {
    const pub = keys.userA.publicKey()
    expect(pub.x).toBeUndefined()
    expect(pub.fingerprint()).toBe(keys.userA.fingerprint())
    expect(() => pub.packPrivate()).toThrow(/private/)
  })

  it('generates new 1024-bit keys asynchronously', async () => {
    const key = await DSA.generate({ nocache: true })
    expect(key.p.toString(2)).toHaveLength(1024)
    expect(key.q.toString(2)).toHaveLength(160)
    const m = sha256Bin('generated')
    const [r, s] = key.sign(m)
    expect(DSA.verify(key, m, r, s)).toBe(true)
    // 0.x accepts the generated key too
    const old = legacy.DSA.parsePrivate(key.packPrivate())
    expect(legacy.DSA.verify(old, m, toLegacyBig(r), toLegacyBig(s))).toBeTruthy()
  })
})
