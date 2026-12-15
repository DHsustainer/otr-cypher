/**
 * Cryptographic primitives used by OTR v2/v3, backed by audited libraries
 * (@noble/hashes, @noble/ciphers) and the platform CSPRNG
 * (`globalThis.crypto.getRandomValues`, available in Node.js >= 20 and every
 * modern browser).
 */
import { ctr } from '@noble/ciphers/aes.js'
import { hmac } from '@noble/hashes/hmac.js'
import { sha1 } from '@noble/hashes/legacy.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { type BinaryString, binToBigint, binToBytes, bytesToBin } from './bytes.js'

function hashBin(hash: typeof sha1 | typeof sha256, parts: BinaryString[]): BinaryString {
  const h = hash.create()
  for (const part of parts) h.update(binToBytes(part))
  return bytesToBin(h.digest())
}

export function sha1Bin(...parts: BinaryString[]): BinaryString {
  return hashBin(sha1, parts)
}

export function sha256Bin(...parts: BinaryString[]): BinaryString {
  return hashBin(sha256, parts)
}

export function hmacSha1(key: BinaryString, ...parts: BinaryString[]): BinaryString {
  const h = hmac.create(sha1, binToBytes(key))
  for (const part of parts) h.update(binToBytes(part))
  return bytesToBin(h.digest())
}

export function hmacSha256(key: BinaryString, ...parts: BinaryString[]): BinaryString {
  const h = hmac.create(sha256, binToBytes(key))
  for (const part of parts) h.update(binToBytes(part))
  return bytesToBin(h.digest())
}

/** AES-128-CTR. `iv` is the full 16-byte initial counter block. */
export function aesCtr(data: BinaryString, key: BinaryString, iv: BinaryString): BinaryString {
  return bytesToBin(ctr(binToBytes(key), binToBytes(iv)).encrypt(binToBytes(data)))
}

function getCrypto(): Crypto {
  const c = globalThis.crypto
  if (!c || typeof c.getRandomValues !== 'function') {
    throw new Error('A secure random number generator (globalThis.crypto) is required.')
  }
  return c
}

export function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n)
  // getRandomValues is limited to 65536 bytes per call
  for (let i = 0; i < n; i += 65536) {
    getCrypto().getRandomValues(out.subarray(i, Math.min(n, i + 65536)))
  }
  return out
}

/** Uniformly random integer of at most `bits` bits; `topBit` forces bit `bits-1`. */
export function randomBits(bits: number, topBit = false): bigint {
  const bytes = randomBytes(Math.ceil(bits / 8))
  const extra = bytes.length * 8 - bits
  if (bytes.length) bytes[0] = (bytes[0] ?? 0) & (0xff >> extra)
  let n = binToBigint(bytesToBin(bytes))
  if (topBit) n |= 1n << BigInt(bits - 1)
  return n
}

/** Uniformly random integer in the open interval (min, max). */
export function randomBetween(min: bigint, max: bigint): bigint {
  const bits = bitLength(max)
  for (;;) {
    const c = randomBits(bits)
    if (c > min && c < max) return c
  }
}

export function bitLength(n: bigint): number {
  return n === 0n ? 0 : n.toString(2).length
}

/** ((a mod m) + m) mod m */
export function mod(a: bigint, m: bigint): bigint {
  const r = a % m
  return r < 0n ? r + m : r
}

export function modPow(base: bigint, exp: bigint, m: bigint): bigint {
  if (m === 1n) return 0n
  let result = 1n
  let b = mod(base, m)
  let e = exp
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m
    e >>= 1n
    b = (b * b) % m
  }
  return result
}

export function modInverse(a: bigint, m: bigint): bigint {
  let [oldR, r] = [mod(a, m), m]
  let [oldS, s] = [1n, 0n]
  while (r !== 0n) {
    const q = oldR / r
    ;[oldR, r] = [r, oldR - q * r]
    ;[oldS, s] = [s, oldS - q * s]
  }
  if (oldR !== 1n) throw new RangeError('Value is not invertible.')
  return mod(oldS, m)
}

/** a^b * c^d mod m */
export function multPowMod(a: bigint, b: bigint, c: bigint, d: bigint, m: bigint): bigint {
  return (modPow(a, b, m) * modPow(c, d, m)) % m
}

/** a / b mod m */
export function divMod(a: bigint, b: bigint, m: bigint): bigint {
  return (mod(a, m) * modInverse(b, m)) % m
}

const SMALL_PRIMES: number[] = (() => {
  const limit = 30000
  const sieve = new Uint8Array(limit + 1)
  const primes: number[] = []
  for (let i = 2; i <= limit; i++) {
    if (sieve[i]) continue
    primes.push(i)
    for (let j = i * i; j <= limit; j += i) sieve[j] = 1
  }
  return primes
})()

/** Trial division by small primes followed by `rounds` of Miller–Rabin. */
export function isProbablePrime(n: bigint, rounds: number): boolean {
  if (n < 2n) return false
  for (const p of SMALL_PRIMES) {
    const bp = BigInt(p)
    if (n === bp) return true
    if (n % bp === 0n) return false
  }
  let d = n - 1n
  let s = 0
  while ((d & 1n) === 0n) {
    d >>= 1n
    s++
  }
  witness: for (let i = 0; i < rounds; i++) {
    const a = randomBetween(1n, n - 1n)
    let x = modPow(a, d, n)
    if (x === 1n || x === n - 1n) continue
    for (let r = 1; r < s; r++) {
      x = (x * x) % n
      if (x === n - 1n) continue witness
    }
    return false
  }
  return true
}
