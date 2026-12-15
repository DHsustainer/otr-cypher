/**
 * DSA long-lived keys, as required by OTR v2/v3 (1024-bit p, 160-bit q).
 *
 * Packed formats are byte-compatible with otr-cypher 0.x, so existing keys
 * (and therefore fingerprints) keep working after upgrading.
 */
import {
  type BinaryString,
  base64ToBin,
  bigintToBin,
  binToBase64,
  binToBigint,
  binToHex,
} from './bytes.js'
import {
  bitLength,
  isProbablePrime,
  mod,
  modInverse,
  modPow,
  randomBetween,
  randomBits,
  sha1Bin,
  sha256Bin,
} from './crypto.js'
import { packMPI, readMPI, splitype, type FieldType } from './helpers.js'

const KEY_TYPE = '\x00\x00'

export type BitLength = 1024 | 2048

const BIT_LENGTHS: Record<BitLength, { N: number; repeat: number }> = {
  1024: { N: 160, repeat: 40 }, // 40 rounds give 2^-80 confidence
  2048: { N: 224, repeat: 56 },
}

/** DSA domain parameters and key values. Numbers may be bigints or hex strings. */
export interface DSAKeyParams {
  p: bigint | string
  q: bigint | string
  g: bigint | string
  y: bigint | string
  x?: bigint | string | undefined
  type?: BinaryString | undefined
}

export interface DSAOptions {
  /** Modulus size in bits. OTR v2/v3 peers only accept 1024. Default 1024. */
  bit_length?: BitLength | undefined
  /** Do not reuse cached domain parameters for the next key. */
  nocache?: boolean | undefined
}

interface Domain {
  p: bigint
  q: bigint
  g: bigint
}

const domainCache = new Map<BitLength, Domain>()

const toBigint = (v: bigint | string): bigint =>
  typeof v === 'bigint' ? v : BigInt('0x' + v.replace(/^0x/i, ''))

/** Yields to the event loop so long computations don't freeze a UI. */
const yieldToEventLoop = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 0))

// follows https://golang.org/src/crypto/dsa/dsa.go
function* domainSteps(bitLen: BitLength): Generator<void, Domain> {
  const { N, repeat } = BIT_LENGTHS[bitLen]
  const lm1 = 1n << BigInt(bitLen - 1)
  for (;;) {
    yield
    const q = randomBits(N, true) | 1n
    if (!isProbablePrime(q, repeat)) continue

    for (let counter = 0; counter < 4 * bitLen; counter++) {
      if (counter % 16 === 0) yield
      let p = randomBits(bitLen, true) | 1n
      p -= mod(p, q) - 1n
      if (p < lm1) continue
      if (!isProbablePrime(p, repeat)) continue

      const e = (p - 1n) / q
      for (let h = 2n; ; h++) {
        const g = modPow(h, e, p)
        if (g !== 1n) return { p, q, g }
      }
    }
  }
}

function runSync<T>(gen: Generator<void, T>): T {
  for (;;) {
    const step = gen.next()
    if (step.done) return step.value
  }
}

async function runAsync<T>(gen: Generator<void, T>): Promise<T> {
  for (;;) {
    const step = gen.next()
    if (step.done) return step.value
    await yieldToEventLoop()
  }
}

function checkBitLength(bitLen: number): BitLength {
  if (bitLen !== 1024 && bitLen !== 2048) throw new Error('Unsupported bit length.')
  return bitLen
}

export class DSA {
  p: bigint
  q: bigint
  g: bigint
  y: bigint
  x: bigint | undefined
  type: BinaryString

  /**
   * `new DSA()` generates a fresh 1024-bit key synchronously (this can take a
   * few seconds; prefer {@link DSA.generate} in UIs). `new DSA(params)` wraps
   * existing key values.
   */
  constructor(params?: DSAKeyParams | null, opts: DSAOptions = {}) {
    if (params) {
      this.p = toBigint(params.p)
      this.q = toBigint(params.q)
      this.g = toBigint(params.g)
      this.y = toBigint(params.y)
      this.x = params.x === undefined ? undefined : toBigint(params.x)
      this.type = params.type ?? KEY_TYPE
      return
    }
    const bitLen = checkBitLength(opts.bit_length ?? 1024)
    let domain = domainCache.get(bitLen)
    if (!domain) {
      domain = runSync(domainSteps(bitLen))
      if (!opts.nocache) domainCache.set(bitLen, domain)
    }
    const key = DSA.#fromDomain(domain)
    this.p = key.p
    this.q = key.q
    this.g = key.g
    this.y = key.y
    this.x = key.x
    this.type = KEY_TYPE
  }

  static #fromDomain(domain: Domain): Required<Pick<DSA, 'p' | 'q' | 'g' | 'y'>> & { x: bigint } {
    const x = randomBetween(0n, domain.q)
    return { ...domain, x, y: modPow(domain.g, x, domain.p) }
  }

  /**
   * Generates a key without blocking the event loop for the whole
   * computation (it yields between prime candidates).
   */
  static async generate(opts: DSAOptions = {}): Promise<DSA> {
    const bitLen = checkBitLength(opts.bit_length ?? 1024)
    let domain = domainCache.get(bitLen)
    if (!domain) {
      domain = await runAsync(domainSteps(bitLen))
      if (!opts.nocache) domainCache.set(bitLen, domain)
    }
    return new DSA(DSA.#fromDomain(domain))
  }

  /** Public key in OTR wire format (type + p, q, g, y MPIs). */
  packPublic(): BinaryString {
    return this.type + packMPI(this.p) + packMPI(this.q) + packMPI(this.g) + packMPI(this.y)
  }

  /** Base64 export of the private key; restore it with {@link DSA.parsePrivate}. */
  packPrivate(): string {
    return binToBase64(this.packPublic() + packMPI(this.#privateKey()))
  }

  #privateKey(): bigint {
    if (this.x === undefined) throw new Error('This is a public key; the private value x is missing.')
    return this.x
  }

  // https://www.imperialviolet.org/2013/06/15/suddendeathentropy.html
  #generateNonce(m: BinaryString): bigint {
    const shift = BigInt(256 - bitLength(this.q))
    for (;;) {
      const priv = bigintToBin(this.#privateKey())
      const rand = bigintToBin(randomBits(256))
      const k = binToBigint(sha256Bin(priv, m, rand)) >> shift
      if (k > 0n && k < this.q) return k
    }
  }

  /** Signs a hash `m` (binary string); returns `[r, s]`. */
  sign(m: BinaryString): [bigint, bigint] {
    const x = this.#privateKey()
    const b = binToBigint(m)
    for (;;) {
      const k = this.#generateNonce(m)
      const r = mod(modPow(this.g, k, this.p), this.q)
      if (r === 0n) continue
      const s = mod(modInverse(k, this.q) * (b + x * r), this.q)
      if (s === 0n) continue
      return [r, s]
    }
  }

  /** Lowercase hex SHA-1 fingerprint, as shown by OTR clients. */
  fingerprint(): string {
    let pk = this.packPublic()
    if (this.type === KEY_TYPE) pk = pk.slice(2)
    return binToHex(sha1Bin(pk))
  }

  /** A copy of this key without the private value. */
  publicKey(): DSA {
    return new DSA({ p: this.p, q: this.q, g: this.g, y: this.y, type: this.type })
  }

  static parsePublic(str: BinaryString, priv = false): DSA {
    const fields: FieldType[] = ['SHORT', 'MPI', 'MPI', 'MPI', 'MPI']
    if (priv) fields.push('MPI')
    const parts = splitype(fields, str)
    const [type, p, q, g, y, x] = parts as [string, string, string, string, string, string?]
    return new DSA({
      type,
      p: readMPI(p),
      q: readMPI(q),
      g: readMPI(g),
      y: readMPI(y),
      x: priv && x !== undefined ? readMPI(x) : undefined,
    })
  }

  /**
   * Restores a private key exported with {@link DSA#packPrivate}, or, when
   * `libotr` is true, the first key of a libotr `otr.private_key` file.
   */
  static parsePrivate(str: string, libotr = false): DSA {
    if (!libotr) return DSA.parsePublic(base64ToBin(str), true)
    const keys = parseLibotr(tokenize(str))
    const first = Array.isArray(keys) ? keys[0] : undefined
    const pk = isLibotrObject(first) ? first['private-key'] : undefined
    const params = isLibotrObject(pk) ? pk['dsa'] : undefined
    if (!isLibotrObject(params)) throw new Error('No DSA private key found.')
    const read = (k: string): bigint => {
      const v = params[k]
      if (typeof v !== 'bigint') throw new Error(`Missing "${k}" in DSA private key.`)
      return v
    }
    return new DSA({ p: read('p'), q: read('q'), g: read('g'), y: read('y'), x: read('x') })
  }

  static verify(key: DSA, m: BinaryString, r: bigint, s: bigint): boolean {
    if (!(r > 0n && r < key.q) || !(s > 0n && s < key.q)) return false
    const hm = binToBigint(m)
    const w = modInverse(s, key.q)
    const u1 = modPow(key.g, (hm * w) % key.q, key.p)
    const u2 = modPow(key.y, (r * w) % key.q, key.p)
    return ((u1 * u2) % key.p) % key.q === r
  }
}

// --- libotr private key files (S-expressions) ---

interface Token {
  type: string
  val: (Token | string)[]
}

function tokenize(input: string): Token {
  const start = input.indexOf('(')
  const end = input.lastIndexOf(')')
  if (start < 0 || end < 0) throw new Error('Malformed S-Expression')

  let str = input.slice(start + 1, end)
  const splt = str.search(/\s/)
  const obj: Token = { type: str.slice(0, splt), val: [] }

  str = str.slice(splt + 1)
  let s = str.indexOf('(')
  if (s < 0) {
    obj.val.push(str)
    return obj
  }
  while (s > -1) {
    let i = s + 1
    for (let open = 1, close = 0; i < str.length && close < open; i++) {
      if (str[i] === '(') open++
      if (str[i] === ')') close++
    }
    obj.val.push(tokenize(str.slice(s, i)))
    str = str.slice(i)
    s = str.indexOf('(')
  }
  return obj
}

type LibotrValue = bigint | string | LibotrObject | LibotrValue[]
interface LibotrObject {
  [k: string]: LibotrValue
}

function isLibotrObject(v: LibotrValue | undefined): v is LibotrObject {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function parseLibotr(tok: Token): LibotrObject | LibotrValue[] {
  if (!tok.type) throw new Error('Parse error.')
  if (tok.type === 'privkeys') {
    return tok.val.filter((v): v is Token => typeof v !== 'string').map(parseLibotr)
  }
  const out: LibotrObject = {}
  for (const item of tok.val) {
    if (typeof item === 'string') continue
    const first = item.val[0]
    let val: LibotrValue
    if (typeof first === 'string') {
      val = first
      const t = first.trim()
      if (t.startsWith('#')) val = BigInt('0x' + t.slice(1, t.lastIndexOf('#')))
    } else {
      val = parseLibotr(item)
    }
    out[item.type] = val
  }
  return out
}
