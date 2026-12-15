import { createRequire } from 'node:module'
import { DSA, OTR } from '../src/index.js'

const require = createRequire(import.meta.url)

/** Minimal surface of an OTR session shared by 0.x and 1.x. */
export interface Session {
  on(event: string, fn: (...args: never[]) => void): unknown
  receiveMsg(msg: string): void
  sendMsg(msg: string): void
  sendQueryMsg(): void
  smpSecret(secret: string, question?: string): void
  sendFile(filename: string): void
  endOtr(cb?: () => void): unknown
  msgstate: number
  REQUIRE_ENCRYPTION: boolean
  ALLOW_V2: boolean
  ALLOW_V3: boolean
  fragment_size: number
  their_priv_pk: { fingerprint(): string } | null
}

interface LegacyBigInt {
  str2bigInt(s: string, base: number): unknown
  bigInt2str(n: unknown, base: number): string
}

export interface LegacyDSAInstance {
  p: unknown
  q: unknown
  g: unknown
  y: unknown
  x: unknown
  packPublic(): string
  packPrivate(): string
  fingerprint(): string
  sign(m: string): [unknown, unknown]
}

interface LegacyDSACtor {
  (obj?: unknown): LegacyDSAInstance
  new (obj?: unknown): LegacyDSAInstance
  parsePrivate(str: string, libotr?: boolean): LegacyDSAInstance
  parsePublic(str: string, priv?: boolean): LegacyDSAInstance
  verify(key: LegacyDSAInstance, m: string, r: unknown, s: unknown): boolean
}

type LegacyOTRCtor = new (opts: { priv: LegacyDSAInstance; fragment_size?: number; debug?: boolean }) => Session

export const legacy = {
  OTR: require('./legacy/lib/otr.js') as LegacyOTRCtor,
  DSA: require('./legacy/lib/dsa.js') as LegacyDSACtor,
  HLP: require('./legacy/lib/helpers.js') as Record<string, (...args: unknown[]) => unknown>,
  BigInt: require('./legacy/vendor/bigint.js') as LegacyBigInt,
  CryptoJS: require('./legacy/vendor/crypto.js') as { enc: { Latin1: { parse(s: string): unknown } } },
  keys: require('./legacy/keys.js') as { userA: LegacyDSAInstance; userB: LegacyDSAInstance },
}

/*
 * 0.x draws the AKE value r with randBigInt(128) and sends it with leading
 * zero bytes stripped. When its top byte is zero (1 in 256 AKEs started by a
 * 0.x peer) 0.x derives a 15-byte AES key that neither libotr nor 1.x can
 * reproduce. Keep that case out of the interop tests so they are
 * deterministic; values whose hex form has odd length (1 in 16) still occur.
 */
export const legacyR = { forceOddHex: false }
{
  const LB = legacy.BigInt as unknown as Record<string, (...a: unknown[]) => unknown>
  const orig = LB['randBigInt']!
  LB['randBigInt'] = (n: unknown, s: unknown): unknown => {
    if (n !== 128) return orig(n, s)
    for (;;) {
      const r = orig(n, s)
      const bits = LB['bitSize']!(r) as number
      // odd-length hex: 121..124 significant bits
      if (legacyR.forceOddHex ? bits > 120 && bits <= 124 : bits > 120) return r
    }
  }
}

export const toLegacyBig = (n: bigint): unknown => legacy.BigInt.str2bigInt(n.toString(16), 16)
export const fromLegacyBig = (n: unknown): bigint => BigInt('0x' + legacy.BigInt.bigInt2str(n, 16))

/** The same long-lived keys, as 1.x DSA objects. */
export const keys = {
  userA: DSA.parsePrivate(legacy.keys.userA.packPrivate()),
  userB: DSA.parsePrivate(legacy.keys.userB.packPrivate()),
}

export type Flavor = 'new' | 'legacy'

export function makeSession(flavor: Flavor, user: 'userA' | 'userB', opts: { fragment_size?: number } = {}): Session {
  if (flavor === 'new') return new OTR({ priv: keys[user], ...opts }) as unknown as Session
  return new legacy.OTR({ priv: legacy.keys[user], ...opts })
}

/** Wires two sessions together like a network would. */
export function connect(a: Session, b: Session): { aUi: string[]; bUi: string[] } {
  const aUi: string[] = []
  const bUi: string[] = []
  a.on('io', ((msg: string) => b.receiveMsg(msg)) as never)
  b.on('io', ((msg: string) => a.receiveMsg(msg)) as never)
  a.on('ui', ((msg: string) => aUi.push(msg)) as never)
  b.on('ui', ((msg: string) => bUi.push(msg)) as never)
  return { aUi, bUi }
}

export function waitFor(cond: () => boolean, timeout = 20_000): Promise<void> {
  const start = Date.now()
  return new Promise((resolve, reject) => {
    const tick = (): void => {
      if (cond()) return resolve()
      if (Date.now() - start > timeout) return reject(new Error('Timed out waiting for condition.'))
      setTimeout(tick, 5)
    }
    tick()
  })
}

export const ENCRYPTED = 1
