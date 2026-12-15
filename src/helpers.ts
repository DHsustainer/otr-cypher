/** Wire-format packing and protocol math shared by the OTR state machines. */
import { type BinaryString, bigintToBin, binToBase64, binToBigint } from './bytes.js'
import { hmacSha1, hmacSha256, multPowMod, randomBits, sha1Bin, sha256Bin } from './crypto.js'

/** Byte lengths of fixed-size OTR data types. */
const DTS = {
  BYTE: 1,
  SHORT: 2,
  INT: 4,
  CTR: 8,
  MAC: 20,
  SIG: 40,
} as const

export type FieldType = keyof typeof DTS | 'DATA' | 'MPI' | 'PUBKEY'

const WRAPPER_BEGIN = '?OTR'
const WRAPPER_END = '.'

/** Big-endian unsigned integer of `bytes` bytes. */
export function packBytes(val: number, bytes: number): BinaryString {
  let out = ''
  let v = val
  for (let i = 0; i < bytes; i++) {
    out = String.fromCharCode(v % 256) + out
    v = Math.floor(v / 256)
  }
  return out
}

export function unpack(bin: BinaryString): number {
  let val = 0
  for (let i = 0; i < bin.length; i++) val = val * 256 + bin.charCodeAt(i)
  return val
}

export const packINT = (n: number): BinaryString => packBytes(n, DTS.INT)
export const packSHORT = (n: number): BinaryString => packBytes(n, DTS.SHORT)
export const unpackSHORT = (bin: BinaryString): number => unpack(bin.slice(0, 2))
export const readLen = (bin: BinaryString): number => unpack(bin.slice(0, 4))

export function padCtr(ctr: BinaryString): BinaryString {
  return ctr + '\x00'.repeat(8)
}

/** 16-byte AES-CTR initial block: 8-byte counter followed by 8 zero bytes. */
export function packCtr(n: number): BinaryString {
  return padCtr(packBytes(n, DTS.CTR))
}

export function unpackCtr(bin: BinaryString): number {
  return unpack(bin.slice(0, 8))
}

export function packData(d: BinaryString): BinaryString {
  return packINT(d.length) + d
}

export function packMPI(n: bigint): BinaryString {
  return packData(bigintToBin(n))
}

export function packMPIs(arr: bigint[]): BinaryString {
  return arr.map(packMPI).join('')
}

/** Reads the value of a length-prefixed DATA field. */
export function readData(bin: BinaryString): BinaryString {
  return bin.slice(4, 4 + readLen(bin))
}

export function readMPI(bin: BinaryString): bigint {
  return binToBigint(readData(bin))
}

export function packTLV(type: number, value: BinaryString): BinaryString {
  return packSHORT(type) + packSHORT(value.length) + value
}

/** First `n` bits starting at bit `start` (both multiples of 8). */
export function mask(bytes: BinaryString, start: number, n: number): BinaryString {
  return bytes.slice(start / 8, start / 8 + n / 8)
}

/** Splits `msg` into consecutive fields of the given types. */
export function splitype(types: FieldType[], msg: BinaryString): BinaryString[] {
  const data: BinaryString[] = []
  let rest = msg
  for (const t of types) {
    let str: BinaryString
    switch (t) {
      case 'PUBKEY':
        str = splitype(['SHORT', 'MPI', 'MPI', 'MPI', 'MPI'], rest).join('')
        break
      case 'DATA':
      case 'MPI':
        str = rest.slice(0, readLen(rest) + 4)
        break
      default:
        str = rest.slice(0, DTS[t])
    }
    data.push(str)
    rest = rest.slice(str.length)
  }
  return data
}

export function unpackMPIs(count: number, bin: BinaryString): bigint[] {
  return splitype(Array<FieldType>(count).fill('MPI'), bin).map(readMPI)
}

export function randomExponent(): bigint {
  return randomBits(1536)
}

export function smpHash(version: number, a: bigint, b?: bigint): bigint {
  const parts = [packBytes(version, DTS.BYTE), packMPI(a)]
  if (b !== undefined) parts.push(packMPI(b))
  return binToBigint(sha256Bin(...parts))
}

/** Zero-knowledge proof check: c === H(v, d, e). */
export function zkp(v: number, c: bigint, d: bigint, e?: bigint): boolean {
  return c === smpHash(v, d, e)
}

export { multPowMod }

/** 2 <= g <= N-2 */
export function checkGroup(g: bigint, nMinus2: bigint): boolean {
  return g >= 2n && g <= nMinus2
}

export function h1(b: BinaryString, secbytes: BinaryString): BinaryString {
  return sha1Bin(b, secbytes)
}

export function h2(b: BinaryString, secbytes: BinaryString): BinaryString {
  return sha256Bin(b, secbytes)
}

/** HMAC-SHA256 truncated to 160 bits (AKE). */
export function makeMac(data: BinaryString, key: BinaryString): BinaryString {
  return mask(hmacSha256(key, data), 0, 160)
}

/** HMAC-SHA1 (data messages). */
export function make1Mac(data: BinaryString, key: BinaryString): BinaryString {
  return hmacSha1(key, data)
}

export type WrapResult = { error: string } | { error: null; msg: string | string[] }

/** Base64-wraps an OTR message and fragments it if `fs` is set. */
export function wrapMsg(
  msg: BinaryString,
  fs: number,
  v3: boolean,
  ourIt: BinaryString,
  theirIt: BinaryString,
): WrapResult {
  const wrapped = WRAPPER_BEGIN + ':' + binToBase64(msg) + WRAPPER_END

  const its = v3 ? '|' + readLen(ourIt).toString(16) + '|' + readLen(theirIt).toString(16) : ''

  if (!fs) return { error: null, msg: wrapped }

  const n = Math.ceil(wrapped.length / fs)
  if (n > 65535) return { error: 'Too many fragments' }
  if (n === 1) return { error: null, msg: wrapped }

  const frags: string[] = []
  for (let k = 1; k <= n; k++) {
    const frag = wrapped.slice((k - 1) * fs, k * fs)
    frags.push(WRAPPER_BEGIN + its + ',' + k + ',' + n + ',' + frag + ',')
  }
  return { error: null, msg: frags }
}
