/**
 * Byte-level helpers.
 *
 * OTR's wire format is binary. Internally this library keeps binary data as
 * "binary strings" (one char per byte, code points 0x00–0xff), the same
 * representation the 0.x releases used, so protocol code stays a faithful
 * port. These helpers convert at the boundaries with `Uint8Array`, UTF-8,
 * Base64 and hex.
 */

/** A string where every char code is a single byte (0x00–0xff). */
export type BinaryString = string

export function binToBytes(bin: BinaryString): Uint8Array {
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) {
    const code = bin.charCodeAt(i)
    if (code > 0xff) throw new RangeError('Not a binary string.')
    out[i] = code
  }
  return out
}

export function bytesToBin(bytes: Uint8Array): BinaryString {
  let out = ''
  // chunked to stay below the argument limit of String.fromCharCode
  for (let i = 0; i < bytes.length; i += 0x8000) {
    out += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  }
  return out
}

const encoder = new TextEncoder()
const decoder = new TextDecoder()

export function utf8ToBin(text: string): BinaryString {
  return bytesToBin(encoder.encode(text))
}

export function binToUtf8(bin: BinaryString): string {
  return decoder.decode(binToBytes(bin))
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
const B64_LOOKUP = new Map<string, number>([...B64].map((c, i) => [c, i]))

export function binToBase64(bin: BinaryString): string {
  let out = ''
  for (let i = 0; i < bin.length; i += 3) {
    const a = bin.charCodeAt(i)
    const b = i + 1 < bin.length ? bin.charCodeAt(i + 1) : 0
    const c = i + 2 < bin.length ? bin.charCodeAt(i + 2) : 0
    const n = (a << 16) | (b << 8) | c
    out += B64[(n >> 18) & 63]
    out += B64[(n >> 12) & 63]
    out += i + 1 < bin.length ? B64[(n >> 6) & 63] : '='
    out += i + 2 < bin.length ? B64[n & 63] : '='
  }
  return out
}

/**
 * Lenient Base64 decoder: characters outside the alphabet are skipped and
 * missing padding is tolerated, matching what peers put on the wire.
 */
export function base64ToBin(b64: string): BinaryString {
  let out = ''
  let acc = 0
  let bits = 0
  for (const ch of b64) {
    if (ch === '=') break
    const v = B64_LOOKUP.get(ch)
    if (v === undefined) continue
    acc = (acc << 6) | v
    bits += 6
    if (bits >= 8) {
      bits -= 8
      out += String.fromCharCode((acc >> bits) & 0xff)
    }
  }
  return out
}

export function binToHex(bin: BinaryString): string {
  let out = ''
  for (let i = 0; i < bin.length; i++) {
    out += bin.charCodeAt(i).toString(16).padStart(2, '0')
  }
  return out
}

export function hexToBin(hex: string): BinaryString {
  if (hex.length % 2 !== 0 || /[^0-9a-f]/i.test(hex)) {
    throw new RangeError('Invalid hex string.')
  }
  let out = ''
  for (let i = 0; i < hex.length; i += 2) {
    out += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16))
  }
  return out
}

/** Big-endian, minimal-length bytes of a non-negative bigint ('' for 0). */
export function bigintToBin(n: bigint, pad = 0): BinaryString {
  if (n < 0n) throw new RangeError('Negative numbers are not supported.')
  let hex = n === 0n ? '' : n.toString(16)
  if (hex.length % 2) hex = '0' + hex
  return hexToBin(hex).padStart(pad, '\x00')
}

export function binToBigint(bin: BinaryString): bigint {
  return bin.length ? BigInt('0x' + binToHex(bin)) : 0n
}

/** Constant-time equality for binary strings of equal length. */
export function constantTimeEqual(a: BinaryString, b: BinaryString): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}
