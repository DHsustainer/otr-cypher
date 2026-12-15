/** Classification and reassembly of incoming OTR messages. */
import { type BinaryString, base64ToBin } from './bytes.js'
import { CONST } from './const.js'
import { packINT, unpackSHORT } from './helpers.js'

export interface FragmentState {
  s: string
  k: number
  n: number
}

/** The parts of an OTR session the parser needs. */
export interface ParseContext {
  fragment: FragmentState
  ALLOW_V2: boolean
  ALLOW_V3: boolean
  ERROR_START_AKE: boolean
  sendQueryMsg(): void
  checkInstanceTags(it: BinaryString): boolean
}

export type ParsedMessage =
  | { cls: 'query'; ver: BinaryString[] }
  | { cls: 'error'; msg: string }
  | {
      cls: 'ake' | 'data' | undefined
      version: BinaryString
      type: BinaryString
      msg: BinaryString
      instance_tags: BinaryString | undefined
    }
  | { cls?: undefined; msg: string; ver?: BinaryString[] }

const WHITESPACE_TAGS: Record<string, BinaryString> = {
  [CONST.WHITESPACE_TAG_V2]: CONST.OTR_VERSION_2,
  [CONST.WHITESPACE_TAG_V3]: CONST.OTR_VERSION_3,
}

const QUERY_VERSIONS: Record<string, BinaryString> = {
  '2': CONST.OTR_VERSION_2,
  '3': CONST.OTR_VERSION_3,
}

export function initFragment(otr: ParseContext): void {
  otr.fragment = { s: '', k: 0, n: 0 }
}

export function parseMsg(otr: ParseContext, input: string): ParsedMessage | undefined {
  const ver: BinaryString[] = []
  let msg = input

  const start = msg.indexOf(CONST.OTR_TAG)
  if (start < 0) {
    initFragment(otr)

    // whitespace tags
    let ind = msg.indexOf(CONST.WHITESPACE_TAG)
    if (ind >= 0) {
      const chars = msg.split('')
      chars.splice(ind, 16)
      while (ind < chars.length) {
        const tag = chars.slice(ind, ind + 8).join('')
        const v = Object.hasOwn(WHITESPACE_TAGS, tag) ? WHITESPACE_TAGS[tag] : undefined
        if (v !== undefined) {
          chars.splice(ind, 8)
          ver.push(v)
          continue
        }
        ind += 8
      }
      msg = chars.join('')
    }
    return { msg, ver }
  }

  let ind = start + CONST.OTR_TAG.length
  const com = msg[ind]

  // message fragment
  if (com === ',' || com === '|') {
    return msgFragment(otr, msg.slice(ind + 1), com === '|')
  }

  initFragment(otr)

  // query message
  if (com === '?' || com === 'v') {
    if (com === '?') {
      ver.push(CONST.OTR_VERSION_1)
      ind += 1
    }
    const qs = msg.slice(ind + 1)
    const qi = qs.indexOf('?')
    if (qi >= 1 && msg[ind] === 'v') {
      for (const q of qs.slice(0, qi)) {
        const v = Object.hasOwn(QUERY_VERSIONS, q) ? QUERY_VERSIONS[q] : undefined
        if (v !== undefined) ver.push(v)
      }
    }
    return { cls: 'query', ver }
  }

  // otr message
  if (com === ':') {
    ind += 1
    const header = msg.slice(ind, ind + 4)
    if (header.length < 4) return { msg }
    const info = base64ToBin(header)

    const version = info.slice(0, 2)
    const type = info.slice(2)

    // versions 2 and 3 are supported
    const v = unpackSHORT(version)
    if (!((v === 2 && otr.ALLOW_V2) || (v === 3 && otr.ALLOW_V3))) return { msg }

    ind += 4
    const end = msg.slice(ind).indexOf('.')
    if (end < 0) return { msg }

    let body = base64ToBin(msg.slice(ind, ind + end))

    let instance_tags: BinaryString | undefined
    if (version === CONST.OTR_VERSION_3) {
      instance_tags = body.slice(0, 8)
      body = body.slice(8)
    }

    let cls: 'ake' | 'data' | undefined
    if (['\x02', '\x0a', '\x11', '\x12'].includes(type)) cls = 'ake'
    else if (type === '\x03') cls = 'data'

    return { version, type, msg: body, cls, instance_tags }
  }

  // error message
  if (msg.slice(ind, ind + 7) === ' Error:') {
    if (otr.ERROR_START_AKE) otr.sendQueryMsg()
    return { msg: msg.slice(ind + 7), cls: 'error' }
  }

  return { msg }
}

function msgFragment(otr: ParseContext, input: string, v3: boolean): ParsedMessage | undefined {
  const parts = input.split(',')

  // instance tags
  if (v3) {
    const its = (parts.shift() ?? '').split('|')
    const theirIt = packINT(parseInt(its[0] ?? '', 16))
    const ourIt = packINT(parseInt(its[1] ?? '', 16))
    if (otr.checkInstanceTags(theirIt + ourIt)) return // ignore
  }

  if (parts.length < 4) return
  const k = parseInt(parts[0] ?? '', 10)
  const n = parseInt(parts[1] ?? '', 10)
  if (Number.isNaN(k) || Number.isNaN(n)) return
  const piece = parts[2] ?? ''

  if (n < k || n === 0 || k === 0) {
    initFragment(otr)
    return
  }

  if (k === 1) {
    otr.fragment = { k: 1, n, s: piece }
  } else if (n === otr.fragment.n && k === otr.fragment.k + 1) {
    otr.fragment.s += piece
    otr.fragment.k += 1
  } else {
    initFragment(otr)
  }

  if (n === k) {
    const full = otr.fragment.s
    initFragment(otr)
    return parseMsg(otr, full)
  }
  return
}
