/** Authenticated Key Exchange (OTR v2/v3 SIGMA-style AKE). */
import { type BinaryString, bigintToBin, binToBigint, bytesToBin, constantTimeEqual } from './bytes.js'
import { CONST, N, N_MINUS_2 } from './const.js'
import { aesCtr, hmacSha256, modPow, randomBytes, sha256Bin } from './crypto.js'
import { DSA } from './dsa.js'
import {
  checkGroup,
  h2,
  makeMac,
  mask,
  packCtr,
  packData,
  packINT,
  packMPI,
  readData,
  readLen,
  readMPI,
  splitype,
  wrapMsg,
} from './helpers.js'
import type { DHKeyPair, OTR } from './otr.js'

function hMac(gx: bigint, gy: bigint, pk: BinaryString, kid: BinaryString, m: BinaryString): BinaryString {
  return hmacSha256(m, packMPI(gx), packMPI(gy), pk, kid)
}

/**
 * otr-cypher 0.x turned `r` into an AES key through a hex round-trip that
 * mangles values whose hex form has an odd length. Reproduce it so sessions
 * with 0.x peers still succeed.
 */
export function legacyKeyFromR(r: bigint): BinaryString {
  const hex = r.toString(16)
  let out = ''
  for (let i = 0; i < hex.length; i += 2) out += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16))
  return out
}

/** AES-128 key from the revealed `r`: the 16-byte value, left-padded. */
function keyFromR(r: BinaryString): BinaryString {
  return r.padStart(16, '\x00')
}

const ZERO_CTR = packCtr(0)

export interface AKEMessage {
  version: BinaryString
  type: BinaryString
  msg: BinaryString
}

export class AKE {
  otr: OTR
  our_dh: DHKeyPair
  our_keyid: number

  their_y: bigint | null = null
  their_keyid: number | null = null
  their_priv_pk: DSA | null = null

  ssid: BinaryString | null = null
  transmittedRS = false
  otr_version: BinaryString | null = null

  #r: BinaryString | null = null
  #myhashed: BinaryString | null = null
  #dhcommit: BinaryString | null = null
  #encrypted: BinaryString | null = null
  #hashed: BinaryString | null = null

  #c: BinaryString | null = null
  #c_prime: BinaryString | null = null
  #m1: BinaryString | null = null
  #m2: BinaryString | null = null
  #m1_prime: BinaryString | null = null
  #m2_prime: BinaryString | null = null

  constructor(otr: OTR) {
    this.otr = otr
    this.our_dh = otr.our_old_dh
    this.our_keyid = otr.our_keyid - 1
  }

  #createKeys(g: bigint): void {
    const s = modPow(g, this.our_dh.privateKey, N)
    const secbytes = packMPI(s)
    this.ssid = mask(h2('\x00', secbytes), 0, 64)
    const tmp = h2('\x01', secbytes)
    this.#c = mask(tmp, 0, 128)
    this.#c_prime = mask(tmp, 128, 128)
    this.#m1 = h2('\x02', secbytes)
    this.#m2 = h2('\x03', secbytes)
    this.#m1_prime = h2('\x04', secbytes)
    this.#m2_prime = h2('\x05', secbytes)
  }

  #verifySignMac(
    mac: BinaryString,
    aesctr: BinaryString,
    m2: BinaryString,
    c: BinaryString,
    theirY: bigint,
    ourDhPk: bigint,
    m1: BinaryString,
  ): { error: string } | { error: null; keyid: number; pub: DSA } {
    if (!constantTimeEqual(mac, makeMac(aesctr, m2))) return { error: 'MACs do not match.' }

    const x = splitype(['PUBKEY', 'INT', 'SIG'], aesCtr(aesctr.slice(4), c, ZERO_CTR))
    const [pk = '', kid = '', sig = ''] = x

    let pub: DSA
    try {
      pub = DSA.parsePublic(pk)
    } catch {
      return { error: 'Cannot parse public key.' }
    }
    const m = hMac(theirY, ourDhPk, pk, kid, m1)
    const r = binToBigint(sig.slice(0, 20))
    const s = binToBigint(sig.slice(20))
    if (!DSA.verify(pub, m, r, s)) return { error: 'Cannot verify signature of m.' }

    return { error: null, keyid: readLen(kid), pub }
  }

  #makeM(theirY: bigint, m1: BinaryString, c: BinaryString, m2: BinaryString): BinaryString {
    const pk = this.otr.priv.packPublic()
    const kid = packINT(this.our_keyid)
    const [r, s] = this.otr.priv.sign(hMac(this.our_dh.publicKey, theirY, pk, kid, m1))
    const msg = pk + kid + bigintToBin(r, 20) + bigintToBin(s, 20)
    const aesctr = packData(aesCtr(msg, c, ZERO_CTR))
    return aesctr + makeMac(aesctr, m2)
  }

  #akeSuccess(version: BinaryString): void {
    this.otr.debugLog('success')
    const otr = this.otr
    const theirY = this.their_y
    if (theirY === null || this.their_keyid === null) return

    if (theirY === this.our_dh.publicKey) {
      otr.error('equal keys - we have a problem.')
      return
    }

    otr.our_old_dh = this.our_dh
    otr.their_priv_pk = this.their_priv_pk

    const sameAsCurrent = this.their_keyid === otr.their_keyid && theirY === otr.their_y
    const sameAsOld = this.their_keyid === otr.their_keyid - 1 && theirY === otr.their_old_y
    if (!(sameAsCurrent || sameAsOld)) {
      otr.their_y = theirY
      otr.their_old_y = null
      otr.their_keyid = this.their_keyid
      // rotate keys
      otr.sessKeys[0] = [otr.newSession(otr.our_dh, theirY), null]
      otr.sessKeys[1] = [otr.newSession(otr.our_old_dh, theirY), null]
    }

    otr.ssid = this.ssid
    otr.transmittedRS = this.transmittedRS
    this.otr_version = version

    otr.authstate = CONST.AUTHSTATE_NONE
    otr.msgstate = CONST.MSGSTATE_ENCRYPTED

    this.#r = null
    this.#myhashed = null
    this.#dhcommit = null
    this.#encrypted = null
    this.#hashed = null

    otr.emit('status', CONST.STATUS_AKE_SUCCESS)
    otr.sendStored()
  }

  handleAKE(message: AKEMessage): void {
    const otr = this.otr
    const version = message.version
    let type: BinaryString
    let send: BinaryString

    switch (message.type) {
      case '\x02': {
        otr.debugLog('d-h key message')
        const [encrypted = '', hashed = ''] = splitype(['DATA', 'DATA'], message.msg)

        if (otr.authstate === CONST.AUTHSTATE_AWAITING_DHKEY) {
          const ourHash = readMPI(this.#myhashed ?? '')
          const theirHash = readMPI(hashed)
          if (ourHash > theirHash) {
            // ignore theirs and resend our commit
            this.sendMsg(version, '\x02', this.#dhcommit ?? '')
            return
          }
          // forget ours
          this.our_dh = otr.dh()
          otr.authstate = CONST.AUTHSTATE_NONE
          this.#r = null
          this.#myhashed = null
        } else if (otr.authstate === CONST.AUTHSTATE_AWAITING_SIG) {
          this.our_dh = otr.dh()
        }

        otr.authstate = CONST.AUTHSTATE_AWAITING_REVEALSIG
        this.#encrypted = encrypted.slice(4)
        this.#hashed = hashed.slice(4)

        type = '\x0a'
        send = packMPI(this.our_dh.publicKey)
        break
      }

      case '\x0a': {
        otr.debugLog('reveal signature message')
        const [gy = ''] = splitype(['MPI'], message.msg)

        if (otr.authstate !== CONST.AUTHSTATE_AWAITING_DHKEY) {
          if (otr.authstate === CONST.AUTHSTATE_AWAITING_SIG) {
            if (this.their_y !== readMPI(gy)) return
          } else {
            return // ignore
          }
        }

        otr.authstate = CONST.AUTHSTATE_AWAITING_SIG
        this.their_y = readMPI(gy)

        // 2 <= g^y <= N-2
        if (!checkGroup(this.their_y, N_MINUS_2)) {
          otr.error('Illegal g^y.')
          return
        }

        this.#createKeys(this.their_y)

        type = '\x11'
        send = packData(this.#r ?? '')
        send += this.#makeM(this.their_y, this.#m1 ?? '', this.#c ?? '', this.#m2 ?? '')

        this.#m1 = null
        this.#m2 = null
        this.#c = null
        break
      }

      case '\x11': {
        otr.debugLog('signature message')
        if (otr.authstate !== CONST.AUTHSTATE_AWAITING_REVEALSIG) return

        const [rData = '', aesctr = '', mac = ''] = splitype(['DATA', 'DATA', 'MAC'], message.msg)
        const r = readData(rData)
        const encrypted = this.#encrypted ?? ''
        const hashed = this.#hashed ?? ''

        // decrypt g^x, accepting the key derivation of 0.x peers too
        const candidates = [keyFromR(r), legacyKeyFromR(binToBigint(r))]
        let gxmpi: BinaryString | null = null
        for (const key of candidates) {
          if (key.length !== 16) continue
          const out = aesCtr(encrypted, key, ZERO_CTR)
          if (constantTimeEqual(hashed, sha256Bin(out))) {
            gxmpi = out
            break
          }
        }
        if (gxmpi === null) {
          otr.error('Hashed g^x does not match.')
          return
        }

        this.their_y = readMPI(gxmpi)

        // 2 <= g^x <= N-2
        if (!checkGroup(this.their_y, N_MINUS_2)) {
          otr.error('Illegal g^x.')
          return
        }

        this.#createKeys(this.their_y)

        const vsm = this.#verifySignMac(
          mac,
          aesctr,
          this.#m2 ?? '',
          this.#c ?? '',
          this.their_y,
          this.our_dh.publicKey,
          this.#m1 ?? '',
        )
        if (vsm.error !== null) {
          otr.error(vsm.error)
          return
        }

        this.their_keyid = vsm.keyid
        this.their_priv_pk = vsm.pub

        send = this.#makeM(this.their_y, this.#m1_prime ?? '', this.#c_prime ?? '', this.#m2_prime ?? '')

        this.#m1 = null
        this.#m2 = null
        this.#m1_prime = null
        this.#m2_prime = null
        this.#c = null
        this.#c_prime = null

        this.sendMsg(version, '\x12', send)
        this.#akeSuccess(version)
        return
      }

      case '\x12': {
        otr.debugLog('data message')
        if (otr.authstate !== CONST.AUTHSTATE_AWAITING_SIG || this.their_y === null) return

        const [aesctr = '', mac = ''] = splitype(['DATA', 'MAC'], message.msg)
        const vsm = this.#verifySignMac(
          mac,
          aesctr,
          this.#m2_prime ?? '',
          this.#c_prime ?? '',
          this.their_y,
          this.our_dh.publicKey,
          this.#m1_prime ?? '',
        )
        if (vsm.error !== null) {
          otr.error(vsm.error)
          return
        }

        this.their_keyid = vsm.keyid
        this.their_priv_pk = vsm.pub

        this.#m1_prime = null
        this.#m2_prime = null
        this.#c_prime = null

        this.transmittedRS = true
        this.#akeSuccess(version)
        return
      }

      default:
        return // ignore
    }

    this.sendMsg(version, type, send)
  }

  sendMsg(version: BinaryString, type: BinaryString, msg: BinaryString): void {
    const otr = this.otr
    const v3 = version === CONST.OTR_VERSION_3
    let send = version + type
    if (v3) send += otr.our_instance_tag + otr.their_instance_tag
    send += msg

    const wrapped = wrapMsg(send, otr.fragment_size, v3, otr.our_instance_tag, otr.their_instance_tag)
    if (wrapped.error !== null) {
      otr.error(wrapped.error)
      return
    }
    otr.io(wrapped.msg)
  }

  initiateAKE(version: BinaryString): void {
    const otr = this.otr
    otr.debugLog('d-h commit message')
    otr.emit('status', CONST.STATUS_AKE_INIT)
    otr.authstate = CONST.AUTHSTATE_AWAITING_DHKEY

    const gxmpi = packMPI(this.our_dh.publicKey)

    // 128-bit key; the top nibble is kept non-zero so that 0.x peers, which
    // re-derive the key from its hex form, compute the same key.
    let r = randomBytes(16)
    while ((r[0] ?? 0) < 0x10) r = randomBytes(16)
    this.#r = bytesToBin(r)

    this.#myhashed = packData(sha256Bin(gxmpi))
    this.#dhcommit = packData(aesCtr(gxmpi, keyFromR(this.#r), ZERO_CTR)) + this.#myhashed

    this.sendMsg(version, '\x02', this.#dhcommit)
  }
}
