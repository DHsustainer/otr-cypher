/** Socialist Millionaires' Protocol (SMP) state machine. */
import { type BinaryString, binToBigint, binToUtf8, hexToBin } from './bytes.js'
import { CONST, G, N, N_MINUS_2, Q } from './const.js'
import { divMod, mod, modPow, sha256Bin } from './crypto.js'
import { Emitter } from './events.js'
import {
  checkGroup,
  multPowMod,
  packBytes,
  packINT,
  packMPIs,
  packTLV,
  randomExponent,
  readLen,
  smpHash,
  unpackMPIs,
  zkp,
} from './helpers.js'

export interface SMRequirements {
  ssid: BinaryString
  our_fp: string
  their_fp: string
  debug?: boolean | undefined
}

export interface SMEvents {
  question: (question: string | undefined) => void
  trust: (trusted: boolean, side: 'answered' | 'asked') => void
  abort: () => void
  send: (ssid: BinaryString, tlv: BinaryString) => void
}

const EXPECT_STATES: Record<number, number> = {
  2: CONST.SMPSTATE_EXPECT1,
  3: CONST.SMPSTATE_EXPECT2,
  4: CONST.SMPSTATE_EXPECT3,
  5: CONST.SMPSTATE_EXPECT4,
  7: CONST.SMPSTATE_EXPECT1,
}

const computeD = (r: bigint, a: bigint, c: bigint): bigint => mod(r - ((a * c) % Q), Q)
const computeC = (v: number, r: bigint): bigint => smpHash(v, modPow(G, r, N))

export class SM extends Emitter<SMEvents> {
  readonly version = 1
  our_fp: string
  their_fp: string
  ssid: BinaryString
  debug: boolean

  smpstate: number = CONST.SMPSTATE_EXPECT1
  #secret: bigint | null = null

  #a2 = 0n
  #a3 = 0n
  #g2a = 0n
  #g3a = 0n
  #g2 = 0n
  #g3 = 0n
  #g3ao = 0n
  #c2 = 0n
  #c3 = 0n
  #d2 = 0n
  #d3 = 0n
  #p = 0n
  #q = 0n
  #r = 0n
  #QoQ = 0n
  #PoP = 0n

  constructor(reqs: SMRequirements) {
    super()
    this.our_fp = reqs.our_fp
    this.their_fp = reqs.their_fp
    this.ssid = reqs.ssid
    this.debug = !!reqs.debug
    this.init()
  }

  #log(msg: string): void {
    if (this.debug) console.log(msg)
  }

  /** Initial state, also used when aborting. */
  init(): void {
    this.smpstate = CONST.SMPSTATE_EXPECT1
    this.#secret = null
  }

  #makeSecret(our: boolean, secret: BinaryString): void {
    const first = our ? this.our_fp : this.their_fp
    const second = our ? this.their_fp : this.our_fp
    this.#secret = binToBigint(
      sha256Bin(packBytes(this.version, 1), hexToBin(first), hexToBin(second), this.ssid, secret),
    )
  }

  #makeG2s(): void {
    for (;;) {
      this.#a2 = randomExponent()
      this.#a3 = randomExponent()
      this.#g2a = modPow(G, this.#a2, N)
      this.#g3a = modPow(G, this.#a3, N)
      if (checkGroup(this.#g2a, N_MINUS_2) && checkGroup(this.#g3a, N_MINUS_2)) return
    }
  }

  #computeGs(g2a: bigint, g3a: bigint): void {
    this.#g2 = modPow(g2a, this.#a2, N)
    this.#g3 = modPow(g3a, this.#a3, N)
  }

  #computePQ(r: bigint): void {
    this.#p = modPow(this.#g3, r, N)
    this.#q = multPowMod(G, r, this.#g2, this.#secret ?? 0n, N)
  }

  #computeR(): void {
    this.#r = modPow(this.#QoQ, this.#a3, N)
  }

  handleSM(msg: { msg: BinaryString; type: number }): void {
    if (msg.type === 6) {
      this.init()
      this.emit('abort')
      return
    }

    // there was an error
    if (this.smpstate !== EXPECT_STATES[msg.type]) {
      this.abort()
      return
    }

    let send: BinaryString

    switch (this.smpstate) {
      case CONST.SMPSTATE_EXPECT1: {
        this.#log('smp tlv 2')

        let body = msg.msg
        let question: string | undefined
        if (msg.type === 7) {
          const ind = body.indexOf('\x00')
          question = binToUtf8(body.slice(0, ind))
          body = body.slice(ind + 1)
        }

        // 0:g2a, 1:c2, 2:d2, 3:g3a, 4:c3, 5:d3
        if (readLen(body) !== 6) return this.abort()
        const [g2a, c2, d2, g3a, c3, d3] = unpackMPIs(6, body.slice(4)) as [
          bigint, bigint, bigint, bigint, bigint, bigint,
        ]

        if (!checkGroup(g2a, N_MINUS_2) || !checkGroup(g3a, N_MINUS_2)) return this.abort()

        // verify zero-knowledge proofs
        if (!zkp(1, c2, multPowMod(G, d2, g2a, c2, N))) return this.abort()
        if (!zkp(2, c3, multPowMod(G, d3, g3a, c3, N))) return this.abort()

        this.#g3ao = g3a

        this.#makeG2s()

        // proof that the exponents associated with g2a & g3a are known
        const r2 = randomExponent()
        const r3 = randomExponent()
        this.#c2 = computeC(3, r2)
        this.#c3 = computeC(4, r3)
        this.#d2 = computeD(r2, this.#a2, this.#c2)
        this.#d3 = computeD(r3, this.#a3, this.#c3)

        this.#computeGs(g2a, g3a)

        this.smpstate = CONST.SMPSTATE_EXPECT0
        this.emit('question', question)
        return
      }

      case CONST.SMPSTATE_EXPECT2: {
        this.#log('smp tlv 3')

        // 0:g2a, 1:c2, 2:d2, 3:g3a, 4:c3, 5:d3, 6:p, 7:q, 8:cP, 9:d5, 10:d6
        if (readLen(msg.msg) !== 11) return this.abort()
        const m = unpackMPIs(11, msg.msg.slice(4)) as [
          bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint,
        ]
        const [g2a, c2, d2, g3a, c3, d3, p, q, cP, d5, d6] = m

        if (
          !checkGroup(g2a, N_MINUS_2) ||
          !checkGroup(g3a, N_MINUS_2) ||
          !checkGroup(p, N_MINUS_2) ||
          !checkGroup(q, N_MINUS_2)
        )
          return this.abort()

        if (!zkp(3, c2, multPowMod(G, d2, g2a, c2, N))) return this.abort()
        if (!zkp(4, c3, multPowMod(G, d3, g3a, c3, N))) return this.abort()

        this.#g3ao = g3a
        this.#computeGs(g2a, g3a)

        // verify proof of cP
        const t1 = multPowMod(this.#g3, d5, p, cP, N)
        const t2 = (multPowMod(G, d5, this.#g2, d6, N) * modPow(q, cP, N)) % N
        if (!zkp(5, cP, t1, t2)) return this.abort()

        const r4 = randomExponent()
        this.#computePQ(r4)

        // proof that P & Q were generated according to the protocol
        const r5 = randomExponent()
        const r6 = randomExponent()
        const tmp = multPowMod(G, r5, this.#g2, r6, N)
        const ourCP = smpHash(6, modPow(this.#g3, r5, N), tmp)
        const ourD5 = computeD(r5, r4, ourCP)
        const ourD6 = computeD(r6, this.#secret ?? 0n, ourCP)

        this.#QoQ = divMod(this.#q, q, N)
        this.#PoP = divMod(this.#p, p, N)
        this.#computeR()

        // proof that R was generated according to the protocol
        const r7 = randomExponent()
        const tmp2 = modPow(this.#QoQ, r7, N)
        const cR = smpHash(7, modPow(G, r7, N), tmp2)
        const d7 = computeD(r7, this.#a3, cR)

        this.smpstate = CONST.SMPSTATE_EXPECT4

        send = packTLV(
          4,
          packINT(8) + packMPIs([this.#p, this.#q, ourCP, ourD5, ourD6, this.#r, cR, d7]),
        )
        break
      }

      case CONST.SMPSTATE_EXPECT3: {
        this.#log('smp tlv 4')

        // 0:p, 1:q, 2:cP, 3:d5, 4:d6, 5:r, 6:cR, 7:d7
        if (readLen(msg.msg) !== 8) return this.abort()
        const [p, q, cP, d5, d6, r, cR, d7] = unpackMPIs(8, msg.msg.slice(4)) as [
          bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint,
        ]

        if (!checkGroup(p, N_MINUS_2) || !checkGroup(q, N_MINUS_2) || !checkGroup(r, N_MINUS_2))
          return this.abort()

        // verify proof of cP
        const t1 = multPowMod(this.#g3, d5, p, cP, N)
        const t2 = (multPowMod(G, d5, this.#g2, d6, N) * modPow(q, cP, N)) % N
        if (!zkp(6, cP, t1, t2)) return this.abort()

        // verify proof of cR
        const t3 = multPowMod(G, d7, this.#g3ao, cR, N)
        this.#QoQ = divMod(q, this.#q, N)
        const t4 = multPowMod(this.#QoQ, d7, r, cR, N)
        if (!zkp(7, cR, t3, t4)) return this.abort()

        this.#computeR()

        // proof that R was generated according to the protocol
        const r7 = randomExponent()
        const tmp2 = modPow(this.#QoQ, r7, N)
        const ourCR = smpHash(8, modPow(G, r7, N), tmp2)
        const ourD7 = computeD(r7, this.#a3, ourCR)

        send = packTLV(5, packINT(3) + packMPIs([this.#r, ourCR, ourD7]))

        const rab = modPow(r, this.#a3, N)
        const trust = rab === divMod(p, this.#p, N)

        this.emit('trust', trust, 'answered')
        this.init()
        break
      }

      case CONST.SMPSTATE_EXPECT4: {
        this.#log('smp tlv 5')

        // 0:r, 1:cR, 2:d7
        if (readLen(msg.msg) !== 3) return this.abort()
        const [r, cR, d7] = unpackMPIs(3, msg.msg.slice(4)) as [bigint, bigint, bigint]

        if (!checkGroup(r, N_MINUS_2)) return this.abort()

        // verify proof of cR
        const t3 = multPowMod(G, d7, this.#g3ao, cR, N)
        const t4 = multPowMod(this.#QoQ, d7, r, cR, N)
        if (!zkp(8, cR, t3, t4)) return this.abort()

        const rab = modPow(r, this.#a3, N)
        const trust = rab === this.#PoP

        this.emit('trust', trust, 'asked')
        this.init()
        return
      }

      default:
        return
    }

    this.#sendMsg(send)
  }

  #sendMsg(tlv: BinaryString): void {
    this.emit('send', this.ssid, '\x00' + tlv)
  }

  /** `secret` and `question` are binary (UTF-8 encoded) strings. */
  rcvSecret(secret: BinaryString, question?: BinaryString): void {
    this.#log('receive secret')
    if (this.smpstate === CONST.SMPSTATE_EXPECT0) {
      this.#makeSecret(false, secret)
      this.#answer()
    } else {
      this.#makeSecret(true, secret)
      this.#initiate(question)
    }
  }

  #answer(): void {
    this.#log('smp answer')

    const r4 = randomExponent()
    this.#computePQ(r4)

    // proof that P & Q were generated according to the protocol
    const r5 = randomExponent()
    const r6 = randomExponent()
    const tmp = multPowMod(G, r5, this.#g2, r6, N)
    const cP = smpHash(5, modPow(this.#g3, r5, N), tmp)
    const d5 = computeD(r5, r4, cP)
    const d6 = computeD(r6, this.#secret ?? 0n, cP)

    this.smpstate = CONST.SMPSTATE_EXPECT3

    const send =
      packINT(11) +
      packMPIs([this.#g2a, this.#c2, this.#d2, this.#g3a, this.#c3, this.#d3, this.#p, this.#q, cP, d5, d6])
    this.#sendMsg(packTLV(3, send))
  }

  #initiate(question?: BinaryString): void {
    this.#log('smp initiate')

    if (this.smpstate !== CONST.SMPSTATE_EXPECT1) {
      // abort + restart, keeping the secret that was just set
      const secret = this.#secret
      this.abort()
      this.#secret = secret
    }

    this.#makeG2s()

    // proof that the exponents associated with g2a & g3a are known
    const r2 = randomExponent()
    const r3 = randomExponent()
    this.#c2 = computeC(1, r2)
    this.#c3 = computeC(2, r3)
    this.#d2 = computeD(r2, this.#a2, this.#c2)
    this.#d3 = computeD(r3, this.#a3, this.#c3)

    this.smpstate = CONST.SMPSTATE_EXPECT2

    let send = ''
    let type = 2
    if (question) {
      send += question + '\x00'
      type = 7
    }
    send += packINT(6) + packMPIs([this.#g2a, this.#c2, this.#d2, this.#g3a, this.#c3, this.#d3])
    this.#sendMsg(packTLV(type, send))
  }

  abort(): void {
    this.init()
    this.#sendMsg(packTLV(6, ''))
    this.emit('abort')
  }
}
