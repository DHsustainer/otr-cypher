/** OTR v2/v3 session: message state machine, encryption and key rotation. */
import { AKE } from './ake.js'
import { type BinaryString, binToUtf8, constantTimeEqual, utf8ToBin } from './bytes.js'
import { CONST, G, N, type Status } from './const.js'
import { aesCtr, modPow, randomBits, sha1Bin } from './crypto.js'
import { DSA } from './dsa.js'
import { Emitter } from './events.js'
import {
  h1,
  h2,
  make1Mac,
  mask,
  packCtr,
  packData,
  packINT,
  packMPI,
  packSHORT,
  padCtr,
  readLen,
  readMPI,
  splitype,
  unpackCtr,
  unpackSHORT,
  wrapMsg,
} from './helpers.js'
import { type FragmentState, initFragment, parseMsg } from './parse.js'
import { SM } from './sm.js'

// JavaScript integers
const MAX_INT = Number.MAX_SAFE_INTEGER
const MAX_UINT = 2 ** 31 - 1

export type Severity = 'error' | 'warn'
export type SmpEvent = 'question' | 'trust' | 'abort'

export interface OTREvents {
  /** A message for the user (decrypted, or plaintext). */
  ui: (msg: string, encrypted: boolean, meta: unknown) => void
  /** A message to put on the network. */
  io: (msg: string, meta: unknown) => void
  error: (err: string, severity: Severity) => void
  status: (state: Status) => void
  /**
   * SMP progress: `('question', question?)`, `('trust', trusted, 'answered' | 'asked')`
   * or `('abort')`.
   */
  smp: (type: SmpEvent, data?: string | boolean, side?: 'answered' | 'asked') => void
  /** Extra symmetric key for a file transfer (OTR v3). */
  file: (type: 'send' | 'receive', key: BinaryString, filename: string) => void
}

export interface OTROptions {
  /** Long-lived DSA key. A new one is generated (slowly) when omitted. */
  priv?: DSA | undefined
  /** Maximum size of each outgoing message; larger ones are fragmented. */
  fragment_size?: number | undefined
  /** Milliseconds between outgoing messages. */
  send_interval?: number | undefined
  /** OTR v3 instance tag, as a number or a packed 4-byte string. */
  instance_tag?: number | BinaryString | undefined
  /** Log protocol steps and send detailed error messages. */
  debug?: boolean | undefined
}

export interface DHKeyPair {
  privateKey: bigint
  publicKey: bigint
}

/** Symmetric keys derived from one pair of D-H keys. */
export class DHSession {
  id: BinaryString
  sendenc: BinaryString
  sendmac: BinaryString
  rcvenc: BinaryString
  rcvmac: BinaryString
  rcvmacused = false
  extra_symkey: BinaryString
  send_counter = 0
  rcv_counter = 0

  constructor(ourDh: DHKeyPair, theirY: bigint) {
    const s = modPow(theirY, ourDh.privateKey, N)
    const secbytes = packMPI(s)

    this.id = mask(h2('\x00', secbytes), 0, 64)

    // are we the high or low end of the connection?
    const high = ourDh.publicKey > theirY
    const sendbyte = high ? '\x01' : '\x02'
    const rcvbyte = high ? '\x02' : '\x01'

    this.sendenc = mask(h1(sendbyte, secbytes), 0, 128)
    this.sendmac = sha1Bin(this.sendenc)
    this.rcvenc = mask(h1(rcvbyte, secbytes), 0, 128)
    this.rcvmac = sha1Bin(this.rcvenc)
    this.extra_symkey = h2('\xff', secbytes)
  }
}

type SessionPair = [DHSession | null, DHSession | null]

interface Outgoing {
  msg: string
  meta: unknown
  cb?: (() => void) | undefined
}

interface Stored {
  msg: BinaryString
  meta: unknown
}

function toInstanceTag(tag: number | BinaryString): BinaryString {
  if (typeof tag === 'string') return tag
  if (!Number.isInteger(tag) || tag < 0x100 || tag > 0xffffffff) {
    throw new RangeError('Instance tag must be an integer between 0x100 and 0xffffffff.')
  }
  return packINT(tag)
}

export class OTR extends Emitter<OTREvents> {
  /** Protocol constants (kept for compatibility with 0.x: `OTR.CONST`). */
  static readonly CONST = CONST

  priv: DSA
  fragment_size: number
  send_interval: number
  debug: boolean
  our_instance_tag: BinaryString

  // policy flags
  ALLOW_V2 = true
  ALLOW_V3 = true
  REQUIRE_ENCRYPTION = false
  SEND_WHITESPACE_TAG = false
  WHITESPACE_START_AKE = false
  ERROR_START_AKE = false

  msgstate: number = CONST.MSGSTATE_PLAINTEXT
  authstate: number = CONST.AUTHSTATE_NONE

  /** @internal */ fragment: FragmentState = { s: '', k: 0, n: 0 }

  // their keys
  /** @internal */ their_y: bigint | null = null
  /** @internal */ their_old_y: bigint | null = null
  /** @internal */ their_keyid = 0
  /** The peer's long-lived public key, once the AKE has completed. */
  their_priv_pk: DSA | null = null
  their_instance_tag: BinaryString = '\x00\x00\x00\x00'

  // our keys
  /** @internal */ our_dh: DHKeyPair
  /** @internal */ our_old_dh: DHKeyPair
  /** @internal */ our_keyid = 2

  /** @internal */ sessKeys: [SessionPair, SessionPair] = [
    [null, null],
    [null, null],
  ]

  /** @internal */ storedMgs: Stored[] = []
  /** @internal */ oldMacKeys: BinaryString[] = []
  /** @internal */ sm: SM | null = null
  /** @internal */ ake: AKE
  /** Secure session id of the current session (binary string). */
  ssid: BinaryString | null = null
  /** @internal */ transmittedRS = false
  /** @internal */ receivedPlaintext = false

  #outgoing: Outgoing[] = []
  #sending = false

  constructor(options: OTROptions = {}) {
    super()

    if (options.priv !== undefined && !(options.priv instanceof DSA)) {
      throw new Error('Requires long-lived DSA key.')
    }
    this.priv = options.priv ?? new DSA()

    this.fragment_size = options.fragment_size ?? 0
    if (this.fragment_size < 0) throw new Error('Fragment size must be a positive integer.')

    this.send_interval = options.send_interval ?? 0
    if (this.send_interval < 0) throw new Error('Send interval must be a positive integer.')

    this.our_instance_tag =
      options.instance_tag === undefined ? OTR.makeInstanceTag() : toInstanceTag(options.instance_tag)

    this.debug = !!options.debug

    this.our_dh = this.dh()
    this.our_old_dh = this.dh()
    this.ake = new AKE(this)
    this.init()
  }

  /** Resets the session to plaintext with fresh ephemeral keys. */
  init(): void {
    this.msgstate = CONST.MSGSTATE_PLAINTEXT
    this.authstate = CONST.AUTHSTATE_NONE

    this.ALLOW_V2 = true
    this.ALLOW_V3 = true
    this.REQUIRE_ENCRYPTION = false
    this.SEND_WHITESPACE_TAG = false
    this.WHITESPACE_START_AKE = false
    this.ERROR_START_AKE = false

    initFragment(this)

    this.their_y = null
    this.their_old_y = null
    this.their_keyid = 0
    this.their_priv_pk = null
    this.their_instance_tag = '\x00\x00\x00\x00'

    this.our_dh = this.dh()
    this.our_old_dh = this.dh()
    this.our_keyid = 2

    this.sessKeys = [
      [null, null],
      [null, null],
    ]

    this.storedMgs = []
    this.oldMacKeys = []

    this.sm = null
    this.#akeInit()

    this.receivedPlaintext = false
  }

  #akeInit(): void {
    this.ake = new AKE(this)
    this.transmittedRS = false
    this.ssid = null
  }

  /** @internal */
  debugLog(msg: string): void {
    if (this.debug) console.log(msg)
  }

  /** @internal */
  newSession(ourDh: DHKeyPair, theirY: bigint): DHSession {
    return new DHSession(ourDh, theirY)
  }

  #smInit(): SM {
    if (!this.ssid || !this.their_priv_pk) throw new Error('SMP requires an encrypted session.')
    const sm = new SM({
      ssid: this.ssid,
      our_fp: this.priv.fingerprint(),
      their_fp: this.their_priv_pk.fingerprint(),
      debug: this.debug,
    })
    sm.on('question', (question) => this.emit('smp', 'question', question))
    sm.on('trust', (trusted, side) => this.emit('smp', 'trust', trusted, side))
    sm.on('abort', () => this.emit('smp', 'abort'))
    sm.on('send', (ssid, send) => {
      if (this.ssid !== ssid) return
      const msg = this.prepareMsg(send)
      if (msg) this.io(msg)
    })
    this.sm = sm
    return sm
  }

  /** @internal Queues messages for the `io` event, honouring `send_interval`. */
  io(msg: string | string[], meta?: unknown, cb?: () => void): void {
    const list = Array.isArray(msg) ? msg : [msg]
    list.forEach((m, i) => {
      const last = i === list.length - 1
      // only call back after the last fragment has been sent
      this.#outgoing.push({ msg: m, meta, cb: last ? cb : undefined })
    })
    if (this.#sending) return
    this.#sending = true

    const send = (): void => {
      const elem = this.#outgoing.shift()
      if (!elem) {
        this.#sending = false
        return
      }
      this.emit('io', elem.msg, elem.meta)
      elem.cb?.()
      setTimeout(send, this.send_interval)
    }
    setTimeout(send, 0)
  }

  /** @internal Fresh ephemeral D-H key pair. */
  dh(): DHKeyPair {
    const privateKey = randomBits(320)
    return { privateKey, publicKey: modPow(G, privateKey, N) }
  }

  #rotateOurKeys(): void {
    // reveal old mac keys
    for (const sk of this.sessKeys[1]) {
      if (sk?.rcvmacused) this.oldMacKeys.push(sk.rcvmac)
    }

    this.our_old_dh = this.our_dh
    this.our_dh = this.dh()
    this.our_keyid += 1

    this.sessKeys[1] = [this.sessKeys[0][0], this.sessKeys[0][1]]
    this.sessKeys[0] = [
      this.their_y !== null ? new DHSession(this.our_dh, this.their_y) : null,
      this.their_old_y !== null ? new DHSession(this.our_dh, this.their_old_y) : null,
    ]
  }

  #rotateTheirKeys(theirY: bigint): void {
    this.their_keyid += 1

    // reveal old mac keys
    for (const sk of this.sessKeys) {
      if (sk[1]?.rcvmacused) this.oldMacKeys.push(sk[1].rcvmac)
    }

    this.their_old_y = this.their_y
    this.sessKeys[0][1] = this.sessKeys[0][0]
    this.sessKeys[1][1] = this.sessKeys[1][0]

    this.their_y = theirY
    this.sessKeys[0][0] = new DHSession(this.our_dh, theirY)
    this.sessKeys[1][0] = new DHSession(this.our_old_dh, theirY)
  }

  /** @internal Encrypts a binary message into wire format. */
  prepareMsg(msg: BinaryString, esk?: string): string | string[] | undefined {
    if (this.msgstate !== CONST.MSGSTATE_ENCRYPTED || this.their_keyid === 0) {
      this.notify('Not ready to encrypt.')
      return
    }

    const sessKeys = this.sessKeys[1][0]
    if (!sessKeys) {
      this.notify('Not ready to encrypt.')
      return
    }

    if (sessKeys.send_counter >= MAX_INT) {
      this.notify('Should have rekeyed by now.')
      return
    }
    sessKeys.send_counter += 1

    const ctr = packCtr(sessKeys.send_counter)
    const version = this.ake.otr_version ?? CONST.OTR_VERSION_3
    const v3 = version === CONST.OTR_VERSION_3

    let send = version + '\x03' // version and type
    if (v3) send += this.our_instance_tag + this.their_instance_tag

    send += '\x00' // flags
    send += packINT(this.our_keyid - 1)
    send += packINT(this.their_keyid)
    send += packMPI(this.our_dh.publicKey)
    send += ctr.slice(0, 8)

    if (Math.ceil(msg.length / 8) >= MAX_UINT) {
      this.notify('Message is too long.')
      return
    }

    send += packData(aesCtr(msg, sessKeys.sendenc, ctr))
    send += make1Mac(send, sessKeys.sendmac)
    send += packData(this.oldMacKeys.splice(0).join(''))

    const wrapped = wrapMsg(send, this.fragment_size, v3, this.our_instance_tag, this.their_instance_tag)
    if (wrapped.error !== null) {
      this.notify(wrapped.error)
      return
    }

    // emit extra symmetric key
    if (esk !== undefined) this.emit('file', 'send', sessKeys.extra_symkey, esk)

    return wrapped.msg
  }

  #handleDataMsg(msg: { version: BinaryString; type: BinaryString; msg: BinaryString; instance_tags: BinaryString | undefined }): string | undefined {
    let vt = msg.version + msg.type
    if (this.ake.otr_version === CONST.OTR_VERSION_3) vt += msg.instance_tags ?? ''

    const parts = splitype(['BYTE', 'INT', 'INT', 'MPI', 'CTR', 'DATA', 'MAC', 'DATA'], msg.msg)
    const [flag, senderKeyid = '', recipientKeyid = '', nextDh = '', ctrBin = '', encrypted = '', mac = ''] =
      parts

    // ignore-unreadable flag
    const ign = flag === '\x01'
    const fail = (err: string): undefined => {
      if (!ign) this.error(err)
      return undefined
    }

    if (this.msgstate !== CONST.MSGSTATE_ENCRYPTED || mac.length !== 20) {
      return fail('Received an unreadable encrypted message.')
    }

    const ourKeyid = this.our_keyid - readLen(recipientKeyid)
    const theirKeyid = this.their_keyid - readLen(senderKeyid)

    if (ourKeyid < 0 || ourKeyid > 1) return fail('Not of our latest keys.')
    if (theirKeyid < 0 || theirKeyid > 1) return fail('Not of your latest keys.')

    const theirY = theirKeyid ? this.their_old_y : this.their_y
    if (theirKeyid === 1 && theirY === null) return fail('Do not have that key.')

    const sessKeys = this.sessKeys[ourKeyid as 0 | 1][theirKeyid as 0 | 1]
    if (!sessKeys) return fail('Do not have that key.')

    const ctr = unpackCtr(ctrBin)
    if (ctr <= sessKeys.rcv_counter) return fail('Counter in message is not larger.')

    // verify mac
    vt += parts.slice(0, 6).join('')
    if (!constantTimeEqual(mac, make1Mac(vt, sessKeys.rcvmac))) return fail('MACs do not match.')

    sessKeys.rcv_counter = ctr
    sessKeys.rcvmacused = true

    let out = aesCtr(encrypted.slice(4), sessKeys.rcvenc, padCtr(ctrBin))

    if (!ourKeyid) this.#rotateOurKeys()
    if (!theirKeyid) this.#rotateTheirKeys(readMPI(nextDh))

    // TLVs
    const ind = out.indexOf('\x00')
    if (ind >= 0) {
      this.#handleTLVs(out.slice(ind + 1), sessKeys)
      out = out.slice(0, ind)
    }

    return binToUtf8(out)
  }

  #handleTLVs(input: BinaryString, sessKeys: DHSession): void {
    let tlvs = input
    while (tlvs.length) {
      const type = unpackSHORT(tlvs.slice(0, 2))
      const len = unpackSHORT(tlvs.slice(2, 4))
      const msg = tlvs.slice(4, 4 + len)
      if (msg.length < len) break

      switch (type) {
        case 1:
          // disconnected
          this.msgstate = CONST.MSGSTATE_FINISHED
          this.emit('status', CONST.STATUS_END_OTR)
          break
        case 2:
        case 3:
        case 4:
        case 5:
        case 6:
        case 7: {
          // SMP
          if (this.msgstate !== CONST.MSGSTATE_ENCRYPTED) {
            this.sm?.abort()
            return
          }
          const sm = this.sm ?? this.#smInit()
          sm.handleSM({ msg, type })
          break
        }
        case 8: {
          // extra symmetric key; skip the 4-byte use indicator
          const filename = binToUtf8(msg.slice(4))
          this.emit('file', 'receive', sessKeys.extra_symkey, filename)
          break
        }
      }
      tlvs = tlvs.slice(4 + len)
    }
  }

  /**
   * Starts (or answers) the Socialist Millionaires' Protocol to authenticate
   * the peer with a shared secret. Listen for the `smp` event.
   */
  smpSecret(secret: string, question?: string): void {
    if (this.msgstate !== CONST.MSGSTATE_ENCRYPTED) {
      this.notify('Must be encrypted for SMP.')
      return
    }
    if (typeof secret !== 'string' || secret.length < 1) {
      this.notify('Secret is required.')
      return
    }
    const sm = this.sm ?? this.#smInit()
    sm.rcvSecret(utf8ToBin(secret), question ? utf8ToBin(question) : undefined)
  }

  /** Asks the peer to start an OTR session. */
  sendQueryMsg(): void {
    let msg: string = CONST.OTR_TAG
    const vs = [this.ALLOW_V2 ? '2' : '', this.ALLOW_V3 ? '3' : ''].join('')
    if (vs) msg += 'v' + vs + '?'
    this.io(msg)
    this.emit('status', CONST.STATUS_SEND_QUERY)
  }

  /** Sends a user message, encrypting it when a session is established. */
  sendMsg(text: string, meta?: unknown): void {
    this.#sendBinaryOrText(text, meta)
  }

  #sendBinaryOrText(text: string, meta?: unknown, cb?: () => void): void {
    let msg = text
    if (this.REQUIRE_ENCRYPTION || this.msgstate !== CONST.MSGSTATE_PLAINTEXT) msg = utf8ToBin(msg)

    let out: string | string[] | undefined
    switch (this.msgstate) {
      case CONST.MSGSTATE_PLAINTEXT:
        if (this.REQUIRE_ENCRYPTION) {
          this.storedMgs.push({ msg, meta })
          this.sendQueryMsg()
          return
        }
        if (this.SEND_WHITESPACE_TAG && !this.receivedPlaintext) {
          msg += CONST.WHITESPACE_TAG
          if (this.ALLOW_V3) msg += CONST.WHITESPACE_TAG_V3
          if (this.ALLOW_V2) msg += CONST.WHITESPACE_TAG_V2
        }
        out = msg
        break
      case CONST.MSGSTATE_FINISHED:
        this.storedMgs.push({ msg, meta })
        this.notify('Message cannot be sent at this time.', 'warn')
        return
      case CONST.MSGSTATE_ENCRYPTED:
        out = this.prepareMsg(msg)
        break
      default:
        throw new Error('Unknown message state.')
    }

    if (out) this.io(out, meta, cb)
    else cb?.()
  }

  /** Feeds a message received from the network into the session. */
  receiveMsg(input: string, meta?: unknown): void {
    const msg = parseMsg(this, input)
    if (!msg) return

    let text: string | undefined
    let encrypted = false

    switch (msg.cls) {
      case 'error':
        this.notify(msg.msg)
        return
      case 'ake':
        if (msg.version === CONST.OTR_VERSION_3 && this.checkInstanceTags(msg.instance_tags ?? '')) {
          this.notify('Received a message intended for a different session.', 'warn')
          return
        }
        this.ake.handleAKE(msg)
        return
      case 'data':
        if (msg.version === CONST.OTR_VERSION_3 && this.checkInstanceTags(msg.instance_tags ?? '')) {
          this.notify('Received a message intended for a different session.', 'warn')
          return
        }
        text = this.#handleDataMsg(msg)
        encrypted = true
        break
      case 'query':
        if (this.msgstate === CONST.MSGSTATE_ENCRYPTED) this.#akeInit()
        this.#doAKE(msg.ver)
        break
      default: {
        // plaintext (or an OTR message of an unsupported version)
        if (this.REQUIRE_ENCRYPTION || this.msgstate !== CONST.MSGSTATE_PLAINTEXT) {
          this.notify('Received an unencrypted message.', 'warn')
        }
        // stop sending the whitespace tag
        this.receivedPlaintext = true
        const ver = 'ver' in msg ? msg.ver : undefined
        if (this.WHITESPACE_START_AKE && ver && ver.length > 0) this.#doAKE(ver)
        text = msg.msg
      }
    }

    if (text) this.emit('ui', text, encrypted, meta)
  }

  /** @internal Returns true when the instance tags don't match this session. */
  checkInstanceTags(it: BinaryString): boolean {
    const theirIt = readLen(it.slice(0, 4))
    const ourIt = readLen(it.slice(4, 8))

    if (ourIt && ourIt !== readLen(this.our_instance_tag)) return true

    if (readLen(this.their_instance_tag)) {
      if (readLen(this.their_instance_tag) !== theirIt) return true
    } else {
      if (theirIt < 0x100) return true
      this.their_instance_tag = packINT(theirIt)
    }
    return false
  }

  #doAKE(ver: BinaryString[]): void {
    if (this.ALLOW_V3 && ver.includes(CONST.OTR_VERSION_3)) {
      this.ake.initiateAKE(CONST.OTR_VERSION_3)
    } else if (this.ALLOW_V2 && ver.includes(CONST.OTR_VERSION_2)) {
      this.ake.initiateAKE(CONST.OTR_VERSION_2)
    } else {
      this.notify('OTR conversation requested, but no compatible protocol version found.', 'warn')
    }
  }

  /** @internal Sends an OTR error message to the peer and notifies locally. */
  error(err: string): void {
    const msg = this.debug ? err : 'An OTR error has occurred.'
    this.io('?OTR Error:' + msg)
    this.notify(msg)
  }

  /** @internal */
  notify(err: string, severity: Severity = 'error'): void {
    this.emit('error', err, severity)
  }

  /** @internal Sends messages queued while the session was not encrypted. */
  sendStored(): void {
    for (const elem of this.storedMgs.splice(0)) {
      const msg = this.prepareMsg(elem.msg)
      if (msg) this.io(msg, elem.meta)
    }
  }

  /**
   * Announces a file transfer (OTR v3). The `file` event delivers the extra
   * symmetric key to use for it.
   */
  sendFile(filename: string): void {
    if (this.msgstate !== CONST.MSGSTATE_ENCRYPTED) {
      this.notify('Not ready to encrypt.')
      return
    }
    if (this.ake.otr_version !== CONST.OTR_VERSION_3) {
      this.notify('Protocol v3 required.')
      return
    }
    if (!filename) {
      this.notify('Please specify a filename.')
      return
    }

    const l1name = utf8ToBin(filename)
    if (l1name.length >= 65532) {
      this.notify('Filename is too long.')
      return
    }

    let msg = '\x00' // null byte
    msg += '\x00\x08' // type 8 tlv
    msg += packSHORT(4 + l1name.length)
    msg += '\x00\x00\x00\x01' // use indicator: file
    msg += l1name

    const out = this.prepareMsg(msg, filename)
    if (out) this.io(out)
  }

  /**
   * Ends the encrypted session. Resolves (and calls `cb`) once the
   * disconnect message has been handed to the `io` event.
   */
  endOtr(cb?: () => void): Promise<void> {
    return new Promise((resolve) => {
      const done = (): void => {
        cb?.()
        resolve()
      }
      if (this.msgstate === CONST.MSGSTATE_ENCRYPTED) {
        this.#sendBinaryOrText('\x00\x00\x01\x00\x00', undefined, done)
        this.sm = null
      } else {
        setTimeout(done, 0)
      }
      this.msgstate = CONST.MSGSTATE_PLAINTEXT
      this.receivedPlaintext = false
      this.emit('status', CONST.STATUS_END_OTR)
    })
  }

  /** Random OTR v3 instance tag (>= 0x100), packed as 4 bytes. */
  static makeInstanceTag(): BinaryString {
    for (;;) {
      const num = Number(randomBits(32))
      if (num >= 0x100) return packINT(num)
    }
  }
}

