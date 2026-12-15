import { describe, expect, it } from 'vitest'
import { CONST, OTR } from '../src/index.js'
import { connect, ENCRYPTED, type Flavor, keys, legacyR, makeSession, type Session, waitFor } from './support.js'

const pairs: [Flavor, Flavor][] = [
  ['new', 'new'],
  ['new', 'legacy'],
  ['legacy', 'new'],
]

async function establish(a: Session, b: Session): Promise<void> {
  a.sendQueryMsg()
  await waitFor(() => a.msgstate === ENCRYPTED && b.msgstate === ENCRYPTED)
}

describe.each(pairs)('session %s (A) ↔ %s (B)', (fa, fb) => {
  for (const version of [3, 2] as const) {
    it(`completes the AKE (v${version}) and exchanges messages`, async () => {
      const a = makeSession(fa, 'userA')
      const b = makeSession(fb, 'userB')
      if (version === 2) {
        a.ALLOW_V3 = false
        b.ALLOW_V3 = false
      }
      const { aUi, bUi } = connect(a, b)
      await establish(a, b)

      expect(a.their_priv_pk?.fingerprint()).toBe(keys.userB.fingerprint())
      expect(b.their_priv_pk?.fingerprint()).toBe(keys.userA.fingerprint())

      // several rounds to exercise D-H key rotation in both directions
      const sent: string[] = []
      for (let i = 0; i < 6; i++) {
        const fromA = `A→B ${i} ñandú 🔐`
        const fromB = `B→A ${i} 你好`
        a.sendMsg(fromA)
        b.sendMsg(fromB)
        sent.push(fromA)
        await waitFor(() => bUi.length === i + 1 && aUi.length === i + 1)
      }
      expect(bUi).toEqual(sent)
      expect(aUi[5]).toBe('B→A 5 你好')
    })
  }

  it('fragments large messages', async () => {
    const a = makeSession(fa, 'userA', { fragment_size: 80 })
    const b = makeSession(fb, 'userB', { fragment_size: 80 })
    const { bUi } = connect(a, b)
    await establish(a, b)
    const long = 'x'.repeat(2000) + ' fin'
    a.sendMsg(long)
    await waitFor(() => bUi.length === 1)
    expect(bUi[0]).toBe(long)
  })

  for (const [label, secretA, secretB, expected] of [
    ['matching', 'nuestro secreto', 'nuestro secreto', true],
    ['different', 'nuestro secreto', 'otro secreto', false],
  ] as const) {
    it(`runs SMP with ${label} secrets`, async () => {
      const a = makeSession(fa, 'userA')
      const b = makeSession(fb, 'userB')
      connect(a, b)
      await establish(a, b)

      const results: Record<string, boolean | undefined> = {}
      let question: string | undefined
      b.on('smp', ((type: string, data: unknown) => {
        if (type === 'question') {
          question = data as string
          b.smpSecret(secretB)
        }
        if (type === 'trust') results['b'] = data as boolean
      }) as never)
      a.on('smp', ((type: string, data: unknown) => {
        if (type === 'trust') results['a'] = data as boolean
      }) as never)

      a.smpSecret(secretA, '¿Dónde nos conocimos?')
      await waitFor(() => results['a'] !== undefined && results['b'] !== undefined)
      expect(question).toBe('¿Dónde nos conocimos?')
      expect(results).toEqual({ a: expected, b: expected })
    })
  }

  it('derives the same extra symmetric key for files', async () => {
    const a = makeSession(fa, 'userA')
    const b = makeSession(fb, 'userB')
    connect(a, b)
    await establish(a, b)
    let sendKey = ''
    let rcvKey = ''
    let rcvName = ''
    a.on('file', ((type: string, key: string) => {
      if (type === 'send') sendKey = key
    }) as never)
    b.on('file', ((type: string, key: string, name: string) => {
      if (type === 'receive') {
        rcvKey = key
        rcvName = name
      }
    }) as never)
    a.sendFile('informe-año.pdf')
    await waitFor(() => rcvKey !== '')
    expect(rcvKey).toBe(sendKey)
    expect(rcvKey).toHaveLength(32)
    expect(rcvName).toBe('informe-año.pdf')
  })

  it('ends the session on both sides', async () => {
    const a = makeSession(fa, 'userA')
    const b = makeSession(fb, 'userB')
    connect(a, b)
    await establish(a, b)
    a.endOtr()
    await waitFor(() => b.msgstate === CONST.MSGSTATE_FINISHED)
    expect(a.msgstate).toBe(CONST.MSGSTATE_PLAINTEXT)
  })
})

describe('OTR (1.x API)', () => {
  it('generates instance tags >= 0x100', () => {
    for (let i = 0; i < 50; i++) {
      const tag = OTR.makeInstanceTag()
      expect(tag).toHaveLength(4)
      const n = [...tag].reduce((acc, c) => acc * 256 + c.charCodeAt(0), 0)
      expect(n).toBeGreaterThanOrEqual(0x100)
    }
  })

  it('sends query messages for the allowed versions', async () => {
    const otr = new OTR({ priv: keys.userA })
    const seen: string[] = []
    otr.on('io', (msg) => seen.push(msg))
    otr.sendQueryMsg()
    otr.ALLOW_V2 = false
    otr.sendQueryMsg()
    otr.ALLOW_V2 = true
    otr.ALLOW_V3 = false
    otr.sendQueryMsg()
    await waitFor(() => seen.length === 3)
    expect(seen).toEqual(['?OTRv23?', '?OTRv3?', '?OTRv2?'])
  })

  it('passes plaintext through and reports it', async () => {
    const otr = new OTR({ priv: keys.userA })
    const ui: [string, boolean][] = []
    otr.on('ui', (msg, encrypted) => ui.push([msg, encrypted]))
    otr.receiveMsg('hola')
    expect(ui).toEqual([['hola', false]])
  })

  it('queues messages until encrypted when REQUIRE_ENCRYPTION is set', async () => {
    const a = new OTR({ priv: keys.userA })
    const b = new OTR({ priv: keys.userB })
    a.REQUIRE_ENCRYPTION = true
    const { bUi } = connect(a as unknown as Session, b as unknown as Session)
    const wire: string[] = []
    a.on('io', (msg) => wire.push(msg))
    a.sendMsg('secreto')
    await waitFor(() => bUi.length === 1)
    expect(bUi).toEqual(['secreto'])
    expect(wire.some((m) => m.includes('secreto'))).toBe(false)
  })

  it('starts the AKE from whitespace tags', async () => {
    const a = new OTR({ priv: keys.userA })
    const b = new OTR({ priv: keys.userB })
    a.SEND_WHITESPACE_TAG = true
    b.WHITESPACE_START_AKE = true
    const { bUi } = connect(a as unknown as Session, b as unknown as Session)
    a.sendMsg('hola')
    await waitFor(() => a.msgstate === ENCRYPTED && b.msgstate === ENCRYPTED)
    expect(bUi).toEqual(['hola'])
  })

  it('rejects tampered data messages without desynchronising', async () => {
    const a = new OTR({ priv: keys.userA })
    const b = new OTR({ priv: keys.userB })
    connect(a as unknown as Session, b as unknown as Session)
    await establish(a as unknown as Session, b as unknown as Session)

    const errors: string[] = []
    b.on('error', (err) => errors.push(err))
    const ui: string[] = []
    b.on('ui', (m) => ui.push(m))

    // capture an encrypted message instead of delivering it
    const captured: string[] = []
    a.off('io')
    a.on('io', (msg) => captured.push(msg))
    a.sendMsg('original')
    await waitFor(() => captured.length === 1)

    const msg = captured[0] ?? ''
    const body = msg.slice(5, -1)
    const bytes = Buffer.from(body, 'base64')
    bytes[bytes.length - 30] = (bytes[bytes.length - 30] ?? 0) ^ 1
    b.receiveMsg('?OTR:' + bytes.toString('base64') + '.')
    expect(errors).toContain('An OTR error has occurred.')

    // the genuine message is still accepted afterwards
    b.receiveMsg(msg)
    expect(ui).toEqual(['original'])
  })

  it('resolves endOtr() as a promise', async () => {
    const a = new OTR({ priv: keys.userA })
    const b = new OTR({ priv: keys.userB })
    connect(a as unknown as Session, b as unknown as Session)
    await establish(a as unknown as Session, b as unknown as Session)
    await a.endOtr()
    expect(a.msgstate).toBe(CONST.MSGSTATE_PLAINTEXT)
  })
})

// The peer that receives the query message is the one that starts the AKE.
describe('AKE started by 0.x peers', () => {
  it('accepts r values whose hex form has odd length (0.x key quirk)', async () => {
    legacyR.forceOddHex = true
    try {
      for (let i = 0; i < 5; i++) {
        const a = makeSession('new', 'userA')
        const b = makeSession('legacy', 'userB')
        const { bUi } = connect(a, b)
        await establish(a, b)
        a.sendMsg('impar ' + i)
        await waitFor(() => bUi.length === 1)
        expect(bUi[0]).toBe('impar ' + i)
      }
    } finally {
      legacyR.forceOddHex = false
    }
  })

  it('succeeds repeatedly', async () => {
    for (let i = 0; i < 40; i++) {
      const a = makeSession('new', 'userA')
      const b = makeSession('legacy', 'userB')
      const { bUi } = connect(a, b)
      await establish(a, b)
      a.sendMsg('ping ' + i)
      await waitFor(() => bUi.length === 1)
      expect(bUi[0]).toBe('ping ' + i)
    }
  })
})
