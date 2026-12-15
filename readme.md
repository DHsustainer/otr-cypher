# otr-cypher

[Off-the-Record Messaging](https://otr.cypherpunks.ca/) (OTR protocol versions 2 and 3) for Node.js and browsers, written in TypeScript.

- **Interoperable**: speaks the same wire protocol as libotr-based clients (Pidgin, Adium, …) and as otr-cypher 0.x.
- **Modern runtime**: ESM and CommonJS builds, bundled type definitions, no globals, no `<script>` ordering.
- **Audited primitives**: SHA-1/SHA-256/HMAC/AES-CTR from [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) and [`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers), native `BigInt` arithmetic and the platform CSPRNG (`crypto.getRandomValues`).
- **Drop-in for 0.x users**: same classes, events and policies; existing private keys and fingerprints keep working. See [MIGRATION.md](./MIGRATION.md).

```sh
npm install otr-cypher
```

Requires Node.js ≥ 20.19 or any modern browser (via your bundler).

## Security note — read this first

OTR v3 dates from 2012. The protocol fixes its own cryptography: 1024-bit DSA identity keys, SHA-1 in the data-message MACs and 1536-bit Diffie–Hellman. otr-cypher implements it faithfully so you can **talk to existing OTR clients**, and it gives you OTR's properties (encryption, authentication, forward secrecy, deniability), but these parameters are below what is recommended for new systems today.

If you do not need interoperability with OTR clients, a modern protocol (for example the Signal protocol / Double Ratchet, or MLS) is a better choice for a new product.

## Quick start

```ts
import { OTR, DSA, CONST } from 'otr-cypher'

// Long-lived identity key: generate once, store it, reuse it.
const myKey = await DSA.generate()
const saved = myKey.packPrivate() // Base64 string
// later: DSA.parsePrivate(saved)

const buddy = new OTR({ priv: myKey, fragment_size: 140, send_interval: 200 })

// message to show to the user
buddy.on('ui', (msg, encrypted, meta) => {
  console.log(encrypted ? '🔒' : '⚠️', msg)
})

// message to send over the network (XMPP, WebSocket, …)
buddy.on('io', (msg, meta) => network.send(msg))

buddy.on('error', (err, severity) => {
  if (severity === 'error') console.error(err)
})

buddy.on('status', (state) => {
  if (state === CONST.STATUS_AKE_SUCCESS) {
    console.log('Encrypted. Their fingerprint:', buddy.their_priv_pk?.fingerprint())
  }
})

// feed everything that arrives from the network
network.onMessage((msg) => buddy.receiveMsg(msg))

// start an encrypted session
buddy.sendQueryMsg()
buddy.sendMsg('Hello!')
```

CommonJS works too:

```js
const { OTR, DSA } = require('otr-cypher')
```

## API

### `new OTR(options)`

| Option | Default | Description |
| --- | --- | --- |
| `priv` | a new key | Long-lived `DSA` key. Generating one is slow; pass a stored key. |
| `fragment_size` | `0` (off) | Split outgoing messages longer than this many characters. |
| `send_interval` | `0` | Milliseconds between outgoing messages (avoids rate limits). |
| `instance_tag` | random | OTR v3 instance tag (number ≥ `0x100` or packed string). Persist it per account. |
| `debug` | `false` | Log protocol steps and send detailed error messages. |

### Methods

| Method | Description |
| --- | --- |
| `receiveMsg(msg, meta?)` | Feed a message received from the network. |
| `sendMsg(msg, meta?)` | Send a user message (encrypted once the session is up). |
| `sendQueryMsg()` | Ask the peer to start OTR. |
| `smpSecret(secret, question?)` | Start or answer the Socialist Millionaires' Protocol. |
| `sendFile(filename)` | Announce a file transfer and obtain the extra symmetric key (v3). |
| `endOtr(cb?)` | End the encrypted session. Returns a `Promise` as well. |
| `OTR.makeInstanceTag()` | Random instance tag (packed). |
| `on / once / off(event, listener)` | Event listeners (typed). |

### Events

| Event | Arguments |
| --- | --- |
| `ui` | `(msg: string, encrypted: boolean, meta)` |
| `io` | `(msg: string, meta)` |
| `error` | `(err: string, severity: 'error' \| 'warn')` |
| `status` | `(state)` — one of `CONST.STATUS_SEND_QUERY`, `STATUS_AKE_INIT`, `STATUS_AKE_SUCCESS`, `STATUS_END_OTR` |
| `smp` | `('question', question?)`, `('trust', trusted: boolean, 'asked' \| 'answered')`, `('abort')` |
| `file` | `('send' \| 'receive', key: string, filename: string)` |

When `status` is `STATUS_END_OTR` and `buddy.msgstate === CONST.MSGSTATE_FINISHED`, the peer closed its side: tell the user and call `endOtr()`.

### Policies

Set per correspondent; defaults shown.

```ts
buddy.ALLOW_V2 = true              // allow protocol version 2
buddy.ALLOW_V3 = true              // allow protocol version 3
buddy.REQUIRE_ENCRYPTION = false   // queue messages until encrypted, never send plaintext
buddy.SEND_WHITESPACE_TAG = false  // advertise OTR support in plaintext messages
buddy.WHITESPACE_START_AKE = false // start the AKE when a whitespace tag arrives
buddy.ERROR_START_AKE = false      // start the AKE when an OTR error arrives
```

### Socialist Millionaires' Protocol (SMP)

Verify that you are talking to the right person with a secret shared out of band:

```ts
buddy.on('smp', (type, data, side) => {
  switch (type) {
    case 'question':
      // the peer started SMP; ask the user and answer
      buddy.smpSecret(askUser(String(data ?? 'Shared secret?')))
      break
    case 'trust':
      console.log(data ? 'Verified ✔' : 'NOT verified ✘', `(${side})`)
      break
    case 'abort':
      console.log('SMP aborted')
      break
  }
})

buddy.smpSecret('ghostbusters', 'Who are you going to call?')
```

Both users should run SMP to establish trust, and again whenever a partner presents a new long-lived key.

### Keys and fingerprints

```ts
const key = await DSA.generate()     // yields to the event loop between prime candidates
const sameKey = new DSA()            // synchronous (blocks for a few seconds)

key.fingerprint()                    // 'a1b2c3…' (hex, as shown by OTR clients)
buddy.their_priv_pk?.fingerprint()   // the peer's, after the AKE

const exported = key.packPrivate()   // Base64, compatible with otr-cypher 0.x
DSA.parsePrivate(exported)

// libotr / Pidgin key files (~/.purple/otr.private_key)
DSA.parsePrivate(fs.readFileSync(path, 'utf8'), true)
```

### Extra symmetric key (file transfers, v3)

```ts
import { binToBytes } from 'otr-cypher'

buddy.on('file', (type, key, filename) => {
  const bytes = binToBytes(key) // 32-byte Uint8Array
  // type === 'send': use it to encrypt `filename` and send it over another channel.
  // type === 'receive': use it to decrypt `filename` when it arrives.
})
buddy.sendFile('report.pdf')
```

## Development

```sh
npm install
npm test          # Vitest, including interoperability tests against otr-cypher 0.0.6
npm run typecheck
npm run build     # dist/ (ESM + CJS + .d.ts)
```

`test/legacy/` keeps the original 0.0.6 implementation. It is used only by the tests, to prove that both versions interoperate (AKE v2/v3, data messages, fragmentation, SMP, extra symmetric keys and key import/export). `test/libotr/` contains a helper to test against libotr 3.2.

## Specs

- [OTR protocol version 3](https://otr.cypherpunks.ca/Protocol-v3-4.1.1.html)
- [OTR protocol version 2](https://otr.cypherpunks.ca/Protocol-v2-3.1.0.html)
- Local copies in `specs/`.

## Credits

Based on [otr.js](https://github.com/arlolra/otr) by Arlo Breault, released under the MPL-2.0. otr-cypher 1.x is a TypeScript rewrite of that implementation.

## Donate

If this package is useful to you, you can support it here:

[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-support-FFDD00?logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/dhsustainer)

## License

[MPL-2.0](./license)
