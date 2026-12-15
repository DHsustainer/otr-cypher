# Migrating from otr-cypher 0.x to 1.0

1.0 keeps the protocol, the classes (`OTR`, `DSA`), the events and the policies of 0.x. Most applications only need the changes below.

## Installation and loading

- Requires **Node.js ≥ 20.19** or a modern browser through a bundler (Vite, webpack, esbuild…).
- No more `<script>` tags for `bigint.js`, `crypto.js`, `eventemitter.js` and `otr.js`, and no globals: import the package.

```diff
- <script src="build/dep/bigint.js"></script>
- <script src="build/dep/crypto.js"></script>
- <script src="build/dep/eventemitter.js"></script>
- <script src="build/otr.min.js"></script>
+ import { OTR, DSA } from 'otr-cypher'
```

`require('otr-cypher')` still returns `{ OTR, DSA, … }`.

## Keys and fingerprints

Nothing to do. `DSA.parsePrivate(oldKey.packPrivate())` restores 0.x keys with the same fingerprint, and 1.0 exports keys that 0.x can read.

Numbers are now native `bigint`s. If your code read `key.p`, `key.x`… as bigint.js arrays, use them as bigints (or pass hex strings to `new DSA({...})`).

`DSA.parsePrivate(str, true)` (libotr key files) now returns a complete `DSA` instance. In 0.x it returned a plain object whose parser dropped fields such as `q` and `y`.

## Removed

| 0.x | 1.0 |
| --- | --- |
| `DSA.createInWebWorker(opts, cb)` | `await DSA.generate()` (yields to the event loop). Run it in your own Worker if you need it fully off the main thread. |
| `new OTR({ smw: {...} })` (SMP in a web worker) | Removed; SMP runs in-process. |
| `webworker-threads` optional dependency | Not needed. |
| `OTR.HLP`, `OTR.Parse`, `OTR.AKE`, `OTR.SM` internals | Not exported. |
| `trigger(...)` on the emitter | Use `emit(event, ...args)`. |

## Improvements you get

- `endOtr()` returns a `Promise` (the callback still works).
- Typed events: `otr.on('ui', (msg, encrypted) => …)` is checked by TypeScript.
- `DSA#publicKey()` returns a copy without the private value.
- `instance_tag` accepts a number.

## Behaviour fixes

- A data message with a bad MAC no longer advances the receive counter, so a tampered or replayed message can't make later genuine messages fail.
- Restarting SMP while one is in progress keeps the new secret instead of losing it.
- The AKE's revealed key `r` is always sent as 16 bytes, as the spec requires. 0.x occasionally sent 15 bytes, which libotr rejects; 1.0 still accepts 0.x peers except in that rare case (about 1 in 256 AKEs started by a 0.x peer), where the AKE fails and the client must retry, as it would with libotr.
