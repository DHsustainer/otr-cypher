/** Minimal typed event emitter (no dependencies, works in Node and browsers). */

type Listeners<E> = { [K in keyof E]: (...args: never[]) => void }

export class Emitter<E extends Listeners<E>> {
  #listeners = new Map<keyof E, Set<E[keyof E]>>()

  on<K extends keyof E>(event: K, listener: E[K]): this {
    let set = this.#listeners.get(event)
    if (!set) {
      set = new Set()
      this.#listeners.set(event, set)
    }
    set.add(listener)
    return this
  }

  once<K extends keyof E>(event: K, listener: E[K]): this {
    const wrapper = ((...args: Parameters<E[K]>) => {
      this.off(event, wrapper)
      listener(...args)
    }) as E[K]
    return this.on(event, wrapper)
  }

  off<K extends keyof E>(event: K, listener?: E[K]): this {
    if (listener === undefined) this.#listeners.delete(event)
    else this.#listeners.get(event)?.delete(listener)
    return this
  }

  removeAllListeners(): this {
    this.#listeners.clear()
    return this
  }

  listenerCount<K extends keyof E>(event: K): number {
    return this.#listeners.get(event)?.size ?? 0
  }

  emit<K extends keyof E>(event: K, ...args: Parameters<E[K]>): boolean {
    const set = this.#listeners.get(event)
    if (!set?.size) return false
    for (const listener of [...set]) listener(...args)
    return true
  }
}
