// Remembers the comparison in this browser tab only. The full case stays in the engine: only its id is kept here,
// because two full cases would not fit in session storage. The analysis never gets any of it.
import type { EarlierRun } from "./compare.ts";

export interface Saved { currentId: string; previous: EarlierRun | null }

const KEY = "exhibit-a";
type Store = Pick<Storage, "getItem" | "setItem" | "removeItem">;

export function save(store: Store, saved: Saved): void {
  const { currentId, previous } = saved;
  store.setItem(KEY, JSON.stringify({
    currentId, previous: previous && { id: previous.id, created_utc: previous.created_utc, claims: previous.claims },
  }));
}

export function load(store: Store): Saved | null {
  try {
    const saved = JSON.parse(store.getItem(KEY) ?? "null");
    return typeof saved?.currentId === "string" ? saved : null;
  } catch {
    return null; // damaged entry: start fresh
  }
}

export const clear = (store: Store): void => store.removeItem(KEY);
