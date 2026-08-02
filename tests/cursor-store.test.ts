import { describe, expect, it, vi } from "vitest";

import { CursorStore } from "../src/cursors/cursor-store.js";

describe("CursorStore", () => {
  it("binds opaque one-time cursors to an authorization context and operation", () => {
    const store = new CursorStore();
    const cursor = store.create("search", "tenant-a", { nextLink: "secret" });

    expect(cursor).not.toContain("secret");
    expect(() => store.consume("search", "tenant-b", cursor)).toThrow(
      /another authorization context/i,
    );
    expect(store.consume("search", "tenant-a", cursor)).toEqual({
      nextLink: "secret",
    });
    expect(() => store.consume("search", "tenant-a", cursor)).toThrow(
      /already used/i,
    );
  });

  it("does not burn a cursor when operation-specific validation fails", () => {
    const store = new CursorStore();
    const cursor = store.create("search", "tenant-a", { query: "alpha" });

    expect(() =>
      store.consume<{ query: string }>("search", "tenant-a", cursor, () => {
        throw new Error("filters do not match");
      }),
    ).toThrow(/filters do not match/i);
    expect(store.consume("search", "tenant-a", cursor)).toEqual({
      query: "alpha",
    });
  });

  it("expires cursors", () => {
    vi.useFakeTimers();
    const store = new CursorStore(100);
    const cursor = store.create("search", "tenant-a", { page: 2 });
    vi.advanceTimersByTime(101);
    expect(() => store.consume("search", "tenant-a", cursor)).toThrow(
      /expired/i,
    );
    vi.useRealTimers();
  });
});
