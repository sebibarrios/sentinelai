"use client";

import { useCallback, useEffect, useSyncExternalStore } from "react";

import {
  applyTheme,
  readPreference,
  resolveTheme,
  THEME_STORAGE_KEY,
  type ThemePreference,
} from "@/lib/theme";

const listeners = new Set<() => void>();

function subscribe(listener: () => void) {
  listeners.add(listener);
  const media = window.matchMedia("(prefers-color-scheme: light)");
  const onStorage = (e: StorageEvent) => {
    if (e.key === THEME_STORAGE_KEY) listener(); // another tab changed it
  };
  media.addEventListener("change", listener);
  window.addEventListener("storage", onStorage);
  return () => {
    listeners.delete(listener);
    media.removeEventListener("change", listener);
    window.removeEventListener("storage", onStorage);
  };
}

export function useTheme() {
  // The server can't know the stored preference, so it renders "dark" (the default)
  // and the client takes over after hydration; the boot script already painted the
  // right colors, so nothing visibly changes.
  const preference = useSyncExternalStore(subscribe, readPreference, () => "dark" as const);
  const resolved = useSyncExternalStore(
    subscribe,
    () => resolveTheme(readPreference()),
    () => "dark" as const,
  );

  useEffect(() => applyTheme(preference), [preference, resolved]);

  const setPreference = useCallback((next: ThemePreference) => {
    try {
      localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch {
      // Storage blocked: still switch for this page view.
    }
    applyTheme(next);
    listeners.forEach((listener) => listener());
  }, []);

  return { preference, resolved, setPreference };
}
