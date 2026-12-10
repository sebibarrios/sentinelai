/*
  Theme preference: dark (default), light, or follow the system. Stored in
  localStorage because it's a per-browser convenience, not account data.
*/
export type ThemePreference = "dark" | "light" | "system";
export const THEME_STORAGE_KEY = "sentinel-theme";

/**
 * Runs inline in <head>, before the first paint, so the page never flashes the wrong
 * theme. Kept tiny and dependency-free; mirrors applyTheme below.
 */
export const themeBootScript = `try{var t=localStorage.getItem("${THEME_STORAGE_KEY}");if(t==="light"||(t==="system"&&matchMedia("(prefers-color-scheme: light)").matches))document.documentElement.dataset.theme="light"}catch(e){}`;

export function readPreference(): ThemePreference {
  try {
    const value = localStorage.getItem(THEME_STORAGE_KEY);
    return value === "light" || value === "system" ? value : "dark";
  } catch {
    return "dark"; // storage blocked (private mode, policy): fall back to the default
  }
}

export function resolveTheme(preference: ThemePreference): "dark" | "light" {
  if (preference !== "system") return preference;
  return window.matchMedia("(prefers-color-scheme: light)").matches
    ? "light"
    : "dark";
}

export function applyTheme(preference: ThemePreference): void {
  const theme = resolveTheme(preference);
  if (theme === "light") document.documentElement.dataset.theme = "light";
  else delete document.documentElement.dataset.theme;
}
