'use client';

import React, {
  createContext,
  useState,
  useContext,
  useEffect,
  useCallback,
} from 'react';

export type ThemePalette = 'classic' | 'synthwave' | 'standard' | 't3-chat';
export type ThemeMode = 'light' | 'dark' | 'system';

interface ThemeContextType {
  theme: ThemePalette;
  mode: ThemeMode;
  setTheme: (theme: ThemePalette) => void;
  setMode: (mode: ThemeMode) => void;
  resolvedDark: boolean;
}

const ThemeContext = createContext<ThemeContextType | undefined>(undefined);

const STORAGE_THEME = 'theme';
const STORAGE_MODE = 'theme-mode';

function getEffectiveDark(mode: ThemeMode): boolean {
  if (typeof window === 'undefined') return mode === 'dark';
  if (mode === 'dark') return true;
  if (mode === 'light') return false;
  return window.matchMedia('(prefers-color-scheme: dark)').matches;
}

function applyTheme(theme: ThemePalette, mode: ThemeMode) {
  document.documentElement.setAttribute('data-theme', theme);
  const dark = getEffectiveDark(mode);
  if (dark) {
    document.documentElement.classList.add('dark');
  } else {
    document.documentElement.classList.remove('dark');
  }
}

function migrateFromLegacy(): [ThemePalette, ThemeMode] {
  if (typeof window === 'undefined') return ['classic', 'dark'];
  const old = localStorage.getItem(STORAGE_THEME);
  const existingMode = localStorage.getItem(STORAGE_MODE);
  if (existingMode === 'light' || existingMode === 'dark' || existingMode === 'system') {
    const palette: ThemePalette =
      old === 'synthwave' || old === 'standard' || old === 't3-chat' ? old : 'classic';
    return [palette, existingMode];
  }
  if (old === 'dark') return ['classic', 'dark'];
  if (old === 'classic' || old === 'synthwave' || old === 'standard' || old === 't3-chat') {
    return [old, 'system'];
  }
  return ['classic', 'system'];
}

export const ThemeProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [theme, setThemeState] = useState<ThemePalette>('classic');
  const [mode, setModeState] = useState<ThemeMode>('system');
  const [resolvedDark, setResolvedDark] = useState(false);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const [palette, themeMode] = migrateFromLegacy();
    setThemeState(palette);
    setModeState(themeMode);
    localStorage.setItem(STORAGE_THEME, palette);
    localStorage.setItem(STORAGE_MODE, themeMode);
    applyTheme(palette, themeMode);
    setResolvedDark(getEffectiveDark(themeMode));
  }, []);

  useEffect(() => {
    setResolvedDark(getEffectiveDark(mode));
  }, [mode]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    applyTheme(theme, mode);
  }, [theme, mode]);

  useEffect(() => {
    if (mode !== 'system' || typeof window === 'undefined') return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const handler = () => {
      applyTheme(theme, 'system');
      setResolvedDark(mq.matches);
    };
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, [mode, theme]);

  const handleSetTheme = useCallback((newTheme: ThemePalette) => {
    setThemeState(newTheme);
    localStorage.setItem(STORAGE_THEME, newTheme);
    applyTheme(newTheme, mode);
  }, [mode]);

  const handleSetMode = useCallback((newMode: ThemeMode) => {
    setModeState(newMode);
    localStorage.setItem(STORAGE_MODE, newMode);
    applyTheme(theme, newMode);
    setResolvedDark(getEffectiveDark(newMode));
  }, [theme]);

  return (
    <ThemeContext.Provider
      value={{
        theme,
        mode,
        setTheme: handleSetTheme,
        setMode: handleSetMode,
        resolvedDark,
      }}
    >
      {children}
    </ThemeContext.Provider>
  );
};

export const useTheme = () => {
  const context = useContext(ThemeContext);
  if (context === undefined) {
    throw new Error('useTheme must be used within a ThemeProvider');
  }
  return context;
};
