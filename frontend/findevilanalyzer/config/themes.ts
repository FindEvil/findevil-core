export const themes = [
  { name: 'classic', label: 'Classic' },
  { name: 'synthwave', label: 'Synthwave' },
  { name: 'standard', label: 'Standard' },
  { name: 't3-chat', label: 'T3 Chat' },
] as const;

export type ThemePalette = (typeof themes)[number]['name'];

export const themeModes = [
  { name: 'light' as const, label: 'Light' },
  { name: 'dark' as const, label: 'Dark' },
  { name: 'system' as const, label: 'System' },
] as const;
