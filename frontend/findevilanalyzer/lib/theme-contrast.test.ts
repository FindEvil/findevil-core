import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import { describe, expect, it } from "vitest"

interface HslColor {
  h: number
  s: number
  l: number
}

function parseBlockVars(css: string, selector: string): Record<string, string> {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
  const match = css.match(new RegExp(`${escaped}\\s*\\{([\\s\\S]*?)\\}`))
  if (!match) {
    throw new Error(`Missing CSS block for ${selector}`)
  }

  const vars: Record<string, string> = {}
  for (const line of match[1].split("\n")) {
    const varMatch = line.match(/^\s*(--[a-z0-9-]+)\s*:\s*([^;]+);/i)
    if (varMatch) {
      vars[varMatch[1]] = varMatch[2].trim()
    }
  }
  return vars
}

function parseHslTriple(value: string): HslColor {
  const parts = value.trim().split(/\s+/)
  if (parts.length !== 3) {
    throw new Error(`Expected HSL triple, got: ${value}`)
  }
  return {
    h: Number.parseFloat(parts[0]),
    s: Number.parseFloat(parts[1].replace("%", "")),
    l: Number.parseFloat(parts[2].replace("%", "")),
  }
}

function hslToSrgb({ h, s, l }: HslColor): [number, number, number] {
  const sat = Math.max(0, Math.min(100, s)) / 100
  const light = Math.max(0, Math.min(100, l)) / 100
  const hue = ((h % 360) + 360) % 360

  const c = (1 - Math.abs(2 * light - 1)) * sat
  const x = c * (1 - Math.abs(((hue / 60) % 2) - 1))
  const m = light - c / 2

  let rPrime = 0
  let gPrime = 0
  let bPrime = 0

  if (hue < 60) {
    rPrime = c
    gPrime = x
  } else if (hue < 120) {
    rPrime = x
    gPrime = c
  } else if (hue < 180) {
    gPrime = c
    bPrime = x
  } else if (hue < 240) {
    gPrime = x
    bPrime = c
  } else if (hue < 300) {
    rPrime = x
    bPrime = c
  } else {
    rPrime = c
    bPrime = x
  }

  return [rPrime + m, gPrime + m, bPrime + m]
}

function relativeLuminance(rgb: [number, number, number]): number {
  const linearize = (channel: number) =>
    channel <= 0.03928 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4

  const [r, g, b] = rgb.map(linearize)
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

function contrastRatio(a: HslColor, b: HslColor): number {
  const lumA = relativeLuminance(hslToSrgb(a))
  const lumB = relativeLuminance(hslToSrgb(b))
  const lighter = Math.max(lumA, lumB)
  const darker = Math.min(lumA, lumB)
  return (lighter + 0.05) / (darker + 0.05)
}

describe("t3-chat theme destructive contrast", () => {
  const css = readFileSync(resolve(__dirname, "../styles/globals.css"), "utf8")

  for (const selector of ['[data-theme="t3-chat"]', '[data-theme="t3-chat"].dark']) {
    it(`meets WCAG AA (>= 4.5:1) for ${selector}`, () => {
      const vars = parseBlockVars(css, selector)
      const bg = parseHslTriple(vars["--background"])
      const card = parseHslTriple(vars["--card"])
      const destructive = parseHslTriple(vars["--destructive"])
      const destructiveFg = parseHslTriple(vars["--destructive-foreground"])

      expect(contrastRatio(destructive, bg)).toBeGreaterThanOrEqual(4.5)
      expect(contrastRatio(destructive, card)).toBeGreaterThanOrEqual(4.5)
      expect(contrastRatio(destructiveFg, destructive)).toBeGreaterThanOrEqual(4.5)
    })
  }
})

describe("dark theme secondary badge contrast", () => {
  const css = readFileSync(resolve(__dirname, "../styles/globals.css"), "utf8")

  for (const selector of [".dark", '[data-theme="classic"].dark']) {
    it(`meets WCAG AA (>= 4.5:1) for ${selector}`, () => {
      const vars = parseBlockVars(css, selector)
      const secondary = parseHslTriple(vars["--secondary"])
      const secondaryFg = parseHslTriple(vars["--secondary-foreground"])

      expect(contrastRatio(secondaryFg, secondary)).toBeGreaterThanOrEqual(4.5)
    })
  }
})
