import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import { describe, expect, it } from "vitest"

/**
 * Guardrail for #574 / #579: app-wide slim dark scrollbar must stay defined
 * in the live globals stylesheet (imported from app/layout.tsx).
 */
describe("app-wide slim scrollbar (#574)", () => {
  const css = readFileSync(
    resolve(__dirname, "../styles/globals.css"),
    "utf8"
  )

  it("defines Firefox thin scrollbar + colored thumb", () => {
    expect(css).toMatch(/scrollbar-width:\s*thin/)
    expect(css).toMatch(/scrollbar-color:\s*hsl\(var\(--muted-foreground\)/)
  })

  it("defines WebKit scrollbar track + thumb + hover", () => {
    expect(css).toContain("*::-webkit-scrollbar")
    expect(css).toContain("*::-webkit-scrollbar-track")
    expect(css).toContain("*::-webkit-scrollbar-thumb")
    expect(css).toContain("*::-webkit-scrollbar-thumb:hover")
    expect(css).toMatch(/background:\s*transparent/)
  })

  it("documents intentional hide override in sidebar", () => {
    const sidebar = readFileSync(
      resolve(__dirname, "../components/ui/sidebar.tsx"),
      "utf8"
    )
    expect(sidebar).toContain("[scrollbar-width:none]")
    expect(sidebar).toContain("[&::-webkit-scrollbar]:hidden")
  })
})
