import { describe, expect, it } from "vitest"

import {
  filterDetectionLibrary,
  isPlatformPackDetection,
  PLATFORM_PACK_SOURCE_REPO,
} from "./detection-library"

const rows = [
  { id: 1, name: "proc_creation_suspicious_powershell", type: "sigma" },
  { id: 2, name: "webshell_generic", type: "yara" },
  { id: 3, name: "dns_tunneling", type: "suricata" },
]

describe("filterDetectionLibrary", () => {
  it("filters by name substring without requiring the rule body", () => {
    expect(filterDetectionLibrary(rows, { query: "powershell", type: null })).toEqual([
      rows[0],
    ])
  })

  it("narrows by type badge", () => {
    expect(filterDetectionLibrary(rows, { query: "", type: "YARA" })).toEqual([rows[1]])
  })

  it("combines name and type", () => {
    expect(filterDetectionLibrary(rows, { query: "web", type: "SIGMA" })).toEqual([])
    expect(filterDetectionLibrary(rows, { query: "web", type: "YARA" })).toEqual([rows[1]])
  })
})

describe("isPlatformPackDetection", () => {
  it("distinguishes platform-pack rows from Hayabusa via source_repo", () => {
    expect(
      isPlatformPackDetection({ source_repo: PLATFORM_PACK_SOURCE_REPO })
    ).toBe(true)
    expect(
      isPlatformPackDetection({
        source_repo: "https://github.com/Yamato-Security/hayabusa-rules",
      })
    ).toBe(false)
  })
})
