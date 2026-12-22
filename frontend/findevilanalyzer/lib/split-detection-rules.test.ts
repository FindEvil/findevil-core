import { describe, expect, it } from "vitest"

import { splitDetectionContent, splitYaraRules } from "./split-detection-rules"

describe("splitYaraRules", () => {
  it("splits a multi-rule YARA package into individual rules", () => {
    const content = `
/*
 * package header
 */
rule FirstRule
{
    strings:
        $a = "foo"
    condition:
        $a
}

rule Second_Rule {
    meta:
        author = "test"
    strings:
        $b = { 01 02 }
    condition:
        $b
}
`
    const rules = splitYaraRules(content)
    expect(rules).toHaveLength(2)
    expect(rules[0].name).toBe("FirstRule")
    expect(rules[1].name).toBe("Second_Rule")
    expect(rules[0].content).toContain("rule FirstRule")
    expect(rules[1].content).toContain("$b = { 01 02 }")
  })
})

describe("splitDetectionContent", () => {
  it("returns one entry for a single sigma rule", () => {
    const yaml = "title: One\nid: x\ndetection:\n  condition: selection\n"
    const rules = splitDetectionContent("sigma", yaml, "fallback")
    expect(rules).toHaveLength(1)
    expect(rules[0].name).toBe("fallback")
  })
})
