/** Split packaged detection content into individually viewable rules. */

export interface SplitRule {
  name: string
  content: string
  index: number
}

const YARA_RULE_START = /^[ \t]*(?:private\s+|global\s+)*rule\s+([A-Za-z_][\w]*)/gm

/**
 * Split a YARA file/package into one entry per `rule Name { ... }` block.
 * Nested braces inside a rule body are handled; unmatched trailing text is ignored.
 */
export function splitYaraRules(content: string): SplitRule[] {
  if (!content?.trim()) return []

  const starts: { name: string; start: number }[] = []
  const matches = Array.from(content.matchAll(YARA_RULE_START))
  for (const match of matches) {
    if (match.index === undefined) continue
    starts.push({ name: match[1], start: match.index })
  }
  if (starts.length === 0) return []

  const rules: SplitRule[] = []
  for (let i = 0; i < starts.length; i++) {
    const { name, start } = starts[i]
    const afterHeader = content.indexOf("{", start)
    if (afterHeader === -1) continue

    let depth = 0
    let end = -1
    for (let j = afterHeader; j < content.length; j++) {
      const ch = content[j]
      if (ch === "{") depth += 1
      else if (ch === "}") {
        depth -= 1
        if (depth === 0) {
          end = j + 1
          break
        }
      }
    }
    if (end === -1) continue

    rules.push({
      name,
      content: content.slice(start, end).trim(),
      index: rules.length,
    })
  }
  return rules
}

/**
 * Best-effort: multi-doc YAML (---\n) Sigma packs, else a single rule.
 */
export function splitSigmaRules(content: string, fallbackName: string): SplitRule[] {
  if (!content?.trim()) return []
  const docs = content
    .split(/^---\s*$/m)
    .map((d) => d.trim())
    .filter(Boolean)
  if (docs.length <= 1) {
    return [{ name: fallbackName, content: content.trim(), index: 0 }]
  }
  return docs.map((doc, index) => {
    const titleMatch = doc.match(/^title:\s*(.+)$/m)
    return {
      name: titleMatch?.[1]?.trim() || `${fallbackName} #${index + 1}`,
      content: doc,
      index,
    }
  })
}

export function splitDetectionContent(
  type: string,
  content: string,
  fallbackName: string
): SplitRule[] {
  if (type === "yara") {
    const yara = splitYaraRules(content)
    if (yara.length > 0) return yara
  }
  if (type === "sigma") {
    return splitSigmaRules(content, fallbackName)
  }
  return [{ name: fallbackName, content: content.trim(), index: 0 }]
}
