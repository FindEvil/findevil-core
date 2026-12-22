import { describe, expect, it } from "vitest"

import { PLATFORM_PACK_SOURCE_REPO } from "./detection-library"
import {
  ALL_HOSTS_VALUE,
  applyLogSourceToSigmaContent,
  canSavePlatformDetection,
  detectionEditorHref,
  detectionTestHostOptions,
  detectionTestPreview,
  logSourceIdFromSigmaContent,
  latestEsqlPackRun,
  looksLikeStarterSigma,
  starterSigmaYaml,
  type DetectionLogSource,
} from "./detection-editor"

describe("detectionEditorHref", () => {
  it("routes create and platform-pack edit pages", () => {
    expect(detectionEditorHref("new")).toBe("/detections/new")
    expect(detectionEditorHref(42)).toBe("/detections/42")
  })
})

describe("canSavePlatformDetection", () => {
  it("allows staff Save on create and platform-pack rows only", () => {
    expect(canSavePlatformDetection({ isStaff: true, isNew: true })).toBe(true)
    expect(
      canSavePlatformDetection({
        isStaff: true,
        isNew: false,
        sourceRepo: PLATFORM_PACK_SOURCE_REPO,
      })
    ).toBe(true)
    expect(
      canSavePlatformDetection({
        isStaff: false,
        isNew: true,
      })
    ).toBe(false)
    expect(
      canSavePlatformDetection({
        isStaff: true,
        isNew: false,
        sourceRepo: "https://github.com/Yamato-Security/hayabusa-rules",
      })
    ).toBe(false)
  })
})

describe("latestEsqlPackRun", () => {
  it("ignores Classic Hayabusa runs that have a processed file", () => {
    const hayabusa = {
      id: 1,
      system_id: 7,
      processed_file_id: 99,
      status: "completed",
    }
    const pack = {
      id: 2,
      system_id: 7,
      processed_file_id: null,
      status: "queued",
    }
    expect(latestEsqlPackRun([hayabusa, pack], 7)).toEqual(pack)
    expect(latestEsqlPackRun([hayabusa], 7)).toBeNull()
  })
})

describe("logSourceIdFromSigmaContent", () => {
  const sources: DetectionLogSource[] = [
    { id: "evtx", label: "Windows event logs (EVTX)", index: "evtx" },
    { id: "mft", label: "MFT", index: "mft" },
    { id: "useraccesslogging", label: "User Access Logging", index: "useraccesslogging" },
  ]

  it("uses canonical Artifact category when present", () => {
    expect(
      logSourceIdFromSigmaContent(
        "logsource:\n  product: windows\n  category: mft\n",
        sources
      )
    ).toBe("mft")
  })

  it("maps Search aliases and SigmaHQ leftovers to the dropdown id", () => {
    expect(
      logSourceIdFromSigmaContent(
        "logsource:\n  product: windows\n  category: ual\n",
        sources
      )
    ).toBe("useraccesslogging")
    expect(
      logSourceIdFromSigmaContent(
        "logsource:\n  product: windows\n  category: ps_script\n",
        sources
      )
    ).toBe("evtx")
  })

  it("reads category from the detection document in a Sigma 2 correlation buffer", () => {
    const yaml = [
      "title: MFT file Update",
      "logsource:",
      "  product: windows",
      "  category: mft",
      "detection:",
      "  selection:",
      "    class_uid: 1001",
      "  condition: selection",
      "---",
      "title: MFT mass LastModified burst",
      "correlation:",
      "  type: event_count",
      "  rules:",
      "    - mft-file-update",
      "  timespan: 10s",
      "  condition:",
      "    gte: 30",
      "",
    ].join("\n")
    expect(logSourceIdFromSigmaContent(yaml, sources)).toBe("mft")
  })
})

describe("applyLogSourceToSigmaContent", () => {
  it("keeps MFT correlation selection when rewriting leftover category to mft", () => {
    const yaml = [
      "title: MFT file Update",
      "id: 77777777-7777-4777-8777-777777777777",
      "name: mft-file-update",
      "logsource:",
      "  product: windows",
      "  category: evtx",
      "detection:",
      "  selection:",
      "    class_uid: 1001",
      "    activity_id: 3",
      "    file.type_id: 1",
      "  condition: selection",
      "---",
      "title: MFT mass LastModified burst",
      "correlation:",
      "  type: event_count",
      "  rules:",
      "    - mft-file-update",
      "  timespan: 1h",
      "  condition:",
      "    gte: 200",
      "",
    ].join("\n")
    const next = applyLogSourceToSigmaContent(yaml, "mft")
    expect(next).toContain("category: mft")
    expect(next).not.toMatch(/category:\s*evtx/)
    expect(next).toContain("file.type_id: 1")
    expect(next).toContain("correlation:")
    expect(next).toContain("mft-file-update")
  })

  it("rewrites leftover mft category to evtx without dropping other logsource keys", () => {
    const yaml = [
      "title: Leftover category",
      "logsource:",
      "  product: windows",
      "  category: mft",
      "  definition: keep me",
      "detection:",
      "  selection:",
      "    EventID: 1",
      "  condition: selection",
      "",
    ].join("\n")
    const next = applyLogSourceToSigmaContent(yaml, "evtx")
    expect(next).toContain("category: evtx")
    expect(next).toContain("definition: keep me")
    expect(next).toContain("EventID: 1")
    expect(next).not.toMatch(/category:\s*mft/)
  })
})

describe("starterSigmaYaml", () => {
  it("writes a random-id-ready EVTX starter with category evtx", () => {
    const yaml = starterSigmaYaml({
      logSourceId: "evtx",
      ruleId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    })
    expect(yaml).toContain("id: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    expect(yaml).toContain("category: evtx")
    expect(yaml).toContain("EventID: 1")
    expect(yaml).not.toContain("ps_script")
    expect(yaml).not.toContain("11111111-2222-3333-4444-555555555555")
  })

  it("writes an MFT starter with OCSF file.path", () => {
    const yaml = starterSigmaYaml({
      logSourceId: "mft",
      ruleId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      title: "ADS in Downloads",
    })
    expect(yaml).toContain("title: ADS in Downloads")
    expect(yaml).toContain("category: mft")
    expect(yaml).toContain("file.path|contains: 'TODO'")
  })

  it("detects an untouched starter buffer so Log source can swap templates", () => {
    const ruleId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    const yaml = starterSigmaYaml({ logSourceId: "evtx", ruleId })
    expect(looksLikeStarterSigma(yaml, { logSourceId: "evtx", ruleId })).toBe(true)
    expect(
      looksLikeStarterSigma(`${yaml}\n    Image|endswith: '\\\\evil.exe'\n`, {
        logSourceId: "evtx",
        ruleId,
      })
    ).toBe(false)
  })
})

describe("detectionTestHostOptions", () => {
  it("puts All hosts first and hides idle Falcon leftovers when some Hosts have parse work", () => {
    const options = detectionTestHostOptions([
      { id: 1, name: "WS-01", folder_path: "WS-01", pipeline_status: "ready" },
      { id: 2, name: "WS-01", folder_path: "WS-01_1", pipeline_status: "idle" },
      { id: 3, name: "IDLE-EDR", hostname: "IDLE-EDR", pipeline_status: "idle" },
      { id: 4, name: "WS-02", folder_path: "WS-02", pipeline_status: "processing" },
    ])
    expect(options[0]).toEqual({ value: ALL_HOSTS_VALUE, label: "All hosts" })
    expect(options.map((row) => row.label)).toEqual(["All hosts", "WS-01", "WS-02"])
    expect(options.find((row) => row.label === "WS-01")?.value).toBe("WS-01")
  })

  it("does not emit duplicate Select values when folder_path is shared", () => {
    const options = detectionTestHostOptions([
      {
        id: 1,
        name: "WS-01",
        hostname: "WS-01",
        folder_path: "20260909141131-WS-01",
        pipeline_status: "ready",
      },
      {
        id: 2,
        name: "20260909141131-WS-01",
        folder_path: "20260909141131-WS-01",
        pipeline_status: "ready",
      },
    ])
    const values = options.map((row) => row.value)
    expect(new Set(values).size).toBe(values.length)
    expect(values.filter((value) => value === "20260909141131-WS-01")).toHaveLength(1)
    expect(options.find((row) => row.value === "20260909141131-WS-01")?.label).toBe("WS-01")
  })
})

describe("detectionTestPreview", () => {
  const sigma = [
    "title: Encoded command in Script Block",
    "detection:",
    "  selection:",
    "    EventID: 4104",
    "    ScriptBlockText|contains: ' -e '",
    "  condition: selection",
    "",
  ].join("\n")

  it("formats epoch time and shows script evidence around the match", () => {
    const blob = JSON.stringify({
      metadata: { event_code: "4104", original_time: "2023-01-15T22:38:59.670077Z" },
      script: {
        script_content:
          "invoke-wmiexec -target 10.0.0.1 -command \"powershell -exec bypass -e SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0AAAA\"",
      },
    })
    const preview = detectionTestPreview(
      {
        _id: "doc-1",
        index: "evtx",
        system_name: "WS-01",
        time: "1673822339670",
        search_blob: blob,
      },
      sigma
    )
    expect(preview.timeLabel).toBe("2023-01-15 22:38:59 UTC")
    expect(preview.eventLabel).toBe("4104")
    expect(preview.evidenceLabel).toBe("Script content")
    expect(preview.evidenceText).toContain(" -e ")
    expect(preview.evidenceText).not.toContain("class_uid")
    expect(preview.highlightSpans.length).toBeGreaterThan(0)
  })

  it("falls back to nested ScriptBlockText when script.script_content is missing", () => {
    const blob = JSON.stringify({
      metadata: { event_code: "4104" },
      unmapped: {
        evtx_event_data: {
          ScriptBlockText: "powershell -windowstyle hidden -e SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0AAAA",
        },
      },
    })
    const preview = detectionTestPreview(
      { _id: "doc-2", index: "evtx", time: "1673822339670", search_blob: blob },
      sigma
    )
    expect(preview.evidenceLabel).toBe("Script block")
    expect(preview.evidenceText).toContain("-e SQBFAFgA")
  })

  it("shows STATS bucket counts from a correlation Test row", () => {
    const preview = detectionTestPreview(
      {
        _id: "",
        index: "mft",
        system_name: "WS-01",
        time: "2026-08-27T12:06:00.000Z",
        search_blob: JSON.stringify({
          last_ext: "INC",
          system_name: "WS-01",
          event_count: 84,
          first_seen: "2026-08-27T11:54:23.231Z",
          last_seen: "2026-08-27T13:08:25.289Z",
          duration_min: 74,
        }),
      },
      "title: MFT mass LastModified burst\n"
    )
    expect(preview.timeLabel).toBe("2026-08-27 11:54:23 UTC")
    expect(preview.lastLabel).toBe("2026-08-27 13:08:25 UTC")
    expect(preview.eventLabel).toBe("84 · INC")
    expect(preview.evidenceText).toBe("84 files ending .INC")
  })
})
