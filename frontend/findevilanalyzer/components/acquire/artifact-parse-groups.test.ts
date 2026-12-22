import { describe, expect, it } from "vitest";
import {
  groupArtifactsByParseType,
  shouldShowParsePending,
} from "./artifact-parse-groups";
import type {
  AcquisitionArtifactResult,
  AcquisitionJobResult,
  ParseByTypeItem,
} from "./types";

function job(overrides: Partial<AcquisitionJobResult> = {}): AcquisitionJobResult {
  return {
    id: 78,
    system_id: 1,
    source: "offline",
    status: "complete",
    created_at: "2026-09-14T08:27:37Z",
    summary: { total: 2, succeeded: 2, failed: 0, skipped: 0 },
    parse_status: "complete",
    parse_summary: {
      files_total: 2,
      files_completed: 2,
      files_failed: 0,
      records_indexed: 67,
    },
    parse_by_type: [],
    artifacts: [],
    ...overrides,
  };
}

function shellbagsType(): ParseByTypeItem {
  return {
    file_type: "shellbags",
    display_name: "SHELLBAGS",
    files_total: 1,
    files_completed: 1,
    files_failed: 0,
    files_parsing: 0,
    files_pending: 0,
    size_bytes: 2_800_000,
    duration_ms: 1000,
    work_duration_ms: 1000,
    records_indexed: 67,
    records_failed: 0,
  };
}

function usrclassArtifact(): AcquisitionArtifactResult {
  return {
    id: 1,
    label: "ShellBags Parser (UsrClass.dat)",
    remote_path: "Content/C/Users/alice/UsrClass.dat",
    status: "success",
    parse_status: "complete",
    processed_files: [
      {
        id: 11,
        file_name: "UsrClass.dat",
        file_path: "/data/contoso/WS-01/raw/job_78/Content/C/Users/alice/UsrClass.dat",
        file_type: "shellbags",
        parser_name: "shellbags2es",
        status: "COMPLETED",
        records_processed: 67,
        failed_records: 0,
      },
    ],
  };
}

function unmatchedNtuserArtifact(): AcquisitionArtifactResult {
  return {
    id: 2,
    label: "ShellBags Parser (NTUSER.DAT)",
    remote_path: "Content/C/Users/alice/NTUSER.DAT",
    status: "success",
    parse_status: "not_applicable",
    processed_files: [],
  };
}

describe("groupArtifactsByParseType", () => {
  it("keeps an unmatched ShellBags NTUSER artifact inside the SHELLBAGS group", () => {
    const { groups, leftovers } = groupArtifactsByParseType(
      [usrclassArtifact(), unmatchedNtuserArtifact()],
      [shellbagsType()]
    );

    expect(leftovers).toEqual([]);
    expect(groups[0]?.artifacts.map((artifact) => artifact.id)).toEqual([1, 2]);
  });

  it("does not move a registry hive into SHELLBAGS because the path is NTUSER.DAT", () => {
    const registryHive: AcquisitionArtifactResult = {
      id: 3,
      label: "Registry (NTUSER.DAT)",
      remote_path: "Content/C/Users/alice/NTUSER.DAT",
      status: "success",
      parse_status: "complete",
      processed_files: [
        {
          id: 31,
          file_name: "NTUSER.DAT",
          file_path: "/data/contoso/WS-01/raw/job_78/Content/C/Users/alice/NTUSER.DAT",
          file_type: "registry",
          parser_name: "registry",
          status: "COMPLETED",
          records_processed: 2355,
          failed_records: 0,
        },
      ],
    };
    const { groups, leftovers } = groupArtifactsByParseType(
      [registryHive],
      [shellbagsType()]
    );
    expect(groups[0]?.artifacts).toEqual([]);
    expect(leftovers.map((artifact) => artifact.id)).toEqual([3]);
  });
});

describe("shouldShowParsePending", () => {
  it("does not say parse pending when the job is done and the artifact was never linked", () => {
    expect(shouldShowParsePending(unmatchedNtuserArtifact(), job())).toBe(false);
  });

  it("still says parse pending while the pipeline has not started files yet", () => {
    expect(
      shouldShowParsePending(
        unmatchedNtuserArtifact(),
        job({
          parse_status: "pending",
          parse_summary: { files_total: 0, files_completed: 0 },
        })
      )
    ).toBe(true);
  });
});
