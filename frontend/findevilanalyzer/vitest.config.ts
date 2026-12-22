import fs from "fs";
import { defineConfig } from "vitest/config";
import path from "path";

const enterpriseInvestigationAi = path.resolve(__dirname, "enterprise/investigation-ai");
const forensicsAiRoot = fs.existsSync(enterpriseInvestigationAi)
  ? enterpriseInvestigationAi
  : path.resolve(__dirname, "lib/investigation-ai-stubs");

export default defineConfig({
  test: {
    environment: "node",
    include: ["**/*.test.ts"],
  },
  resolve: {
  alias: [
      // More specific than `@` so `@/forensics-ai/lib/...` does not resolve under `./forensics-ai`.
      {
        find: "@/forensics-ai",
        replacement: forensicsAiRoot,
      },
      { find: "@", replacement: path.resolve(__dirname, ".") },
    ],
  },
});
