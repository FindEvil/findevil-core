import { defineConfig } from "vitest/config";
import path from "path";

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
        replacement: path.resolve(__dirname, "enterprise/investigation-ai"),
      },
      { find: "@", replacement: path.resolve(__dirname, ".") },
    ],
  },
});
