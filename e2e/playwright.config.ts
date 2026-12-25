import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "tests",
  // 最初の管理者は1人しか作られないため、setupで準備してから残りを並行して実行する
  fullyParallel: true,
  workers: 4,
  timeout: 120_000,
  expect: { timeout: 10_000 },
  reporter: [["list"], ["html", { open: "never" }]],
  use: {
    baseURL: process.env.BASE_URL ?? "http://localhost:8080",
    locale: "ja-JP",
    timezoneId: "Asia/Tokyo",
    trace: "retain-on-failure",
    ...devices["Desktop Chrome"],
  },
  projects: [
    { name: "flow", testMatch: "flow.spec.ts" },
    { name: "details", testMatch: "details.spec.ts", dependencies: ["flow"] },
  ],
});
