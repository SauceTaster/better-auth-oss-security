import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts", "src/client.ts", "src/sinks/otel.ts"],
  format: ["esm", "cjs"],
  dts: true,
  clean: true,
  sourcemap: true,
  treeshake: true,
  // OpenTelemetry is an optional peer; never bundle it.
  external: ["better-auth", "@opentelemetry/api-logs"],
});
