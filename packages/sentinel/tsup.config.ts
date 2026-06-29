import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts", "src/client.ts"],
  format: ["esm", "cjs"],
  dts: true,
  clean: true,
  sourcemap: true,
  treeshake: true,
  // `zod` is a peer (it travels with `better-auth`); never bundle it, so the
  // consumer's single, better-auth-matched copy validates the endpoint schemas.
  external: ["better-auth", "zod"],
});
