#!/usr/bin/env node
// 重新生成 dist/certificate-expiry-checker.js（需要仓库根的 node_modules 里有 esbuild）。
//   node outputs/oss-ipa-partner-search/github-package/provisioning-profile-viewer/build.mjs
import { build } from "esbuild";
import { writeFileSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const SRC = join(HERE, "src");
const OUT = join(HERE, "dist");
mkdirSync(OUT, { recursive: true });
const result = await build({
  // 固定工作目录：产物与 scripts/oss-promo/export-cert-tools.mjs 的导出逐字节一致。
  absWorkingDir: HERE,
  entryPoints: [join(SRC, "certificates.ts")],
  bundle: true,
  format: "esm",
  platform: "browser",
  target: ["es2020", "safari15"],
  minify: false,
  legalComments: "inline",
  write: false,
  logLevel: "silent",
  alias: { "@": resolve(HERE, "../../../../src") },
});
const header = "// Synced from the IPAFuse website source. Edit upstream, then re-run the export.\n";
writeFileSync(join(OUT, "certificate-expiry-checker.js"), header + result.outputFiles[0].text);
console.log("dist bytes:", result.outputFiles[0].text.length);
