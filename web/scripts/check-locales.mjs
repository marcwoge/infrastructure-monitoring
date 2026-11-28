// SPDX-License-Identifier: AGPL-3.0-only
// Checks that all translations have the same keys and the same {{placeholders}} as the reference (de).
// Usage: node scripts/check-locales.mjs [locales-dir]   (exit code 1 on differences)
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const dir = process.argv[2] ?? new URL("../src/locales/", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const REFERENCE = "de";
// plural forms differ per language (e.g. _few in Polish): compare the base key
const PLURAL = /_(zero|one|two|few|many|other)$/;

function flatten(obj, prefix = "", out = new Map()) {
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object") flatten(v, key, out);
    else out.set(key, String(v));
  }
  return out;
}

// {{count}} may be left out in a plural form, all other placeholders must match
const placeholders = (s) =>
  [...new Set([...s.matchAll(/\{\{\s*([\w.]+)[^}]*\}\}/g)].map((m) => m[1]).filter((p) => p !== "count"))].sort().join(",");

function load(lang) {
  const flat = flatten(JSON.parse(readFileSync(join(dir, `${lang}.json`), "utf8")));
  const base = new Map();
  for (const [k, v] of flat) {
    const b = k.replace(PLURAL, "");
    base.set(b, [...(base.get(b) ?? []), v]);
  }
  return base;
}

const langs = readdirSync(dir).filter((f) => f.endsWith(".json")).map((f) => f.slice(0, -5));
const ref = load(REFERENCE);
let problems = 0;
for (const lang of langs.filter((l) => l !== REFERENCE)) {
  const other = load(lang);
  for (const k of ref.keys()) if (!other.has(k)) (problems++, console.error(`${lang}: missing ${k}`));
  for (const k of other.keys()) if (!ref.has(k)) (problems++, console.error(`${lang}: extra ${k} (not in ${REFERENCE})`));
  for (const [k, vals] of ref) {
    const o = other.get(k);
    if (!o) continue;
    const want = new Set(vals.map(placeholders));
    for (const v of o) {
      const got = placeholders(v);
      if (!want.has(got)) {
        problems++;
        console.error(`${lang}: ${k} has placeholders [${got}], ${REFERENCE} has [${[...want].join(" | ")}]`);
      }
    }
  }
}
console.log(problems ? `${problems} translation problem(s)` : `translations OK (${langs.join(", ")}, ${ref.size} keys)`);
process.exit(problems ? 1 : 0);
