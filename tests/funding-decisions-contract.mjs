import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { load } from "cheerio";

const require = createRequire(import.meta.url);
const { fileForRoute, sitemapRoutes } = require("../tools/structured-data-utils");
const root = path.resolve(import.meta.dirname, "..");
const read = file => fs.readFileSync(path.join(root, file), "utf8");
const guide = require("../config/funding-guidance.json");
const programs = Object.keys(guide).filter(route => guide[route].services);
const routes = sitemapRoutes(root);
const catalog = load(fs.readFileSync(fileForRoute(root, "/fonduri-europene"), "utf8"));
const cards = catalog("#alegere-program [data-choice-row] a").toArray().map(a => catalog(a).attr("href"));
assert.deepEqual(cards.sort(), programs.sort());
assert.match(catalog("#alegere-program h2").text(), new RegExp(String(cards.length)));
for (const route of routes) {
  const $ = load(fs.readFileSync(fileForRoute(root, route), "utf8"));
  const scripts = $("script[src]").toArray().map(n => $(n).attr("src"));
  assert.ok(scripts.indexOf("/assets/lead-attribution.js") !== -1, route);
  assert.ok(scripts.indexOf("/assets/lead-attribution.js") < scripts.indexOf("/assets/analytics-events.js"), route);
  assert.ok($("[data-choice-controls]").length <= 1, route);
  if ($("[data-choice-controls]").length) assert.equal($('script[src="/assets/decision-filters.js"]').length, 1, route);
  for (const a of $(".decision-guide a[href^='/resurse/descarcari/']").toArray()) {
    assert.ok(read($(a).attr("href").slice(1)).length > 1000, route);
  }
  if (!programs.includes(route)) continue;
  assert.equal($("#servicii-faber details").length, 4, route);
  assert.equal($("#repere-solicitant .decision-guide").length, 1, route);
  assert.equal($("#repere-solicitant .decision-guide").nextAll("#servicii-faber").length, 1, route);
  assert.ok($("#repere-solicitant a[href^='https://']").length, route);
  assert.ok($("#repere-solicitant a[href='/metodologie-verificare-eligibilitate']").length, route);
  for (const a of $(".funding-choices a[href^='#']").toArray()) {
    assert.equal($($(a).attr("href")).length, 1, route + " · " + $(a).attr("href"));
  }
}
console.log("Decisions verified", routes.length, programs.length);
