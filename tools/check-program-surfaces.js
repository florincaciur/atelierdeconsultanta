"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const cheerio = require("cheerio");
const { fileForRoute, sitemapRoutes } = require("./structured-data-utils");
const root = path.resolve(__dirname, "..");
const programs = new Map(require("../config/seo-programs.json").programs.map(p => [p.id, p]));
const editorial = new Map(require("../config/editorial-governance.json").records.map(p => [p.route, p]));
const isoDate = /^\d{4}-\d{2}-\d{2}$/u;

function checkPage(html, file, route) {
  const $ = cheerio.load(html);
  let count = 0;
  $("[data-program-id][data-verified-at], .program-menu-link[data-program-id], body[data-program-id], [data-program-status][data-program-id]").each((_, node) => {
    const el = $(node);
    const id = el.attr("data-program-id");
    const ref = programs.get(id);
    const label = file + " · " + id + " · " + node.name;
    assert.ok(ref, label + " absent din registru");
    const required = el.is(".program-menu-link,[data-verified-at]") || (el.is("body") && ref.pageUrl === route);
    for (const [attr, key] of Object.entries({
      "verified-at": "verifiedAt", "program-status": "status", "source-url": "sourceUrl",
      "status-label": "statusLabel", "application-end": "applicationEnd", "consultation-end": "consultationEnd"
    })) {
      const actual = el.attr("data-" + attr);
      if (actual == null && (!required || !["verified-at", "program-status", "source-url"].includes(attr))) continue;
      assert.equal(actual, ref[key], label + " · " + attr + " · " + actual + " ≠ " + ref[key]);
    }
    if (el.is(".program-menu-link")) assert.equal(el.attr("href"), ref.pageUrl, label + " · destinație");
    count++;
  });
  const record = editorial.get(route);
  if (record) {
    for (const [key, attr] of [["verifiedAt","data-editorial-verified-at"],["lastMeaningfulUpdate","data-date-modified"]]) {
      const value = $("body").attr(attr);
      if (value && isoDate.test(record[key])) assert.equal(value, record[key], file + " · " + key);
    }
    const sourceDate = record.officialSourceUpdatedAt;
    if (sourceDate && isoDate.test(sourceDate)) assert.ok(Number.isFinite(Date.parse(sourceDate)), file + " · sursă");
  }
  return count;
}

const sample = programs.get("e-drive");
const fixture = '<a class="program-menu-link" href="' + sample.pageUrl +
  '" data-program-id="e-drive" data-verified-at="' + sample.verifiedAt +
  '" data-program-status="' + sample.status + '" data-source-url="' + sample.sourceUrl + '"></a>';
assert.throws(() => checkPage(fixture + fixture.replace(sample.verifiedAt, "2000-01-01"), "test.html", ""), /test.html.*e-drive.*verified-at/u);
assert.equal(checkPage(fixture + '<time datetime="2020-01-01">Ediție anterioară</time>', "test.html", ""), 1);
const errors = [];
let checked = 0;
for (const route of sitemapRoutes(root)) {
  const file = fileForRoute(root, route);
  try { checked += checkPage(fs.readFileSync(file, "utf8"), path.relative(root, file), route); }
  catch (error) { errors.push(error.message); }
}
if (errors.length) throw new Error(errors.length + " pagini\n" + errors.slice(0, 6).join("\n"));
console.log("Program surfaces OK · " + checked);
