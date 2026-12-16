import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import { load } from "cheerio";
import { chromium } from "playwright";

const read = async file => readFile(new URL("../" + file, import.meta.url), "utf8");
const gal = JSON.parse(await read("assets/teritorii-gal.json"));
const ptj = JSON.parse(await read("assets/teritorii-ptj.json"));
assert.equal(new Set(gal.map(row => row[0])).size, 246);
assert.equal(ptj.length, 521);
assert.equal(ptj.filter(row => row[2]).length, 6);
assert.equal(new Set(ptj.map(row => row[1])).size, 6);
for (const [id, name, counties] of gal) {
  assert.match(id, /^[\da-f-]{36}$/);
  assert(!JSON.stringify([name, counties]).includes("@"));
  assert(Object.values(counties).flat().length);
}
const $ = load(await read("apeluri-gal/index.html"));
const directory = $("#apeluri-pe-judete details");
assert.equal(directory.length, 41);
assert.equal($(".hero-actions a").first().attr("href"), "#alegere-gal");
const expected = new Set();
for (const [id, , areas] of gal) {
  for (const county of Object.keys(areas).flatMap(area => area.split(" / "))) {
    expected.add(county + ":" + id);
  }
}
directory.each((_, section) => {
  const county = $(section).find("summary").text().replace(/ \(\d+\)$/, "");
  $(section).find("a").each((_, link) => {
    const url = new URL($(link).attr("href"));
    assert.equal(url.origin + url.pathname, "https://gal.afir.ro/GalApel/Lista");
    assert(expected.delete(county + ":" + url.searchParams.get("g")), county + " invalid or duplicate group");
  });
});
assert.equal(expected.size, 0, "All groups must be reachable without JS");
const browser = await chromium.launch();
try {
  const page = await browser.newPage({ viewport: {width: 320, height: 800} });
  await page.route("**/*", async r => {
    const url = new URL(r.request().url());
    if (url.origin !== "https://atelierdeconsultanta.ro") return r.abort();
    const file = url.pathname.substring(1);
    if (/^(apeluri-gal|programul-tranzitie-justa)$/.test(file))
      return r.fulfill({ contentType: "text/html", body: await read(file + "/index.html") });
    if (/^assets\/(teritorii-(gal|ptj)\.json|decision-filters\.js)$/.test(file))
      return r.fulfill({ contentType: file.endsWith(".json") ? "application/json" : "application/javascript", body: await read(file) });
    return r.abort();
  });
  for (const [path, tests] of [
    ["apeluri-gal", [["Harman", "BÂRSEI|BARSEI"], ["Breaza", "Confirmă localitatea"]]],
    ["programul-tranzitie-justa", [["Petrosani", "PTJ/670"], ["Deva", "PTJ/669"], ["Craiova", "Dolj"]]]
  ]) {
    await page.goto("https://atelierdeconsultanta.ro/" + path);
    const input = page.locator("[data-choice-controls] input");
    for (const [text, pattern] of tests) {
      await input.fill(text, {timeout: 3000});
      assert.match(await page.locator(".territory-matches").innerText(), new RegExp(pattern));
    }
    await input.fill("xyzqqq");
    assert.equal(await page.locator(".territory-matches li").count(), 0);
    assert.match(await page.locator("[data-choice-controls] [role=status]").innerText(), /Nu am găsit/);
  }
  console.log("GAL and PTJ directory checks passed.");
} finally {
  await browser.close();
}
