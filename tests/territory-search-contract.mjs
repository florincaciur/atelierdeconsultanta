import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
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
