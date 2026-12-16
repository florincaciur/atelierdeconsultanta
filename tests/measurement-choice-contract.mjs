import assert from "node:assert/strict";
import { chromium } from "playwright";

const browser = await chromium.launch();
const origin = "https://atelierdeconsultanta.ro";
try {
  for (const [width, privacy] of [[320, false], [360, true], [390, false], [768, false], [1366, false]]) {
    const page = await browser.newPage({ viewport: { width, height: 820 } });
    if (privacy) await page.addInitScript(() => Object.defineProperty(navigator, "globalPrivacyControl", { value: true }));
    const scripts = [];
    await page.route("**/*", async route => {
      const url = new URL(route.request().url());
      if (url.origin !== origin) {
        if (url.hostname === "www.googletagmanager.com" || url.hostname === "www.clarity.ms") scripts.push(url.hostname);
        return route.abort();
      }
      const path = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
      if (!/^(index\.html|assets\/[\w-]+\.(js|css))$/.test(path)) return route.abort();
      return route.fulfill({ path });
    });
    await page.goto(origin + "/?utm_source=bing&email=private%40example.org");
    const stats = () => page.evaluate(() => ({
      allowed: FaberMeasurement.allowed(),
      configs: dataLayer.filter(entry => entry[0] === "config").map(entry => entry[2].page_location),
      captured: !!sessionStorage.getItem("faber_first_touch_v1")
    }));
    const off = { allowed: false, configs: [], captured: false };
    assert.deepEqual(await stats(), off);
    const open = page.locator(".faber-cookie-control");
    const select = choice => page.locator("#masurare-faber [data-choice=" + choice + "]").click({ timeout: 5000 });
    if (privacy) {
      assert.equal(await page.locator("#masurare-faber [data-choice]").count(), 0);
    } else {
      for (const option of ["granted", "denied"]) {
        const button = page.locator("#masurare-faber [data-choice=" + option + "]");
        assert(await button.evaluate(el => {
          const box = el.getBoundingClientRect();
          return box.top >= 0 && box.bottom <= innerHeight && document.elementFromPoint(box.x + box.width/2, box.y + box.height/2) === el;
        }), option + " must be accessible on first view at " + width);
      }
      await select("denied");
      await page.reload();
      assert.deepEqual(await stats(), off);
      assert.deepEqual(scripts, []);
      await open.click({ timeout: 5000 });
      await select("granted");
      const on = { allowed: true, configs: [origin + "/"], captured: true };
      assert.deepEqual(await stats(), on);
      const channel = () => page.evaluate(() => FaberAnalytics.getCrmAttribution().source_channel);
      assert.equal(await channel(), "bing");
      await page.evaluate(() => {
        window.clarity = () => { throw Error("unavailable"); };
        FaberAnalytics.track("source_document_click", { cta_id: "guide" });
      });
      assert.equal(await page.evaluate(() => dataLayer.filter(entry =>
        entry[0] === "event" && entry[1] === "faber_source_document_click" && entry[2].source_channel === "bing"
      ).length), 1);
      await page.reload();
      assert.deepEqual(await stats(), on);
      await page.evaluate(() => { window.clarity = () => { throw Error("unavailable"); }; });
      await open.click({ timeout: 5000 });
      await select("denied");
      assert.deepEqual(await stats(), { ...off, configs: on.configs });
      assert.equal(await channel(), "unknown");
      await page.reload();
      assert.deepEqual(await stats(), off);
    }
    assert.equal(scripts.filter(h => h === "www.googletagmanager.com").length, privacy ? 0 : 2);
    await page.close();
  }
  console.log("Measurement preferences passed with isolated network, withdrawal, reload and GPC.");
} finally {
  await browser.close();
}
