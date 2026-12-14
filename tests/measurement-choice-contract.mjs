import assert from "node:assert/strict";
import { chromium } from "playwright";

const browser = await chromium.launch();
const origin = "https://atelierdeconsultanta.ro";
try {
  for (const [width, privacy] of [[320, false], [360, true], [390, false], [768, false]]) {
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
      await select("denied");
      await page.reload();
      assert.deepEqual(await stats(), off);
      assert.deepEqual(scripts, []);
      await open.click({ timeout: 5000 });
      await select("granted");
      const on = { allowed: true, configs: [origin + "/"], captured: true };
      assert.deepEqual(await stats(), on);
      await page.reload();
      assert.deepEqual(await stats(), on);
      await open.click({ timeout: 5000 });
      await select("denied");
      assert.deepEqual(await stats(), { ...off, configs: on.configs });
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
