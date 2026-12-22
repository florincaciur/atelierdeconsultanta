import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import * as cheerio from "cheerio";

const ROOT = path.resolve(import.meta.dirname, "..");
const require = createRequire(import.meta.url);
const { carouselPrograms, loadProgramConfig } = require("../tools/program-factual-governance");
const config = JSON.parse(fs.readFileSync(path.join(ROOT, "config", "homepage-decision-flow.json"), "utf8"));
const homepagePrograms = carouselPrograms(loadProgramConfig().programs);
const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
const css = fs.readFileSync(path.join(ROOT, "assets", "homepage-decision-flow.css"), "utf8");
const js = fs.readFileSync(path.join(ROOT, "assets", "homepage-decision-flow.js"), "utf8");
const $ = cheerio.load(html, { decodeEntities: false });

assert.equal((html.match(/<!-- P1_21_HOMEPAGE_FLOW_START -->/g) || []).length, 1);
assert.equal((html.match(/<!-- P1_21_HOMEPAGE_FLOW_END -->/g) || []).length, 1);
assert.equal($("main h1").length, 1, "homepage-ul trebuie să aibă un singur H1");
assert.deepEqual($("main > section").map((_, node) => $(node).attr("id")).get(), [
  "hero", "homepage-method", "priority-programs", "homepage-explorer", "homepage-contact"
]);
assert.equal($("main form").length, 1, "beneficiarul a cerut un singur formular de solicitări la final");
assert.equal($("#homepage-contact #contact-triage-form").attr("action"), "/api/contact-triage");
assert.equal($("#contact-triage-form [name='page_url']").attr("value"), "/");
assert.equal($("#contact-triage-form [name='source_page']").attr("value"), "/");
assert(html.indexOf('id="contact-triage-form"') < html.indexOf('<!-- PREFERRED_SOURCE_START -->'), "formularul trebuie să apară înaintea butonului Google");
assert.equal($("script[data-home-contact-script]").length, 1);
assert.equal($("link[data-home-contact-style]").length, 1);
assert.equal($("main [data-priority-carousel]").length, 1, "trebuie păstrat un singur carusel principal");
assert.equal($("main [data-card-carousel], main [data-program-directory]").length, 0, "componentele repetitive trebuie eliminate");
assert.equal($("[data-homepage-method-frame]").length, 5);
assert.equal($("[data-homepage-method-indicator]").length, 1, "etapa activă trebuie marcată de o singură placă mobilă");
assert.equal($("[data-homepage-explorer-frame]").length, 3);
assert.equal($("div[data-priority-slide][role='group']").length, homepagePrograms.length, "toate slide-urile caruselului trebuie să folosească un element compatibil cu rolul group");
assert.equal($("div[data-homepage-method-frame][role='tabpanel']").length, 5, "panourile metodei trebuie să folosească un element compatibil cu rolul tabpanel");
assert.equal($("div[data-homepage-explorer-frame][role='tabpanel']").length, 3, "panourile explorerului trebuie să folosească un element compatibil cu rolul tabpanel");
assert.equal($("article[role='tabpanel']").length, 0, "rolul tabpanel nu este permis pe elementul article");
assert.equal($("article[role='group']").length, 0, "rolul group nu este permis pe elementul article");
assert.equal($(".homepage-service-grid .homepage-card").length, 4);
assert.equal($(".homepage-tool-grid .homepage-card").length, 3);
assert.equal($(".homepage-proof-grid .homepage-card").length, 3);
assert.equal($("#homepage-analysis, a[href*='/dr12-vs-dr14']").length, 0);
assert.equal($(".homepage-program-hubs").length, 0);
assert(!$("main").text().includes("Explorează după familie"));
assert($("main a").length < config.baseline.desktop.mainLinks, "numărul de linkuri trebuie redus față de baseline");
assert.equal($("#homepage-contact .homepage-flow-action").attr("href"), config.contact.primaryHref);
assert.equal($("#homepage-contact .homepage-flow-action").attr("data-analytics-event"), "cta_click");
assert.equal($("#homepage-contact .homepage-flow-action").attr("data-analytics-cta-view"), "true");
const directFallback = $("#homepage-contact [data-form-alert][hidden] .contact-alternative");
assert.equal(directFallback.length, 1);
for (const [prefix, count] of [["tel:", 2], ["mailto:", 1]]) {
  const selector = `a[href^='${prefix}']`;
  const visibleContacts = $("#homepage-contact").find(selector).not(".contact-alternative a");
  assert.equal(visibleContacts.length, count);
  assert.equal(directFallback.find(selector).length, 1);
  assert.ok(visibleContacts.toArray().some(a => $(a).attr("href") === directFallback.find(selector).attr("href")));
}
assert.equal($("main > aside.long-form-toc").length, 0, "cuprinsul nu trebuie să rămână o secțiune separată în main");
assert.equal($("[data-homepage-navbar-toc]").length, 0, "cuprinsul a fost eliminat din navigare");
assert.equal($("link[data-homepage-decision-flow-style='p1_22']").length, 1);
assert.equal($("script[data-homepage-decision-flow-script='p1_22']").length, 1);
assert(!/newsletterForm|id="contactForm"|id="blog"|id="testimoniale"/.test($("main").html()), "au rămas trasee vechi în main");
assert(!/handleNewsletterSubmit|moveCardCarousel|fetch\('\/blog\.json'\)|modalOverlay|homepage-faq-toggle/.test(html), "runtime-ul componentelor eliminate trebuie șters, nu doar ascuns");
assert(css.includes("min-height: 44px") && css.includes(":focus-visible"), "lipsesc targeturile/focusul accesibil");
assert(css.includes("@media (max-width: 30rem)") && css.includes("prefers-reduced-motion"), "lipsesc reflow-ul/reduced motion");
assert(js.includes("pointerdown") && js.includes("pointerup") && js.includes("ArrowRight"));
assert(js.includes('pointerenter') && js.includes('event.pointerType !== "mouse"'), "cursorul trebuie să poată selecta etapa indicată");
assert(js.includes('indicator.dataset.activeIndex = String(activeIndex)'), "placa mobilă trebuie sincronizată cu indexul activ");
assert(js.includes('toggleAttribute("inert"'));

console.log(`Homepage decision flow PASS: ${$("main a").length} linkuri, un formular, un carusel, cinci secțiuni.`);
