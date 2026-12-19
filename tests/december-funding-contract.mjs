import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { load } from "cheerio";
import { runInNewContext } from "node:vm";

const root = path.resolve(import.meta.dirname, "..");
const read = file => fs.readFileSync(path.join(root, file), "utf8");
const guide = JSON.parse(read("config/funding-guidance.json"));
const checks = [
  ["dr26-afir-irigatii", "irigatii", [900000, 8500], /408.500/],
  ["instrumente-financiare-imm", "caen", ["3", "1721"], /ambalajelor/],
  ["pap-2-2-1-procesare-peste", "peste", [800, 60], /480 kg/],
  ["hg-486-2026-industria-prelucratoare", "industrie", [54000000, 6000000], /2.000.000/]
];

for (const [slug, type, values, pattern] of checks) {
  const route = "/" + slug;
  const $ = load(read(slug + "/index.html"));
  const box = $("main .fund-tool");
  assert.equal(box.attr("data-fund"), type);
  assert.equal($("main h1").length, 1);
  assert.equal($("#servicii-faber details").length, 4);
  assert.equal($("main .fund-contact").attr("data-analytics-event"), "cta_click");
  const target = new URL($("main .fund-contact").attr("href"), "https://atelierdeconsultanta.ro");
  assert.equal(target.origin + target.pathname + target.search, "https://atelierdeconsultanta.ro/contact");
  const context = new URLSearchParams(target.hash.slice(1));
  assert.equal(context.get("source_page"), route);
  assert.equal(context.get("program_slug"), guide[route].contactProgram);
  assert($("main a[href='" + guide[route].links[0][1] + "']").length);
  assert(Object.values(guide).filter(g => g.links?.some(pair => pair[1] === route)).length >= 3);
  assert.equal($("link[rel=canonical]").attr("href"), "https://atelierdeconsultanta.ro" + route);
  const output = {};
  const listeners = {};
  const fields = values.map(value => ({ value: String(value), valueAsNumber: Number(value), validity: { valid: true } }));
  const widget = {
    dataset: { fund: type },
    querySelector: () => output,
    querySelectorAll: () => fields,
    getAttribute: name => box.attr(name),
    addEventListener: (name, callback) => { listeners[name] = callback; }
  };
  const events = [];
  runInNewContext(read("assets/funding-checks.js"), {
    document: { querySelector: () => widget },
    window: { FaberAnalytics: { trackOnce: (name, context) => events.push([name, Object.keys(context)]) } },
    location: { pathname: route }
  });
  assert.equal(events.length, 0);
  assert.equal(widget.hidden, false);
  assert.match(output.textContent, pattern);
  listeners.change({ type: "change" });
  assert.deepEqual(events, [["calculator_start", ["cta_id", "program_slug"]], ["calculator_complete", ["cta_id", "program_slug"]]]);
  if (type === "caen") {
    assert.equal($('main a[href="https://regionordest.ro/wp-content/uploads/2026/02/Schema-ajutor-stat-instrumente-financiare-feb-2026.zip"]').length, 1);
    assert.equal(new Set(box.attr("data-rev2").split(" ")).size, 432);
    assert.equal(new Set(box.attr("data-rev3").split(" ")).size, 462);
    fields[1].value = "0210";
    listeners.change({ type: "change" });
    assert.match(output.textContent, /0210 apare/);
    fields[1].value = "0000";
    listeners.change({ type: "change" });
    assert.match(output.textContent, /nu apare/);
  } else {
    fields[1].validity.valid = false;
    listeners.change({ type: "change" });
    assert.match(output.textContent, /Completează/);
  }
}
console.log("Patru programe verificate, inclusiv calculatoarele, legăturile și evenimentele fără date din câmpuri.");
