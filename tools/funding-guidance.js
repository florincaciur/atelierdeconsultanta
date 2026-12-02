"use strict";

const cheerio = require("cheerio");
const entries = require("../config/funding-guidance.json");

function escapeText(value) {
  return String(value).replace(/&/gu, "&amp;").replace(/</gu, "&lt;").replace(/>/gu, "&gt;").replace(/"/gu, "&quot;");
}

function formatGuidance(entry) {
  const links = entry.links.map(([label, href]) => '<li><a href="' + escapeText(href) + '">' + escapeText(label) + '</a></li>').join("");
  return '<section class="funding-guidance" id="repere-solicitant" aria-labelledby="repere-solicitant-titlu"><h2 id="repere-solicitant-titlu">' +
    escapeText(entry.question) + '</h2><p>' + escapeText(entry.answer) + '</p>' +
    (entry.example ? '<p>' + escapeText(entry.example) + '</p>' : '') + '<ul>' + links + '</ul></section>';
}

function syncGuidance(html, route) {
  const entry = entries[route];
  if (!entry) return html;
  const $ = cheerio.load(html, { sourceCodeLocationInfo: true });
  const existing = $("#repere-solicitant")[0];
  const heading = $("h1").first();
  const hero = heading.closest(".hero, .post-hero, .article-hero, .program-hero")[0];
  const position = existing || hero || heading[0];
  if (!position?.sourceCodeLocation?.endTag) throw new Error("Titlu sau secțiune absentă pe " + route);
  const end = position.sourceCodeLocation.endOffset;
  const start = existing ? position.sourceCodeLocation.startOffset : end;
  const section = formatGuidance(entry);
  return html.slice(0, start) + section + html.slice(end);
}

module.exports = { syncGuidance };
