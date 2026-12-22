"use strict";

const cheerio = require("cheerio");
const entries = require("../config/funding-guidance.json");

function escapeText(value) {
  return String(value).replace(/&/gu, "&amp;").replace(/</gu, "&lt;").replace(/>/gu, "&gt;").replace(/"/gu, "&quot;");
}

function intentAttributes(id) {
  if (!id) return "";
  if (!/^[a-z][a-z0-9_]{1,63}$/u.test(id)) throw new Error("Identificator de navigare invalid");
  return ' data-funding-intent="' + id + '" data-analytics-cta-id="' + id + '"';
}

function formatLinks(items) {
  return "<ul>" + items.map(([label, href, id]) => '<li><a href="' + escapeText(href) + '"' + intentAttributes(id) + '>' + escapeText(label) + '</a></li>').join("") + "</ul>";
}

function formatGuidance(entry, route) {
  const target = entry.contactProgram ? "/contact#program_slug=" + encodeURIComponent(entry.contactProgram) + "&amp;source_page=" + encodeURIComponent(route) : entry.offerLabel ? "/contact#source_page=" + encodeURIComponent(route) : "/contact";
  const source = entry.answerSource && entry.links.find(([, href]) => href === entry.answerSource);
  if (entry.answerSource && (!source || !source[1].startsWith('https://'))) {
    throw new Error("Sursă lipsă pentru răspunsul de pe " + route);
  }
  const reference = source ? '<p class="funding-source"><a href="' + escapeText(source[1]) + '"' +
    intentAttributes(source[2]) + '>' + escapeText(source[0]) + '</a></p>' : '';
  const detail = entry.decisionSource && entry.links.find(([, href]) => href === entry.decisionSource);
  if (entry.decisionSource && (!entry.decision || !detail || !detail[1].startsWith("https://") || detail === source)) {
    throw new Error("Sursă secundară invalidă pe " + route);
  }
  const detailLink = detail ? '<p class="funding-source"><a href="' + escapeText(detail[1]) + '"' +
    intentAttributes(detail[2]) + '>' + escapeText(detail[0]) + '</a></p>' : '';
  const related = entry.links.filter(link => link !== source && link !== detail);
  const decision = entry.decision ? '<div class="decision-guide"' + (entry.decisionAnchor ? ' id="' + escapeText(entry.decisionAnchor) + '"' : '') + '><h3>' + escapeText(entry.decision[0]) +
    '</h3><p>' + escapeText(entry.decision[1]) + '</p>' + detailLink + '</div>' : '';
  const table = entry.table;
  const anchor = table?.id ? ' id="' + escapeText(table.id) + '"' : "";
  const practice = entry.practice;
  if (practice && (!table?.id || !practice.label || !practice.question || !practice.answer)) {
    throw new Error("Exemplu incomplet pe " + route);
  }
  const jump = practice ? '<p class="funding-case-link"><a href="#' + escapeText(table.id) + '"' +
    intentAttributes(practice.intent) + '>' + escapeText(practice.label) + '</a></p>' : '';
  const extra = practice ? '<div class="funding-case"><h3>' + escapeText(practice.question) + '</h3><p>' +
    escapeText(practice.answer) + '</p>' + (practice.links?.length ? formatLinks(practice.links) : '') + '</div>' : '';
  const comparison = table ? '<div class="funding-table"' + anchor + ' role="region" tabindex="0" aria-label="' + escapeText(table.caption) + '"><table><caption>' +
    escapeText(table.caption) + '</caption><thead><tr>' + table.columns.map(label => '<th scope="col">' + escapeText(label) + '</th>').join('') +
    '</tr></thead><tbody>' + table.rows.map((row, i) => '<tr><th scope="row">' + escapeText(row[0]) + (table.rowLinks?.[i] ? formatLinks(table.rowLinks[i]) : '') + '</th>' +
      row.slice(1).map(text => '<td>' + escapeText(text) + '</td>').join('') + '</tr>').join('') + '</tbody></table></div>' : '';
  const steps = entry.steps ? '<ol>' + entry.steps.map(text => '<li>' + escapeText(text) + '</li>').join('') + '</ol>' : '';
  const figures = (entry.figures || []).map(([src, caption, height]) =>
    '<figure><img loading="lazy" width="600" height="' + Number(height) + '" style="width:100%;max-width:600px;height:auto" src="' +
    escapeText(src) + '" alt="' + escapeText(caption) + '"><figcaption>' + escapeText(caption) + '</figcaption></figure>').join("");
  const choices = (entry.choices || []).map(([label, explanation]) =>
    '<details><summary>' + escapeText(label) + '</summary><p>' + escapeText(explanation) + '</p></details>').join('');
  const topic = entry.topic;
  const details = topic ? '<section id="' + escapeText(topic.id) + '"><h3>' + escapeText(topic.title) + '</h3>' +
    topic.paragraphs.map(text => "<p>" + escapeText(text) + "</p>").join("") + formatLinks(topic.links) + "</section>" : "";
  const services = entry.services ? '<section id="servicii-faber" aria-labelledby="titlu-servicii-faber"><h3 id="titlu-servicii-faber">Servicii FABER pentru acest program</h3>' +
    Object.entries(entry.services).map(([name, description]) =>
      '<details><summary>' + escapeText(name) + '</summary><p>' + escapeText(description) + '</p></details>').join('') +
    '<ul><li><a href="' + target + '" data-analytics-event="cta_click" data-analytics-cta-id="program_offer">' + escapeText(entry.offerLabel || "Solicită o ofertă prin formular") + '</a></li>' +
    '<li><a href="/contact" data-whatsapp-dialog-open aria-haspopup="dialog" aria-controls="eligibility-whatsapp-dialog">Discută pe WhatsApp</a></li></ul></section>' : '';
  return '<section class="funding-guidance" id="repere-solicitant" aria-labelledby="repere-solicitant-titlu"><h2 id="repere-solicitant-titlu">' +
    escapeText(entry.question) + '</h2><p>' + escapeText(entry.answer) + '</p>' + reference + jump + decision +
    (entry.example ? '<p>' + escapeText(entry.example) + '</p>' : '') + steps + figures + comparison + extra + choices + (related.length ? formatLinks(related) : '') + details + services + '</section>';
}

// Normalize the display labels only. The AFIR identifier and underlying directory stay unchanged.
function groupLabel(name) {
  return name.replace(/Asociatia/gu, "Asociația").replace(/Actiune Locala/gu, "Acțiune Locală")
    .replace("Ariesul Mare", "Arieșul Mare").replace("Pe Mures si pe Tarnave", "Pe Mureș și pe Târnave")
    .replace("Tara Nasaudului", "Țara Năsăudului").replace("Ialomita Centrala Balaciu-Cazanesti", "Ialomița Centrală Balaciu-Căzănești")
    .replace("Colinele Buzaului", "Colinele Buzăului").replace("Cricov-Provita", "Cricov-Provița")
    .replace("Campia Blahnitei", "Câmpia Blahniței").replace("Dealurile Tarnavelor", "Dealurile Târnavelor")
    .replace("Regiunea Vlasca", "Regiunea Vlașca");
}

function countyDirectory(eol) {
  const groups = require("../assets/teritorii-gal.json");
  const counties = new Map();
  for (const [id, name, territories] of groups) {
    // A name shared by two counties is marked "A / B" in the locality lookup.
    const areas = new Set(Object.keys(territories).flatMap(area => area.split(" / ")));
    for (const area of areas) {
      if (!counties.has(area)) counties.set(area, []);
      counties.get(area).push([name, id]);
    }
  }
  const byName = ([a], [b]) => a.localeCompare(b, "ro");
  const listing = [...counties].sort(byName).map(([county, rows]) => {
    const links = rows.sort(byName).map(([name, id]) =>
      '<li><a href="https://gal.afir.ro/GalApel/Lista?g=' + encodeURIComponent(id) + '">' + escapeText(groupLabel(name)) + '</a></li>'
    ).join("");
    return "<details><summary>" + escapeText(county) + " (" + rows.length + ")</summary><ul>" + links + "</ul></details>";
  }).join(eol);
  return '<section id="apeluri-pe-judete" class="decision-guide decision-guide--standalone">' +
    '<h2>Apeluri GAL pe județe</h2><p>Alege județul investiției și deschide lista de apeluri a grupului tău pe portalul AFIR. ' +
    'Verifică numărul apelului, perioada de depunere și ultima prelungire înainte de a descărca anexele.</p>' +
    '<p>Cifrele din dreptul județelor arată câte grupuri acoperă localități din județ. Unele dintre cele ' +
    groups.length + ' de grupuri deservesc mai multe județe. Listele includ și apeluri încheiate.</p>' +
    '<div class="gal-counties">' + listing + '</div>' +
    '<p><a href="#alegere-gal">Caută după comună</a> · <a href="https://gal.afir.ro/Gal/Lista?h=1">Lista grupurilor la AFIR</a></p></section>';
}

function syncGuidance(html, route) {
  const entry = entries[route];
  if (!entry) return html;
  const $ = cheerio.load(html, { sourceCodeLocationInfo: true });
  const edits = [];
  function replace(start, end, value) {
    if (html.slice(start, end) !== value) edits.push({start, end, value});
  }
  const heading = $("h1").first();
  $("main p").each((_, node) => {
    const text = $(node).text().trim();
    if (/se verifică prin elemente concrete: cine aplică, ce documente exist/iu.test(text) && !$(node).find("a,img").length) {
      const location = node.sourceCodeLocation;
      replace(location.startOffset, location.endOffset, "");
    }
  });
  const hero = heading.closest(".hero, .post-hero, .article-hero, .program-hero").first();
  if (route === "/apeluri-gal") {
    const previous = $("#apeluri-pe-judete")[0]?.sourceCodeLocation;
    const searchEnd = $("#alegere-gal")[0].sourceCodeLocation.endOffset;
    replace(previous?.startOffset ?? searchEnd, previous?.endOffset ?? searchEnd, countyDirectory(html.includes("\r\n") ? "\r\n" : "\n"));
  }
  const existing = $("#repere-solicitant")[0];
  const position = existing || hero[0] || heading[0];
  if (!position?.sourceCodeLocation?.endTag) throw new Error("Titlu sau secțiune absentă pe " + route);
  const end = position.sourceCodeLocation.endOffset;
  replace(existing ? position.sourceCodeLocation.startOffset : end, end, formatGuidance(entry, route));
  if (entry.heading && heading.text().trim() !== entry.heading) {
    const location = heading[0].sourceCodeLocation;
    replace(location.startTag.endOffset, location.endTag.startOffset, escapeText(entry.heading));
  }
  const main = $("main").first();
  if (hero.length && !heading.closest("main").length && main.parent()[0] === hero.parent()[0]) {
    const start = hero[0].sourceCodeLocation.startOffset;
    const loc = main[0].sourceCodeLocation;
    if (start >= loc.startOffset) throw new Error("Ordine neașteptată pentru conținut pe " + route);
    replace(start, start, '<main class="funding-main" id="main-content" tabindex="-1">');
    const original = html.slice(loc.startOffset, loc.startTag.endOffset);
    replace(loc.startOffset, loc.startTag.endOffset, original.replace(/^<main/u, "<div").replace(/\s(?:id="main-content"|tabindex="-1")/gu, ""));
    replace(loc.endTag.startOffset, loc.endTag.endOffset, "</div></main>");
  }
  if (entry.quick) {
    const loc = heading[0].sourceCodeLocation;
    const previous = $('[data-funding-choices]').first()[0] || hero.find('[data-guidance-link]').first()[0];
    const htmlLinks = entry.quick.map(([label, href, id]) => '<a class="funding-jump" href="' + escapeText(href) + '"' + intentAttributes(id) + '>' + escapeText(label) + '</a>').join(' ');
    replace(previous ? previous.sourceCodeLocation.startOffset : loc.endOffset, previous ? previous.sourceCodeLocation.endOffset : loc.endOffset,
      '<div class="funding-choices" data-funding-choices>' + htmlLinks + '</div>');
  } else if (hero.length && !entry.action && !hero.find("[data-guidance-link]").length) {
    const loc = heading[0].sourceCodeLocation;
    const label = entry.jump || entry.question;
    replace(loc.endOffset, loc.endOffset, '<a class="funding-jump" data-guidance-link href="#repere-solicitant">' + escapeText(label) + '</a>');
  }
  if (entry.action && hero.length) {
    const link = hero.find("a.btn, a.btn-primary, a.program-btn").first()[0];
    if (link?.sourceCodeLocation?.endTag) {
      const [label, href] = entry.action;
      const loc = link.sourceCodeLocation;
      const open = html.slice(loc.startOffset, loc.startTag.endOffset).replace(/\bhref="[^"]*"/u,'href="' + escapeText(href) + '"')
        .replace(/data-analytics-target="[^"]*"/u,'data-analytics-target="' + escapeText(href) + '"');
      replace(loc.startOffset, loc.endOffset, open + escapeText(label) + "</a>");
    }
  }
  $("main table, .post-container table").each((_, node) => {
    const table = $(node);
    table.find("thead th:not([scope])").each((_, n) => {
      const loc = n.sourceCodeLocation?.startTag;
      if (loc && !$(n).attr("colspan")) replace(loc.startOffset, loc.endOffset, html.slice(loc.startOffset, loc.endOffset).replace(/>$/u,' scope="col">'));
    });
    const wrap = table.parent();
    if (wrap.is("article.panel") && node.sourceCodeLocation?.endTag) {
      const label = table.find("caption").first().text().trim() || wrap.find("h2,h3").first().text().trim() || "Tabel comparativ";
      const loc = node.sourceCodeLocation;
      replace(loc.startOffset, loc.startOffset, '<div class="table-wrap" role="region" tabindex="0" aria-label="' + escapeText(label) + '">');
      replace(loc.endOffset, loc.endOffset, '</div>');
      return;
    }
    if (!wrap.is(".table-scroll, .table-wrap, .table-wrapper, .program-table-wrap, .comparison-table-wrap, .table-responsive") || wrap.children("table").length !== 1) return;
    const label = table.find("caption").first().text().trim() || table.closest("section").find("h2,h3").first().text().trim() || "Tabel comparativ";
    const loc = wrap[0].sourceCodeLocation?.startTag;
    if (!loc) return;
    let tag = html.slice(loc.startOffset, loc.endOffset);
    for (const [key,value] of [["tabindex","0"],["role","region"],["aria-label",label]]) {
      if (wrap.attr(key) == null && !(key === "aria-label" && wrap.attr("aria-labelledby"))) tag = tag.replace(/>$/u, ' ' + key + '="' + escapeText(value) + '">');
    }
    replace(loc.startOffset, loc.endOffset, tag);
  });
  for (const {start, end: stop, value} of edits.sort((a,b) => b.start-a.start || b.end-a.end)) html = html.slice(0,start) + value + html.slice(stop);
  return html;
}
module.exports = { entries, syncGuidance };
