#!/usr/bin/env node
"use strict";

require("./fs-write-retry");

const fs = require("fs");
const path = require("path");
const cheerio = require("cheerio");
const {
  ORGANIZATION_ID,
  PAGE_KINDS,
  articleSchema,
  breadcrumbItemsForPath,
  breadcrumbSchema,
  faqPageSchema,
  fundingProgramSchema,
  jsonLdGraph,
  organizationSchema,
  pageKindForPath,
  serviceSchema,
  webApplicationSchema,
  webPageSchema,
  websiteSchema
} = require("./schema-helpers");
const {
  loadProgramConfig,
  programForRoute
} = require("./program-factual-governance");
const { normalizeJsonLdValue } = require("./normalize-copy-ro");
const {
  SITE,
  cleanText,
  comparableText,
  fileForRoute,
  graphNodes,
  hasType,
  loadPageHints,
  sitemapRoutes,
  typesOf,
  visibleFaqItems
} = require("./structured-data-utils");
const { buildInventory } = require("./generate-route-inventory");
const { isCompleteRecord, loadEditorialGovernance, renderEditorialByline } = require("./editorial-governance");

const ROOT = path.resolve(__dirname, "..");
const CHECK_ONLY = process.argv.includes("--check");
const CONTENT_TYPES = new Set(["Article", "BlogPosting", "NewsArticle", "Service", "GovernmentService", "WebApplication"]);
const PROGRAMS = loadProgramConfig().programs;
const { isOfficialUrl } = require("./generate-status-governance-docs");
const fundingRoutes = new Set(sitemapRoutes(ROOT, "sitemap-programs.xml"));
// Exact links for local authorities and the specific legislative texts reviewed for the funding pages.
const localEvidence = new Set([
  "https://www.ilegis.ro/oficiale/index/act/317153",
  "https://tinutulbarsei.ro/2026/10/26/prelungire-apeluri-de-selectie-investitii-publice-in-tinutul-barsei-si-investitii-in-sanatate-in-tinutul-barsei/",
  "https://www.legistm.ro/legislatie/acte-normative/10-ORDIN-1649-07-12-2026",
  "https://www.legistm.ro/legislatie/acte-normative/9-HOTARARE-1034-10-12-2026",
  "https://tinutulbarsei.ro/noutati/",
  "https://tinutulbarsei.ro/wp-content/uploads/2025/07/SDL-2023-2027-GAL-Tinutul-Barsei-3.pdf",
  "https://mtransporturi.maps.arcgis.com/apps/webappviewer/index.html?id=af599b237eb1476e8f20b6620b553d99",
  "https://adrvest.ro/wp-content/uploads/2025/11/Comunicat_ultima_luna_PTJ.pdf"
]);
const EDITORIAL = loadEditorialGovernance().byRoute;

function isBrandedOrganization(node) {
  if (!node || typeof node !== "object" || !hasType(node, "Organization")) return false;
  if (node["@id"] === ORGANIZATION_ID) return true;
  const name = comparableText(node.name || "");
  return name.includes("atelier de consultanta") || name === "faber" || name.startsWith("faber atelier de consultanta");
}

function canonicalizeReferences(value, topLevel = false) {
  if (Array.isArray(value)) return value.map((item) => canonicalizeReferences(item, false));
  if (!value || typeof value !== "object") return value;
  if (!topLevel && isBrandedOrganization(value)) return { "@id": ORGANIZATION_ID };
  return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, canonicalizeReferences(child, false)]));
}

function canonicalFromDocument($, route) {
  const href = $("link[rel='canonical']").first().attr("href");
  try {
    const parsed = new URL(href || route, SITE);
    if (parsed.origin === SITE) return `${SITE}${parsed.pathname === "/" ? "/" : parsed.pathname.replace(/\/$/u, "")}`;
  } catch {
    // Auditul va raporta separat un canonical invalid; sincronizarea folosește ruta.
  }
  return `${SITE}${route}`;
}

function firstNode(nodes, type) {
  return nodes.find((node) => hasType(node, type));
}

function firstContentNode(nodes) {
  return nodes.find((node) => typesOf(node).some((type) => CONTENT_TYPES.has(type)));
}

function inferPageKind(route, hints, nodes) {
  void nodes;
  return pageKindForPath(route, hints || {});
}

function editorialDates(nodes, hints) {
  void nodes;
  return {
    datePublished: hints?.publishedAt,
    dateModified: hints?.updatedAt
  };
}

function contentEntity(pageKind, options) {
  const { canonical, name, description, dates, existing } = options;
  if (pageKind === PAGE_KINDS.ARTICLE) {
    const schema = articleSchema({
      url: canonical,
      headline: name,
      description,
      datePublished: dates.datePublished,
      dateModified: dates.dateModified,
      author: options.author || { "@id": ORGANIZATION_ID }
    });
    for (const key of ["about", "articleSection", "image", "keywords", "wordCount"]) {
      if (existing?.[key] !== undefined) schema[key] = existing[key];
    }
    if (Array.isArray(options.citation) && options.citation.length) schema.citation = options.citation;
    return schema;
  }

  if (pageKind === PAGE_KINDS.SERVICE) {
    const schema = serviceSchema({
      url: canonical,
      name,
      description,
      serviceType: existing?.serviceType || existing?.category || "Consultanță pentru fonduri europene"
    });
    if (Array.isArray(options.citation) && options.citation.length) schema.citation = options.citation;
    return schema;
  }

  if (pageKind === PAGE_KINDS.WEB_APPLICATION) {
    return webApplicationSchema({
      url: canonical,
      name,
      description,
      applicationCategory: "BusinessApplication",
      citation: options.citation
    });
  }

  return null;
}

function citationGraph(canonical, citations, factualProgram) {
  const definitions = [];
  const references = [];
  for (const [index, citation] of (citations || []).entries()) {
    const programSource = factualProgram && citation?.url === factualProgram.sourceUrl;
    const id = programSource
      ? `${SITE}${factualProgram.pageUrl}#official-source`
      : `${canonical}#citation-${index + 1}`;
    references.push({ "@id": id });
    if (!programSource) definitions.push({ ...citation, "@id": id });
  }
  return { definitions, references };
}

function synchronizedGraph(html, route, hints) {
  const $ = cheerio.load(html, { decodeEntities: false });
  const scripts = $("script[type='application/ld+json']");
  const parsedNodes = [];
  scripts.each((_, script) => {
    const raw = $(script).html().trim();
    if (!raw) return;
    parsedNodes.push(...graphNodes(JSON.parse(raw)));
  });

  const normalizedNodes = parsedNodes.map((node) => normalizeJsonLdValue(canonicalizeReferences(node, true)));
  const canonical = canonicalFromDocument($, route);
  const title = cleanText($("h1").first().text() || $("head > title").first().text());
  const description = cleanText($("meta[name='description']").attr("content") || firstNode(normalizedNodes, "WebPage")?.description || "");
  const pageKind = inferPageKind(route, hints, normalizedNodes);
  const dates = editorialDates(normalizedNodes, hints);
  const existingContent = pageKind === PAGE_KINDS.ARTICLE
    ? normalizedNodes.find((node) => hasType(node, "Article") || hasType(node, "BlogPosting") || hasType(node, "NewsArticle"))
    : firstContentNode(normalizedNodes);
  const factualProgram = programForRoute(route, PROGRAMS);
  const sources = [...(hints?.citation || [])];
  if (fundingRoutes.has(route)) {
    // Limit references to official documents and reviewed sources linked in the visible guidance.
    const seen = new Set(sources.map(source => source.url));
    $("#repere-solicitant a[href^='https://']").each((_, link) => {
      const url = $(link).attr("href");
      const name = cleanText($(link).text());
      if (!name || seen.has(url) || !(isOfficialUrl(url) || localEvidence.has(url))) return;
      seen.add(url);
      sources.push({ "@type": "CreativeWork", name, url });
    });
  }
  const citations = citationGraph(canonical, sources, factualProgram);

  const pageNode = webPageSchema({
    url: canonical,
    name: title,
    description,
    datePublished: dates.datePublished,
    dateModified: dates.dateModified,
    citation: citations.references
  });
  if (fundingRoutes.has(route)) {
    const image = $("meta[property='og:image']").attr("content");
    if (image?.startsWith(SITE + "/assets/share/")) {
      pageNode.primaryImageOfPage = { "@type": "ImageObject", url: image, caption: cleanText($("meta[property='og:image:alt']").attr("content") || title) };
    }
  }
  const measureSections = $("main section.edrive-measure[id]");
  if (measureSections.length) {
    pageNode.hasPart = measureSections.toArray().map(section => {
      const element = $(section);
      const guide = element.find(".edrive-measure__version a[href]").first();
      const guideUrl = guide.attr("href");
      return {
        "@type": "WebPageElement",
        "@id": `${canonical}#${element.attr('id')}`,
        url: `${canonical}#${element.attr('id')}`,
        name: cleanText(element.find('h2').first().text()),
        description: cleanText(element.find('.edrive-measure__heading > div > p').last().text()),
        inLanguage: "ro-RO",
        isPartOf: { "@id": `${canonical}#webpage` },
        citation: guideUrl ? [
          ...citations.references,
          {
            "@type": "CreativeWork",
            "@id": `${canonical}#ghid-${element.attr("id")}`,
            name: cleanText(guide.text()),
            url: guideUrl
          }
        ] : citations.references
      };
    });
  }
  const editorialRecord = EDITORIAL.get(route);
  const confirmedPerson = isCompleteRecord(editorialRecord) && editorialRecord.attributionType === "person" && editorialRecord.personalNameConsent === true && editorialRecord.authorProfileUrl;
  const author = confirmedPerson ? { "@type": "Person", name: editorialRecord.author, url: editorialRecord.authorProfileUrl } : null;
  const content = contentEntity(pageKind, { canonical, name: title, description, dates, existing: existingContent, citation: citations.references, author });
  if (content && citations.references.length && !content.citation) content.citation = citations.references;
  if (content) pageNode.mainEntity = { "@id": content["@id"] };
  if (factualProgram) {
    const programId = `${SITE}${factualProgram.pageUrl}#funding-program`;
    pageNode.about = { "@id": programId };
    if (content) content.about = { "@id": programId };
  }

  const visibleFaq = visibleFaqItems($);
  const faq = visibleFaq.length >= 2
    ? faqPageSchema(visibleFaq.map((item) => [item.question, item.answer]), { minItems: 2, url: canonical })
    : null;

  const nodes = [
    organizationSchema(),
    websiteSchema(),
    pageNode,
    breadcrumbSchema(breadcrumbItemsForPath(route, title)),
    content,
    ...citations.definitions,
    factualProgram ? fundingProgramSchema(factualProgram) : null,
    faq
  ].filter(Boolean);

  return jsonLdGraph(normalizeJsonLdValue(nodes));
}

function replaceScripts(html, serialized) {
  let replaced = false;
  const documentSerialized = html.includes("\r\n") ? serialized.replace(/\n/gu, "\r\n") : serialized;
  const output = html.replace(/<script\b[^>]*\btype=["']application\/ld\+json["'][^>]*>[\s\S]*?<\/script>/giu, (full) => {
    if (replaced) return "";
    replaced = true;
    const opening = full.match(/^<script\b[^>]*>/iu)?.[0] || '<script type="application/ld+json">';
    return `${opening}${documentSerialized}</script>`;
  });
  return output.replace(/[ \t]+$/gmu, "");
}

function main() {
  const hints = loadPageHints(ROOT);
  const changed = [];
  const routes = buildInventory().routes
    .filter((route) => route.indexable)
    .map((route) => route.route)
    .sort((left, right) => left.localeCompare(right));
  for (const route of routes) {
    const primaryFile = fileForRoute(ROOT, route);
    if (!fs.existsSync(primaryFile)) throw new Error(`Lipsește fișierul pentru ruta indexabilă ${route}: ${primaryFile}`);
    const clean = route.replace(/^\//u, "");
    const files = [...new Set([
      primaryFile,
      route === "/" ? primaryFile : path.join(ROOT, `${clean}.html`),
      route === "/" ? primaryFile : path.join(ROOT, clean, "index.html")
    ])].filter((file) => fs.existsSync(file));
    for (const file of files) {
      const html = fs.readFileSync(file, "utf8");
      const $ = cheerio.load(html, { decodeEntities: false });
      if ($("body").attr("data-publication-state") === "pending_validation") continue;
      if (!$("script[type='application/ld+json']").length) {
        if (file === primaryFile) throw new Error(`Lipsește JSON-LD pe ruta indexabilă ${route}: ${path.relative(ROOT, file)}`);
        continue;
      }

      let serialized;
      try {
        serialized = synchronizedGraph(html, route, hints.get(route));
      } catch (error) {
        throw new Error(`${route}: ${error.message}`);
      }
      let next = replaceScripts(html, serialized);
      if (!EDITORIAL.has(route) && pageKindForPath(route, hints.get(route) || {}) === PAGE_KINDS.ARTICLE && !$(".editorial-governance__byline").length) {
        const eol = next.includes("\r\n") ? "\r\n" : "\n";
        next = next.replace(/<\/main>/iu, (closing) => renderEditorialByline() + eol + closing);
      }
      if (next === html) continue;
      changed.push(path.relative(ROOT, file).split(path.sep).join("/"));
      if (!CHECK_ONLY) fs.writeFileSync(file, next, "utf8");
    }
  }

  if (CHECK_ONLY && changed.length) {
    console.error(`JSON-LD nesincronizat în ${changed.length} fișiere:\n${changed.map((file) => `- ${file}`).join("\n")}`);
    process.exitCode = 1;
    return;
  }
  console.log(`${CHECK_ONLY ? "Verificate" : "Sincronizate"} ${routes.length} pagini indexabile sau pagini publice de program; ${changed.length} ${CHECK_ONLY ? "neconforme" : "actualizate"}.`);
}

if (require.main === module) main();

module.exports = { synchronizedGraph };
