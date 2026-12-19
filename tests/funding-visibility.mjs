import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
const require = createRequire(import.meta.url);
const {load} = require('cheerio');
const {sitemapRoutes, fileForRoute} = require('../tools/structured-data-utils');
const root = path.resolve(import.meta.dirname, '..');
const routes = sitemapRoutes(root, 'sitemap-programs.xml');
const read = route => load(fs.readFileSync(fileForRoute(root, route), 'utf8'));
const contact = read('/contact');
const overview = read('/');
const fields = ['title', 'description', 'h1', 'image', 'question', 'action'];
const seen = Object.fromEntries(fields.map(key => [key, new Set()]));
const intentIds = new Set();
for (const route of routes) {
  const $ = read(route);
  const title = $('head > title').text().trim();
  const description = $('meta[name=description]').attr('content');
  const h1 = $('h1').text().trim();
  const image = $('meta[property="og:image"]').attr('content');
  const question = $('#repere-solicitant :is(h2,h3)').first().text().trim();
  const link = $('main a[data-analytics-cta-id="program_offer"]');
  const action = link.text().trim();
  const jumps = $('main [data-funding-choices] a');
  assert(jumps.length >= 2 && jumps.length === jumps.filter('[data-funding-intent]').length, route + ' choices');
  const destinations = new Set();
  for (const node of $('main a[data-funding-intent]').toArray()) {
    const id = $(node).attr('data-funding-intent');
    assert.match(id, /^[a-z][a-z0-9_]{1,63}$/);
    assert.equal(id, $(node).attr('data-analytics-cta-id'));
    assert(!intentIds.has(id), route + ' duplicate identifier ' + id);
    intentIds.add(id);
    const url = new URL($(node).attr('href'), 'https://atelierdeconsultanta.ro' + route);
    assert.equal(url.protocol, 'https:');
    assert(!destinations.has(url.href), route + ' duplicate choice ' + url.href);
    destinations.add(url.href);
    if (url.hostname !== 'atelierdeconsultanta.ro') continue;
    const dest = url.pathname === route ? $ : read(url.pathname);
    if (url.hash) assert.equal(dest('[id="' + decodeURIComponent(url.hash.slice(1)) + '"]').length, 1, route + ' ' + url.href);
  }
  for (const [key,value] of Object.entries({title, description, h1, image, question, action})) {
    assert(value && !seen[key].has(value), route + ' missing or duplicate ' + key);
    seen[key].add(value);
  }
  assert.equal($('h1').length, 1, route);
  assert(fs.existsSync(path.join(root, new URL(image).pathname)), route);
  const graph = JSON.parse($('script[type="application/ld+json"]').first().html())['@graph'];
  const web = graph.find(node => node['@type'] === 'WebPage');
  assert.equal(web.primaryImageOfPage.url, image, route);
  assert(web.citation?.length, route + ' source');
  const reference = $('#repere-solicitant-titlu + p + p.funding-source > a');
  assert.equal(reference.length, 1, route + ' missing primary source after answer');
  assert.match(reference.attr('href'), /^https:\/\//u, route + ' primary source URL');
  assert(reference.text().trim().length > 5, route + ' source label');
  const sources = new Set($('main a[href]').map((_,a) => $(a).attr('href')).get());
  const citedUrls = new Set();
  for (const ref of web.citation) {
    const node = graph.find(n => n['@id'] === ref['@id']) || graph.find(n => n.subjectOf?.['@id'] === ref['@id'])?.subjectOf;
    citedUrls.add(node?.url);
    assert(node?.url && sources.has(node.url), route + ' invisible citation ' + ref['@id']);
  }
  assert.equal(link.length, 1, route);
  const target = new URL(link.attr('href'), web.url);
  assert.equal(target.pathname, '/contact');
  assert(citedUrls.has(reference.attr('href')), route + ' primary source absent from WebPage.citation');
  assert.equal(reference.attr('data-analytics-event'), 'source_document_click', route + ' source analytics');
  const table = $('#repere-solicitant .funding-table[id]');
  assert.equal(table.length, 1, route + ' comparison table');
  assert.match(table.attr('id'), /^[a-z][a-z0-9-]+$/);
  assert.equal($('[id="' + table.attr('id') + '"]').length, 1, route + ' unique table anchor');
  assert.equal(table.find('caption').text().trim(), table.attr('aria-label'));
  const columns = table.find('thead th[scope="col"]').length;
  assert(columns >= 2 && table.find('tbody tr').length >= 2, route + ' comparison content');
  for (const row of table.find('tbody tr').toArray()) {
    assert.equal($(row).find('th[scope="row"]').length, 1, route + ' row label');
    assert.equal($(row).children().length, columns, route + ' complete row');
  }
  for (const source of $('#repere-solicitant .decision-guide .funding-source a').toArray()) {
    assert(citedUrls.has($(source).attr('href')), route + ' decision source missing in structured data');
    assert.equal($(source).attr('data-analytics-event'), 'source_document_click', route + ' decision source analytics');
  }
  for (const anchor of $('#repere-solicitant a[href^="/"][href*="#"]').toArray()) {
    const url = new URL($(anchor).attr('href'), web.url);
    if (!routes.includes(url.pathname) || !url.hash) continue;
    assert.equal(read(url.pathname)('[id="' + decodeURIComponent(url.hash.slice(1)) + '"]').length, 1, route + ' ' + url.href);
  }
  const params = new URLSearchParams(target.hash.slice(1));
  assert.equal(params.get('source_page'), route);
  if (route !== '/fonduri-regionale') {
    const id = params.get('program_slug');
    assert(id, route);
    for (const doc of [contact, overview]) assert.equal(doc('#contact-program option[value="' + id + '"]').length, 1, route);
  }
}
console.log('PASS ' + routes.length + ' funding routes: distinct metadata, questions, source links, social cards and contact targets.');
