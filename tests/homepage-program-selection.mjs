import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { createRequire } from 'node:module';
import { chromium } from 'playwright';
import AxeBuilder from '@axe-core/playwright';
const require=createRequire(import.meta.url), ROOT=path.resolve(import.meta.dirname,'..');
const {fileForRoute}=require('../tools/structured-data-utils');
const expected=['digitalizare-imm-regiunea-centru-apel-2','diaspora-investeste-acasa','e-move-ro','dr26-afir-irigatii','instrumente-financiare-imm','pap-2-2-1-procesare-peste','e-drive','pro-infra','sme-eco-tech','e-mobility-ro','modernizare-microintreprinderi-ne-2','autoconsum-institutii-publice','fondul-modernizare-pc1-stocare','fondul-modernizare-pc1-stocare-entitati-publice','pocidif-21','dr18-afir','afir-energie-autoconsum','hg-486-2026-industria-prelucratoare','dr12-afir','dr14-afir'];
const programs=require('../config/seo-programs.json').programs;
const closed = new Set(programs.filter(p => p.status === 'apel_inchis').map(p => p.id));
const firstClosed = expected.findIndex(id => closed.has(id));
assert(firstClosed > 0 && expected.slice(firstClosed).every(id => closed.has(id)), 'Apelurile închise trebuie grupate la final.');
const closedLabel = /(?:apel închis|sesiune închisă)/i;
const checkClosedLabel = id => ['dr12-afir', 'dr14-afir', 'hg-486-2026-industria-prelucratoare'].includes(id);
const mime={'.html':'text/html','.js':'application/javascript','.css':'text/css','.svg':'image/svg+xml','.json':'application/json','.webp':'image/webp','.woff2':'font/woff2'};
const server=http.createServer((req,res)=>{const u=new URL(req.url,'http://localhost').pathname;const f=path.extname(u)?path.join(ROOT,u):fileForRoute(ROOT,u);if(!f.startsWith(ROOT)||!fs.existsSync(f)){res.writeHead(404).end();return;}res.setHeader('Content-Type',mime[path.extname(f)]||'application/octet-stream');fs.createReadStream(f).pipe(res);});
const remote=process.argv.find(x=>x.startsWith('--base='))?.slice(7);
if(!remote)await new Promise(r=>server.listen(0,'127.0.0.1',r));
const base=remote||`http://127.0.0.1:${server.address().port}`;
const browser=await chromium.launch();
const out=path.join(ROOT,'.codex','homepage-program-screens');fs.mkdirSync(out,{recursive:true});
try {
 for(const width of [320,390,768,1440]){
  const context=await browser.newContext({viewport:{width,height:960},reducedMotion:'reduce'});
  if(!remote)await context.route('**/*',r=>new URL(r.request().url()).origin===base?r.continue():r.abort());
  const page=await context.newPage();await page.goto(base+'/');await page.evaluate(()=>document.fonts.ready);
  assert.deepEqual(await page.locator('[data-priority-slide]').evaluateAll(es=>es.map(e=>e.dataset.programId)),expected);
  assert.deepEqual(await page.locator('#hero [data-hero-program-item]').evaluateAll(es=>es.map(e=>e.dataset.programId)),expected);
  const visibleIds=()=>page.locator('#hero [data-hero-program-item]:visible').evaluateAll(es=>es.map(e=>e.dataset.programId));
  assert.deepEqual(await visibleIds(),expected.slice(0,8),`${width}px: first group only`);
  const prev=page.locator('[data-hero-program-prev]'), next=page.locator('[data-hero-program-next]');
  assert.equal(await prev.getAttribute('aria-disabled'),'true');
  await next.press('Enter');
  assert.deepEqual(await visibleIds(),expected.slice(8,16),`${width}px: second group only`);
  await next.press('Enter');
  assert.deepEqual(await visibleIds(),expected.slice(16),'third group only');
  assert.equal(await next.getAttribute('aria-disabled'),'true');
  await prev.click();
  assert.deepEqual(await visibleIds(),expected.slice(8,16));
  await prev.click();
  assert.deepEqual(await visibleIds(),expected.slice(0,8));
  for(const [i,id]of expected.entries()){
   const slide=page.locator('[data-priority-slide][aria-hidden="false"]');
   assert.equal(await slide.getAttribute('data-program-id'),id);
   if(checkClosedLabel(id)) {
    assert.match(await slide.locator('.priority-program-status').innerText(),closedLabel);
   }
   assert.equal(await slide.locator('.priority-program-link').getAttribute('href'),programs.find(p=>p.id===id).pageUrl);
   await slide.scrollIntoViewIfNeeded();
   const boxes=await slide.evaluate(el=>{const art=el.querySelector('.priority-program-art').getBoundingClientRect();return {overflow:document.documentElement.scrollWidth>innerWidth+1,overlaps:[...el.children].filter(x=>!x.classList.contains('priority-program-art')).some(x=>{const b=x.getBoundingClientRect();return b.right>art.left+2&&b.left<art.right-2&&b.bottom>art.top+2&&b.top<art.bottom-2})}});
   assert.equal(boxes.overflow,false,`${width}/${id}: horizontal overflow`);
   assert.equal(boxes.overlaps,false,`${width}/${id}: illustration overlaps copy`);
   if(width===1440||width===390)await slide.screenshot({path:path.join(out,`${width}-${i+1}-${id}.png`)});
   await page.locator('[data-priority-next]').click();
  }
  assert.equal(await page.locator('[data-priority-slide][aria-hidden="false"]').getAttribute('data-program-id'),expected[0]);
  await page.locator('[data-priority-viewport]').focus();await page.keyboard.press('ArrowLeft');
  assert.equal(await page.locator('[data-priority-slide][aria-hidden="false"]').getAttribute('data-program-id'),expected.at(-1));
  // Keep the pointer outside the preview during keyboard-only selection.
  await page.mouse.move(0,0);
  for(const [index,id] of expected.entries()){
   if(index>0 && index%8===0) await next.press('Enter');
   const link=page.locator(`#hero [data-hero-program-item][data-program-id="${id}"]`);
   await link.focus();
   if(checkClosedLabel(id)) {
    assert.match(await page.locator('[data-hero-program-status]').innerText(),closedLabel);
   }
   assert.equal(await page.locator('[data-hero-program-link]').getAttribute('href'),programs.find(p=>p.id===id).pageUrl);
  }
  const axe=await new AxeBuilder({page}).include('#hero').include('#priority-programs').withTags(['wcag2a','wcag2aa','wcag21aa','wcag22aa']).analyze();
  assert.deepEqual(axe.violations.map(x=>({id:x.id,nodes:x.nodes.map(n=>n.target)})),[],`${width}: homepage accessibility`);
  console.log(`PASS ${width}px: ${expected.length} banners/buttons, unique links, keyboard/wrap, no overlap and axe`);
  await context.close();
 }
} finally {await browser.close();if(!remote)await new Promise(r=>server.close(r));}
