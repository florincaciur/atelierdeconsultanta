# FABER — Atelier de Consultanță

Site static pentru [atelierdeconsultanta.ro](https://atelierdeconsultanta.ro), generat și verificat cu Node.js/npm și publicat prin Cloudflare din branch-ul de producție.

## Publicare și verificare

Cloudflare Workers Builds publică ramura `main` pe Worker-ul `atelierdeconsultanta`. Ramura `master` este oglinda Git. Domeniul principal și `www` sunt conectate direct la Worker. Configurația `wrangler.redirects.jsonc` gestionează separat redirecționările și API-urile.

1. Rulează `npm ci` și `npm run build`. Wrangler folosește aceeași comandă de build și distribuie directorul `dist`.
2. Publică versiunea verificată pe `main`, sincronizează `master` și rulează `git fetch origin`. Așteaptă rezultatul Workers Builds.
3. Fluxul GitHub Actions `Production live verification` așteaptă commitul public, verifică toate paginile din sitemap și testează contactul pe mobil. Pentru verificare locală din același commit rulează `npm run verify:live-release -- --wait-seconds=600 --skip-form-probes`.

Pentru o publicare manuală folosește `npm run deploy` dintr-o copie curată a versiunii de producție. `deploy:pages` apelează aceeași comandă Workers. Regenerarea editorială este o operațiune distinctă, disponibilă prin `npm run generate:editorial`. Verifică modificările de conținut înainte de commit.

## Audit vizual al programelor

`npm run audit:program-experience -- --label=local` verifică toate rutele din sitemapul programelor la 390 și 1440 px, cu axe-core, secțiuni deschise, navigare cu tastatura, meniuri mobile, animații și bara de contact. Salvează JSON și capturi complete în `reports/program-experience-local/`. Folosește `--no-screenshots` pentru o verificare fără capturi; `--base=https://atelierdeconsultanta.ro` verifică versiunea publicată. Auditul local exclude cererile terților pentru rezultate reproductibile.

`npm run test:program-visual-integrity` verifică suplimentar nouă lățimi între 320 și 1920 px, încadrarea textelor/SVG, contrastul pe fundaluri solide, lățimea rezumatelor factuale, pauza animațiilor și mișcarea redusă. [Raportul și remediile din 13 septembrie 2026](reports/audit-vizual-programe-2026-09-13.md) separă verificările locale de cele efectuate pe site-ul public.

## IndexNow

Site-ul folosește IndexNow pentru notificarea motoarelor compatibile după publicarea conținutului.

### Generarea sau rotirea cheii

1. Generează o cheie IndexNow din pagina Bing/IndexNow sau cu un generator UUID. Cheia trebuie să aibă 8–128 caractere și poate conține litere, cifre și cratime.
2. Pune cheia în fișierul `indexnow-key.txt` din rădăcina repo-ului. Fișierul trebuie să conțină doar cheia, în UTF-8.
3. După deploy, verifică public `https://atelierdeconsultanta.ro/indexnow-key.txt`.
4. Scriptul `tools/submit-indexnow.js` citește cheia și trimite `keyLocation: https://atelierdeconsultanta.ro/indexnow-key.txt`.

Comenzi:

- `npm run submit:indexnow` trimite URL-urile schimbate față de `HEAD~1`;
- `npm run submit:indexnow:all` trimite toate URL-urile canonice;
- `node tools/submit-indexnow.js --changed --dry-run` verifică selecția fără submit.

Documentație: [IndexNow](https://www.indexnow.org/documentation) și [Bing IndexNow](https://www.bing.com/indexnow/getstarted).

## Registrul programelor și caruselul

Sursa unică pentru identitatea, statusul, sursele și includerea programelor pe suprafețele publice este `config/seo-programs.json#programs`.

- `presentation.carousel=true` și `presentation.carouselOrder` controlează includerea și ordinea în carusel;
- `presentation.hero=true` și `presentation.heroOrder` controlează selectorul din hero;
- `presentation.navigationOrder` controlează măsurile din navigarea globală;
- `discovery.listed=true` este echivalentul repo pentru `catalogEnabled=true` și controlează includerea în catalog și family hubs; selecția este centralizată în `catalogPrograms()`;
- `banners.json`, `partials/global-header.html`, `index.html` și paginile programelor sunt artefacte materializate și nu se editează ca surse factuale independente.

Fluxul sigur de modificare este:

1. actualizează înregistrarea programului numai pe baza sursei oficiale aprobate;
2. rulează `npm run validate:program-registry` și `npm run test:status-governance`;
3. rulează sincronizările necesare (`npm run sync:program-facts`, `npm run sync:global-header`, `npm run sync:homepage-hero`, `npm run sync:homepage-programs`, `npm run sync:program-family-hubs`);
4. verifică outputs-urile cu `npm run check:program-facts-sync` și testele relevante.

`config/homepage-programs.json` păstrează doar comportamentul componentei (limită, autorotire, linkul către catalog și reguli de grid). `config/program-status-taxonomy.json` definește vocabularul de status, iar atribuirea canonică este în fiecare program. `config/program-source-registry.json` păstrează numai catalogul surselor oficiale suplimentare; rolurile surselor fiecărui program sunt în înregistrarea sa.

Panoul `/admin/` nu este autoritatea pentru faptele programelor și nu trebuie folosit pentru publicarea directă a unui `banners.json` independent.

### Audit automat al statusurilor expirate

`npm run audit:funding-status` verifică registrul față de data curentă UTC, fără să modifice fapte, statusuri sau date editoriale. Un `OPEN` expirat ori fără dovezi oficiale produce exit code 1; avertismentele acestui audit nu produc un cod de ieșire nenul. Politica existentă este de 30 de zile pentru `OPEN` și 60 pentru celelalte programe.

`npm run test:funding-status` verifică fixture-urile, prelungirile și comportamentul read-only. Ambele comenzi rulează înainte de `npm run build` și în workflow-ul dedicat la push/PR și zilnic. `npm run audit:funding-status -- --report` păstrează rapoarte interne JSON/Markdown; `--today=YYYY-MM-DD` permite reproducerea unui audit. Reguli, coduri de ieșire și pași de reverificare: [procedura auditului](docs/faber-remediation/STALE_FUNDING_AUDIT_TASK22.md).

## Politica URL și canonical

Hostul canonical este `https://atelierdeconsultanta.ro`. Rutele indexabile folosesc forma curată lowercase, fără `www`, query string, `.html`, `/index.html` sau slash final, cu excepția homepage-ului `/`. Path-urile sunt case-sensitive: o variantă cu majuscule nu este un URL alternativ și poate răspunde 404. Autoritatea pentru setul public este inventarul generat de `tools/generate-route-inventory.js`; `_redirects` și workerul de domeniu păstrează aliasurile istorice prin 301 direct.

Definițiile din `config/seo-programs.json#pages` care indică rute retrase trebuie să declare `redirectTo`. Artefactele HTML păstrate ca fallback folosesc canonicalul destinației și nu devin surse publice concurente. Rulează `npm run test:canonical-policy` după orice schimbare de rutare, canonical, robots, sitemap sau host.

Toate mutările legacy sunt 301 directe către o destinație semantică indexabilă; nu există fallback global 404 către homepage. Rutele necunoscute și `/404` trebuie să emită HTTP 404, iar documentul `404.html` rămâne `noindex, follow`, fără canonical. Rulează `npm run test:redirect-policy` după orice schimbare a grafului de redirect sau a fallback-ului 404.

## Sitemap, crawling și suprafețe pentru asistenți

`sitemap.xml` publică numai URL-uri canonice, indexabile și servite 200. Politica de includere este în `config/sitemap-policy.json`; `lastmod` provine exclusiv din `lastMeaningfulUpdate` editorial verificat, nu din data build-ului. `robots.txt` permite suprafețele publice și activele de randare, protejează endpointurile `/api` și declară un singur sitemap canonical.

Pentru paginile HTML, meta robots și `X-Robots-Tag` nu trebuie să se contrazică. Răspunsurile 404 sunt `noindex, follow`, iar `/admin` rămâne crawlable `noindex` pentru ca directiva să poată fi observată. Preferințele crawlerelor AI sunt aprobate în `config/crawler-access-policy.json` și nu se schimbă implicit.

`llms.txt` este o hartă editorială opțională și selectivă, nu o copie a site-ului. Linkurile sale trebuie să fie canonice, indexabile și prezente în sitemap; data de actualizare urmărește ultima verificare a programelor publice din registry. După orice schimbare a acestor suprafețe rulează `npm run test:sitemap`, `npm run test:crawler-policy` și `npm run verify:llms-urls`.
