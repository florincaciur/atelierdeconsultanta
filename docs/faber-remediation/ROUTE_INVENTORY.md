# Inventar exhaustiv al rutelor publice FABER

Data inventarului: **2026-12-14**.

Generator: `tools/generate-route-inventory.js`. Autoritatea pentru setul canonical este `collectSiteState()` din generatorul de sitemap; aceasta este reconciliată cu toate fișierele HTML, registrele, homepage-ul, bannerele, navigația, footerul, sitemap-urile, redirecturile și suprafețele copiate de build.

Snapshot live: **2026-12-14**, release `069c6526f497c436f0731090874e9767796e2b39`, sitemap live **110 URL-uri**. Diferențe live→repo: **0**; repo→live: **4**.

## Rezumat verificabil

- Rute HTML publice, self-canonical, indexabile, așteptate cu HTTP 200: **114**; în sitemap: **114**; excluse prin politică: **0**.
- Entități de program în registry: **28**; programe listate în catalog: **26**; bannere active: **16**.
- Definiții de pagină în registry: **63**; definiții care indică o sursă de redirect: **6**.
- Redirecturi exacte: **131** reguli / **131** surse distincte; redirecturi dinamice de normalizare: **9**.
- Canonical declarate de mai multe fișiere HTML: **50** grupuri; acestea sunt inventariate separat și nu sunt confundate cu duplicate în setul publicat.
- Rute indexabile fără incoming links: **0**; rute indexabile lipsă din sitemap: **0** (`—`); URL-uri sitemap fără rută: **0**.
- Fragmente/fișiere HTML fără canonical descoperite de scanarea repo: **8**. Fișierele folosite la generarea paginilor sunt excluse din pachetul Cloudflare.

Tipurile sunt derivate din registry, `data-analytics-page-type`, schema și forma rutei:

| Tip | Număr |
|---|---:|
| program | 34 |
| article/guide | 24 |
| hub | 18 |
| page | 11 |
| service | 7 |
| landing CAEN | 4 |
| resource | 4 |
| answer page | 3 |
| landing local | 2 |
| legal | 2 |
| article hub | 1 |
| contact | 1 |
| homepage | 1 |
| tool | 1 |
| tools | 1 |

## Acoperirea suprafețelor obligatorii

Lipsa unei rute standalone nu este tratată automat ca defect atunci când suprafața există semantic într-o pagină canonical sau ca destinație externă legitimă.

| Suprafață | URL/rută reală | Relație |
|---|---|---|
| Homepage | / | rută proprie |
| Fiecare program | vezi tabelul «Reconcilierea programelor» | 25 entități registry; 23 listate/bannere |
| Familii/categorii | /afir; /fonduri-regionale; /fonduri-europene-digitalizare; /finantari-panouri-fotovoltaice; /fonduri-europene-imm | 5 huburi din registry |
| Analiză eligibilitate | /verificare-eligibilitate-fonduri-europene | rută proprie |
| Consultanță | /consultanta-fonduri-europene | rută proprie |
| Proiectare | /proiectare-fonduri-europene | rută proprie |
| Implementare | /management-proiecte-fonduri-europene | rută proprie |
| Calculator SO | /calculator-soc | rută proprie; /calculator-so-afir este alias 301 |
| Contact | /contact | rută proprie |
| Despre FABER | /despre-faber | rută proprie |
| Echipa | /despre-faber#about-team-title | secțiune; profilurile rămân blocate până la dovezi |
| Metodologie | /metodologie-verificare-eligibilitate | rută proprie |
| Studii de caz | /studii-de-caz-fonduri-europene | rută canonical; /studii-de-caz, /portofoliu și /testimoniale sunt 301 |
| Date companie | /despre-faber#about-public-data | secțiune din ruta About |
| GDPR | /politica-de-confidentialitate#drepturi | 301 de la /gdpr |
| Privacy | /politica-de-confidentialitate | rută proprie |
| Cookies | /politica-de-confidentialitate#cookies | secțiune; nu există rută /cookies |
| Terms | /termeni-si-conditii | rută proprie |
| ANPC | https://anpc.ro și https://anpc.ro/sal/ | linkuri externe în homepage/GDPR/Terms; nu există rută locală /anpc |
| Articole/ghiduri | /blog; /ghiduri și rutele article/guide din inventar | HTML canonical pre-randat + blog.json |
| Landing pages locale | /fonduri-europene-nord-est; /fonduri-europene-bucuresti | Iași/Suceava/Bacău sunt aliasuri 301 către Nord-Est |
| 404 | fallback pentru orice rută inexistentă | ruta explicită /404 și orice URL inexistent răspund 404/noindex |

## Inventarul rutelor canonical 200/indexabile

`Incoming` este numărul de rute canonical distincte care trimit intern către destinație. `Nav/Footer` arată dacă destinația apare în componentele globale. `FAQ v/s` reprezintă numărul exact de întrebări FAQ vizibile / entități `mainEntity` din FAQPage; acordeoanele auxiliare nu sunt numărate ca FAQ.

| Rută / canonical URL | Sursă rută | Tip | HTTP / index | Title | H1 | Canonical declarat | Sitemap | Nav/Footer | Incoming | Structured data | Breadcrumb | FAQ v/s | Registry | Banner | Familie | Status / note |
|---|---|---|---|---|---|---|---|---|---:|---|---|---:|---|---|---|---|
| [`/`](https://atelierdeconsultanta.ro/)<br><small>https://atelierdeconsultanta.ro/</small> | `index.html` | homepage | 200 / da | Consultanță fonduri europene și proiectare \| FABER | Consultanță și proiectare pentru proiecte cu fonduri europene | self | da | da/nu | 113 | Organization, ProfessionalService, WebPage, WebSite | nu | 0/0 | — | — | — | rută publică/indexabilă |
| [`/acte-necesare-fonduri-europene-nerambursabile`](https://atelierdeconsultanta.ro/acte-necesare-fonduri-europene-nerambursabile)<br><small>https://atelierdeconsultanta.ro/acte-necesare-fonduri-europene-nerambursabile</small> | `acte-necesare-fonduri-europene-nerambursabile/index.html` | article/guide | 200 / da | Acte necesare pentru dosarul de fonduri europene | Acte necesare pentru fonduri europene nerambursabile | self | da | nu/nu | 19 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 4/4 | page:acte-necesare-fonduri-europene-nerambursabile | — | — | rută publică/indexabilă |
| [`/afir`](https://atelierdeconsultanta.ro/afir)<br><small>https://atelierdeconsultanta.ro/afir</small> | `afir/index.html` | hub | 200 / da | Programe AFIR – intervenții pentru ferme, procesare și GAL | Programe AFIR și finanțări pentru agricultură | self | da | da/da | 113 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 5/5 | page:afir | — | hub:afir-agricultura | rută publică/indexabilă |
| [`/afir-autoconsum-agroalimentar`](https://atelierdeconsultanta.ro/afir-autoconsum-agroalimentar)<br><small>https://atelierdeconsultanta.ro/afir-autoconsum-agroalimentar</small> | `afir-autoconsum-agroalimentar/index.html` | program | 200 / da | AFIR Autoconsum Agro-Alim – ghid V7 și selecție | AFIR Autoconsum Agroalimentar | self | da | da/da | 113 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 8/8 | program:afir-energie-autoconsum, page:afir-autoconsum-agroalimentar | slide-afir-energie-autoconsum | afir-energie | apel_inchis — Depunerea s-a încheiat · rapoarte AFIR pe componente |
| [`/apeluri-gal`](https://atelierdeconsultanta.ro/apeluri-gal)<br><small>https://atelierdeconsultanta.ro/apeluri-gal</small> | `apeluri-gal/index.html` | program | 200 / da | Apeluri GAL după comună – calendar local și ghid AFIR | Apeluri GALFinanțări locale | self | da | nu/nu | 10 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 4/4 | program:apeluri-gal, page:apeluri-gal | — | afir-leader | calendar_estimativ — Apeluri locale active – statutul și termenul se verifică pentru fiecare GAL |
| [`/autoconsum-public-fotovoltaice-institutii-publice`](https://atelierdeconsultanta.ro/autoconsum-public-fotovoltaice-institutii-publice)<br><small>https://atelierdeconsultanta.ro/autoconsum-public-fotovoltaice-institutii-publice</small> | `autoconsum-public-fotovoltaice-institutii-publice/index.html` | program | 200 / da | PC1 autoconsum public – panouri noi și stocare integrată | PC1 Autoconsum 2026 pentru entități publice – producție solară și stocare integrată | self | da | da/da | 113 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 8/8 | program:autoconsum-institutii-publice, page:autoconsum-public-fotovoltaice-institutii-publice | slide-autoconsum-publici | energie-public | apel_inchis — Apel închis — termenul anunțat a fost 20 noiembrie 2026 |
| [`/blog`](https://atelierdeconsultanta.ro/blog)<br><small>https://atelierdeconsultanta.ro/blog</small> | `blog/index.html` | article hub | 200 / da | Blog fonduri europene, AFIR și granturi IMM \| FABER | Blog despre fonduri europene, finanțări nerambursabile și programe pentru beneficiari reali | self | da | nu/da | 11 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 5/5 | — | — | — | rută publică/indexabilă |
| [`/blog-afir-fotovoltaice-ferme-2026`](https://atelierdeconsultanta.ro/blog-afir-fotovoltaice-ferme-2026)<br><small>https://atelierdeconsultanta.ro/blog-afir-fotovoltaice-ferme-2026</small> | `blog-afir-fotovoltaice-ferme-2026.html` | article/guide | 200 / da | Fotovoltaice la fermă – exemplu de dimensionare pentru AFIR | AFIR fotovoltaice pentru ferme: autoconsum și verificări | self | da | nu/nu | 3 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 5/5 | — | — | — | rută publică/indexabilă |
| [`/calculator-soc`](https://atelierdeconsultanta.ro/calculator-soc)<br><small>https://atelierdeconsultanta.ro/calculator-soc</small> | `calculator-soc.html` | article/guide | 200 / da | Calculator SO AFIR – coeficienți SOC și rezultat pentru DR-12/14 | Calculator SO/SOC pentru AFIR DR12 și DR14 | self | da | da/nu | 113 | BreadcrumbList, CreativeWork, FAQPage, Organization, ProfessionalService, WebApplication, WebPage, WebSite | da | 7/7 | — | — | — | rută publică/indexabilă |
| [`/calendar-fonduri-europene`](https://atelierdeconsultanta.ro/calendar-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/calendar-fonduri-europene</small> | `calendar-fonduri-europene/index.html` | hub | 200 / da | Calendar finanțări – termene pe apel, etapă și autoritate | Calendar fonduri europene – termene și surse oficiale | self | da | nu/da | 21 | BreadcrumbList, CreativeWork, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:calendar-fonduri-europene | — | — | rută publică/indexabilă |
| [`/cand-merita-consultant-fonduri-europene`](https://atelierdeconsultanta.ro/cand-merita-consultant-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/cand-merita-consultant-fonduri-europene</small> | `cand-merita-consultant-fonduri-europene.html` | article/guide | 200 / da | Când merită un consultant pentru fonduri europene? | Când merită să lucrezi cu un consultant pentru fonduri europene | self | da | nu/nu | 3 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/cat-costa-consultanta-fonduri-europene`](https://atelierdeconsultanta.ro/cat-costa-consultanta-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/cat-costa-consultanta-fonduri-europene</small> | `cat-costa-consultanta-fonduri-europene/index.html` | hub | 200 / da | Cât costă consultanța pentru fonduri europene \| FABER | Cât costă consultanța pentru fonduri europene | self | da | nu/nu | 4 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:cat-costa-consultanta-fonduri-europene | — | — | rută publică/indexabilă |
| [`/cat-costa-consultanta-fonduri-europene-ghid`](https://atelierdeconsultanta.ro/cat-costa-consultanta-fonduri-europene-ghid)<br><small>https://atelierdeconsultanta.ro/cat-costa-consultanta-fonduri-europene-ghid</small> | `cat-costa-consultanta-fonduri-europene-ghid.html` | article/guide | 200 / da | Oferte de consultanță pentru fonduri europene: costuri | Cum compari ofertele de consultanță pentru fonduri europene | self | da | nu/nu | 3 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/ce-acte-sunt-necesare-fonduri-europene`](https://atelierdeconsultanta.ro/ce-acte-sunt-necesare-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/ce-acte-sunt-necesare-fonduri-europene</small> | `ce-acte-sunt-necesare-fonduri-europene.html` | article/guide | 200 / da | Ce acte sunt necesare pentru fonduri europene în 2026? | Ce acte sunt necesare pentru fonduri europene? | self | da | nu/nu | 3 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/cheltuieli-eligibile-digitalizare-imm`](https://atelierdeconsultanta.ro/cheltuieli-eligibile-digitalizare-imm)<br><small>https://atelierdeconsultanta.ro/cheltuieli-eligibile-digitalizare-imm</small> | `cheltuieli-eligibile-digitalizare-imm.html` | article/guide | 200 / da | Buget de digitalizare IMM – ce justifici pentru fiecare achiziție | Cheltuieli pentru Digitalizare IMM: ce justifici înainte de buget | self | da | nu/nu | 7 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/cheltuieli-eligibile-pocidif-21`](https://atelierdeconsultanta.ro/cheltuieli-eligibile-pocidif-21)<br><small>https://atelierdeconsultanta.ro/cheltuieli-eligibile-pocidif-21</small> | `cheltuieli-eligibile-pocidif-21/index.html` | article/guide | 200 / da | Buget PoCIDIF 2.1 – costuri CDI, software, hardware și personal | Cheltuieli eligibile PoCIDIF 2.1 – hardware, software și servicii CDI | self | da | nu/nu | 3 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | page:cheltuieli-eligibile-pocidif-21 | — | — | rută publică/indexabilă |
| [`/cod-caen-start-up-nation-2026`](https://atelierdeconsultanta.ro/cod-caen-start-up-nation-2026)<br><small>https://atelierdeconsultanta.ro/cod-caen-start-up-nation-2026</small> | `cod-caen-start-up-nation-2026/index.html` | article/guide | 200 / da | Cod CAEN Start-Up Nation – verificarea activității și a punctajului | Cod CAEN Start Up Nation 2026: cum verifici activitatea eligibilă | self | da | nu/nu | 6 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:cod-caen-start-up-nation-2026 | — | — | rută publică/indexabilă |
| [`/competitivitate-imm-iti-centru`](https://atelierdeconsultanta.ro/competitivitate-imm-iti-centru)<br><small>https://atelierdeconsultanta.ro/competitivitate-imm-iti-centru</small> | `competitivitate-imm-iti-centru/index.html` | program | 200 / da | Centru 1.4.3 – granturi IMM în cele două teritorii ITI | Competitivitatea IMM în teritoriile ITI din Regiunea Centru | self | da | nu/nu | 4 | BreadcrumbList, CreativeWork, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/consultant-fonduri-europene-imm`](https://atelierdeconsultanta.ro/consultant-fonduri-europene-imm)<br><small>https://atelierdeconsultanta.ro/consultant-fonduri-europene-imm</small> | `consultant-fonduri-europene-imm/index.html` | service | 200 / da | Consultant fonduri europene pentru IMM \| FABER | Consultant fonduri europene pentru IMM-uri | self | da | nu/nu | 8 | BreadcrumbList, Organization, ProfessionalService, Service, WebPage, WebSite | da | 0/0 | page:consultant-fonduri-europene-imm | — | — | rută publică/indexabilă |
| [`/consultanta-afir`](https://atelierdeconsultanta.ro/consultanta-afir)<br><small>https://atelierdeconsultanta.ro/consultanta-afir</small> | `consultanta-afir/index.html` | service | 200 / da | Consultanță AFIR: dosare agricole și proiectare \| FABER | Consultanță AFIR | self | da | nu/nu | 22 | BreadcrumbList, Organization, ProfessionalService, Service, WebPage, WebSite | da | 0/0 | page:consultanta-afir | — | — | rută publică/indexabilă |
| [`/consultanta-fonduri-europene`](https://atelierdeconsultanta.ro/consultanta-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/consultanta-fonduri-europene</small> | `consultanta-fonduri-europene/index.html` | service | 200 / da | Consultanță fonduri europene: eligibilitate și dosar \| FABER | Consultanță pentru fonduri europene, de la eligibilitate la dosar | self | da | da/da | 113 | BreadcrumbList, FAQPage, Organization, ProfessionalService, Service, WebPage, WebSite | da | 6/6 | page:consultanta-fonduri-europene | — | — | rută publică/indexabilă |
| [`/consultanta-fonduri-europene-bucuresti`](https://atelierdeconsultanta.ro/consultanta-fonduri-europene-bucuresti)<br><small>https://atelierdeconsultanta.ro/consultanta-fonduri-europene-bucuresti</small> | `consultanta-fonduri-europene-bucuresti/index.html` | page | 200 / da | Consultanță fonduri europene București | Consultanță fonduri europene București | self | da | nu/nu | 2 | BreadcrumbList, FAQPage, Organization, ProfessionalService, Service, WebPage, WebSite | da | 12/12 | — | — | — | rută publică/indexabilă |
| [`/consultanta-pnrr-digitalizare`](https://atelierdeconsultanta.ro/consultanta-pnrr-digitalizare)<br><small>https://atelierdeconsultanta.ro/consultanta-pnrr-digitalizare</small> | `consultanta-pnrr-digitalizare/index.html` | service | 200 / da | Consultanță PNRR Digitalizare – modificări, recepție și dovezi | Consultanță PNRR digitalizare | self | da | nu/nu | 17 | BreadcrumbList, Organization, ProfessionalService, Service, WebPage, WebSite | da | 0/0 | page:consultanta-pnrr-digitalizare | — | — | rută publică/indexabilă |
| [`/consultanta-start-up-nation-2026`](https://atelierdeconsultanta.ro/consultanta-start-up-nation-2026)<br><small>https://atelierdeconsultanta.ro/consultanta-start-up-nation-2026</small> | `consultanta-start-up-nation-2026/index.html` | service | 200 / da | Consultanță Start-Up Nation – analiză CAEN, buget și plan | Consultanță Start-Up Nation 2026: CAEN, plan și dosar | self | da | nu/nu | 13 | BreadcrumbList, Organization, ProfessionalService, Service, WebPage, WebSite | da | 0/0 | page:consultanta-start-up-nation-2026 | — | — | rută publică/indexabilă |
| [`/contact`](https://atelierdeconsultanta.ro/contact)<br><small>https://atelierdeconsultanta.ro/contact</small> | `contact/index.html` | contact | 200 / da | Contact FABER \| Consultanță fonduri europene | Trimite proiectul. Îți spunem ce trebuie verificat. | self | da | da/da | 113 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | — | — | — | rută publică/indexabilă |
| [`/cum-alegi-consultant-fonduri-europene`](https://atelierdeconsultanta.ro/cum-alegi-consultant-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/cum-alegi-consultant-fonduri-europene</small> | `cum-alegi-consultant-fonduri-europene/index.html` | hub | 200 / da | Cum alegi un consultant pentru fonduri europene \| FABER | Cum alegi un consultant pentru fonduri europene | self | da | nu/nu | 5 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:cum-alegi-consultant-fonduri-europene | — | — | rută publică/indexabilă |
| [`/cum-alegi-programul-potrivit-fonduri-europene-2026`](https://atelierdeconsultanta.ro/cum-alegi-programul-potrivit-fonduri-europene-2026)<br><small>https://atelierdeconsultanta.ro/cum-alegi-programul-potrivit-fonduri-europene-2026</small> | `cum-alegi-programul-potrivit-fonduri-europene-2026.html` | article/guide | 200 / da | fonduri europene 2026 \| ghid FABER | Cum alegi programul potrivit de fonduri europene în 2026 | self | da | nu/nu | 2 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | — | — | — | rută publică/indexabilă |
| [`/cum-se-calculeaza-cofinantarea-fonduri-europene`](https://atelierdeconsultanta.ro/cum-se-calculeaza-cofinantarea-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/cum-se-calculeaza-cofinantarea-fonduri-europene</small> | `cum-se-calculeaza-cofinantarea-fonduri-europene.html` | article/guide | 200 / da | Calculator cofinanțare fonduri europene \| FABER | Cum se calculează cofinanțarea la fonduri europene | self | da | nu/nu | 13 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/cum-se-verifica-eligibilitatea-fonduri-europene`](https://atelierdeconsultanta.ro/cum-se-verifica-eligibilitatea-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/cum-se-verifica-eligibilitatea-fonduri-europene</small> | `cum-se-verifica-eligibilitatea-fonduri-europene.html` | article/guide | 200 / da | verificare eligibilitate fonduri europene \| ghid FABER | Cum se verifică eligibilitatea pentru fonduri europene | self | da | nu/nu | 3 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/despre-faber`](https://atelierdeconsultanta.ro/despre-faber)<br><small>https://atelierdeconsultanta.ro/despre-faber</small> | `despre-faber/index.html` | page | 200 / da | Despre FABER: operator, metodă și limite | Consultanță prudentă înainte de dosar | self | da | da/da | 113 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | — | — | — | rută publică/indexabilă |
| [`/diaspora-investeste-acasa`](https://atelierdeconsultanta.ro/diaspora-investeste-acasa)<br><small>https://atelierdeconsultanta.ro/diaspora-investeste-acasa</small> | `diaspora-investeste-acasa/index.html` | program | 200 / da | Diaspora Investește Acasă – condiții, credit și bănci BID | Diaspora Investește Acasă | self | da | da/nu | 113 | BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | program:diaspora-investeste-acasa | slide-diaspora-investeste-acasa | antreprenoriat | ghid_aprobat_nedeschis — Program aprobat – în curs de operaționalizare la BID |
| [`/digitalizare-imm`](https://atelierdeconsultanta.ro/digitalizare-imm)<br><small>https://atelierdeconsultanta.ro/digitalizare-imm</small> | `digitalizare-imm/index.html` | program | 200 / da | Digitalizare IMM PNRR – implementare și documente | Digitalizarea IMM-urilor | self | da | da/nu | 113 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 5/5 | program:digitalizare-imm, page:digitalizare-imm | — | digitalizare | apel_inchis — Apel PNRR închis · documente pentru proiectele contractate |
| [`/digitalizare-imm-erp-crm-cloud`](https://atelierdeconsultanta.ro/digitalizare-imm-erp-crm-cloud)<br><small>https://atelierdeconsultanta.ro/digitalizare-imm-erp-crm-cloud</small> | `digitalizare-imm-erp-crm-cloud.html` | article/guide | 200 / da | ERP, CRM sau cloud – alegerea soluției pentru proiectul IMM | ERP, CRM și cloud în proiectele de digitalizare IMM | self | da | nu/nu | 3 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/digitalizare-imm-pnrr`](https://atelierdeconsultanta.ro/digitalizare-imm-pnrr)<br><small>https://atelierdeconsultanta.ro/digitalizare-imm-pnrr</small> | `digitalizare-imm-pnrr/index.html` | hub | 200 / da | Recepție PNRR Digitalizare IMM – indicatori și dovezi de utilizare | Digitalizare IMM PNRR: de la bugetul aprobat la dovezile implementării | self | da | nu/nu | 4 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:digitalizare-imm-pnrr | — | — | rută publică/indexabilă |
| [`/digitalizare-imm-regiunea-centru-apel-2`](https://atelierdeconsultanta.ro/digitalizare-imm-regiunea-centru-apel-2)<br><small>https://atelierdeconsultanta.ro/digitalizare-imm-regiunea-centru-apel-2</small> | `digitalizare-imm-regiunea-centru-apel-2/index.html` | program | 200 / da | Digitalizare IMM Centru 2.2 – calendar, CAEN și grant | Digitalizare IMM în Regiunea Centru – Acțiunea 2.2, Apelul 2 | self | da | da/nu | 113 | BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 7/7 | program:digitalizare-imm-regiunea-centru-apel-2 | slide-digitalizare-imm-regiunea-centru-apel-2 | digitalizare | apel_deschis — Apelul 2 deschis · termen 2 februarie 2027, ora 12.00 |
| [`/documente-punctaj-pocidif-21`](https://atelierdeconsultanta.ro/documente-punctaj-pocidif-21)<br><small>https://atelierdeconsultanta.ro/documente-punctaj-pocidif-21</small> | `documente-punctaj-pocidif-21/index.html` | article/guide | 200 / da | PoCIDIF 2.1 – dovezile pentru fiecare criteriu de punctaj | Documente și punctaj PoCIDIF 2.1 – dosar, indicatori și evaluare | self | da | nu/nu | 3 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | page:documente-punctaj-pocidif-21 | — | — | rută publică/indexabilă |
| [`/dr-12-afir-instalarea-tinerilor-fermieri`](https://atelierdeconsultanta.ro/dr-12-afir-instalarea-tinerilor-fermieri)<br><small>https://atelierdeconsultanta.ro/dr-12-afir-instalarea-tinerilor-fermieri</small> | `dr-12-afir-instalarea-tinerilor-fermieri.html` | article/guide | 200 / da | DR-12 sau DR-30 – consolidarea fermei și prima instalare | DR12 AFIR și instalarea tinerilor fermieri: diferențe | self | da | nu/nu | 4 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 3/3 | — | — | — | rută publică/indexabilă |
| [`/dr-14-afir-conditii-eligibilitate-greseli-frecvente`](https://atelierdeconsultanta.ro/dr-14-afir-conditii-eligibilitate-greseli-frecvente)<br><small>https://atelierdeconsultanta.ro/dr-14-afir-conditii-eligibilitate-greseli-frecvente</small> | `dr-14-afir-conditii-eligibilitate-greseli-frecvente.html` | article/guide | 200 / da | DR-14 – greșeli de încadrare SO și montajul utilajelor | DR14 AFIR: condiții, eligibilitate și greșeli frecvente | self | da | nu/nu | 2 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 3/3 | — | — | — | rută publică/indexabilă |
| [`/dr12-afir`](https://atelierdeconsultanta.ro/dr12-afir)<br><small>https://atelierdeconsultanta.ro/dr12-afir</small> | `dr12-afir/index.html` | program | 200 / da | DR-12 AFIR 2026 – sesiune închisă, componente și punctaj | DR 12 AFIR 2026: ghid final, eligibilitate și punctaj | self | da | da/nu | 113 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 10/10 | program:dr12-afir, page:dr12-afir | slide-dr12-afir | afir-agricultura | apel_inchis — Apel închis — fonduri epuizate la ambele componente |
| [`/dr12-vs-dr14`](https://atelierdeconsultanta.ro/dr12-vs-dr14)<br><small>https://atelierdeconsultanta.ro/dr12-vs-dr14</small> | `dr12-vs-dr14.html` | article/guide | 200 / da | DR-12 sau DR-14 – alegerea după fermă, SO și instalare | DR 12 vs DR 14: cum diferă încadrarea și investiția | self | da | nu/nu | 4 | Article, BreadcrumbList, CreativeWork, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/dr14`](https://atelierdeconsultanta.ro/dr14)<br><small>https://atelierdeconsultanta.ro/dr14</small> | `dr14/index.html` | program | 200 / da | DR-14 AFIR 2026 – eligibilitate, SO și punctaj | DR 14 AFIR 2026 – investiții în fermele de mici dimensiuni | self | da | da/nu | 113 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 10/10 | program:dr14-afir, page:dr14 | slide-dr14-afir | afir-agricultura | apel_inchis — Apel închis — depunerile s-au încheiat la 16 noiembrie 2026 |
| [`/dr18`](https://atelierdeconsultanta.ro/dr18)<br><small>https://atelierdeconsultanta.ro/dr18</small> | `dr18/index.html` | program | 200 / da | DR-18 AFIR – floricultură, plante aromatice și grila 2026 | DR 18 AFIR 2026 – investiții în floricultură, plante medicinale și aromatice | self | da | da/nu | 113 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 10/10 | program:dr18-afir, page:dr18 | slide-dr18-afir | afir-agricultura | apel_inchis — Apel închis — depunerile s-au încheiat la 16 noiembrie 2026 |
| [`/dr26-afir-irigatii`](https://atelierdeconsultanta.ro/dr26-afir-irigatii)<br><small>https://atelierdeconsultanta.ro/dr26-afir-irigatii</small> | `dr26-afir-irigatii/index.html` | program | 200 / da | DR-26 AFIR – irigații în fermă și calculul sprijinului | DR-26 AFIR pentru sisteme locale de irigații | self | da | nu/nu | 3 | BreadcrumbList, CreativeWork, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/dte2-nord-vest-documentatii-tehnico-economice`](https://atelierdeconsultanta.ro/dte2-nord-vest-documentatii-tehnico-economice)<br><small>https://atelierdeconsultanta.ro/dte2-nord-vest-documentatii-tehnico-economice</small> | `dte2-nord-vest-documentatii-tehnico-economice/index.html` | program | 200 / da | DTE2 Nord-Vest – documentații tehnico-economice și termen | DTE2 Nord-Vest – pregătirea documentațiilor tehnico-economice | self | da | nu/nu | 4 | BreadcrumbList, CreativeWork, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/e-drive`](https://atelierdeconsultanta.ro/e-drive)<br><small>https://atelierdeconsultanta.ro/e-drive</small> | `e-drive/index.html` | program | 200 / da | e-DRIVE – vehicule eligibile și proiectele de ghid | e-DRIVE 2026 – Măsura 1 pentru IMM-uri și Măsura 2 pentru transportatori | self | da | da/nu | 113 | BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 14/14 | program:e-drive | slide-e-drive | mobilitate-energie | consultare_publica — Proiecte de ghid publicate · calendar de depunere neanunțat |
| [`/e-mobility`](https://atelierdeconsultanta.ro/e-mobility)<br><small>https://atelierdeconsultanta.ro/e-mobility</small> | `e-mobility/index.html` | program | 200 / da | e-Mobility RO – harta CNAIR și verificarea amplasamentului | e-Mobility RO 2026 – Submăsura 1 pentru stații de reîncărcare | self | da | da/nu | 113 | BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | program:e-mobility-ro | slide-e-mobility-ro | mobilitate-energie | apel_inchis — Submăsura 1 închisă · termen 27 noiembrie 2026 |
| [`/e-move`](https://atelierdeconsultanta.ro/e-move)<br><small>https://atelierdeconsultanta.ro/e-move</small> | `e-move/index.html` | program | 200 / da | e-MOVE RO Submăsura 3 – calendar MySMIS și stații publice | e-MOVE RO – Submăsura 3 pentru stații publice de încărcare | self | da | da/da | 113 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 10/10 | program:e-move-ro, page:e-move | slide-e-move | mobilitate-energie | apel_deschis — Submăsura 3 deschisă · termen 15 ianuarie 2027, ora 23.59 |
| [`/eligibilitate-fonduri-europene`](https://atelierdeconsultanta.ro/eligibilitate-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/eligibilitate-fonduri-europene</small> | `eligibilitate-fonduri-europene/index.html` | hub | 200 / da | Eligibilitate fonduri europene: criterii și documente | Eligibilitate pentru fonduri europene: criterii și checklist | self | da | nu/nu | 9 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:eligibilitate-fonduri-europene | — | — | rută publică/indexabilă |
| [`/eligibilitate-pocidif-21`](https://atelierdeconsultanta.ro/eligibilitate-pocidif-21)<br><small>https://atelierdeconsultanta.ro/eligibilitate-pocidif-21</small> | `eligibilitate-pocidif-21/index.html` | article/guide | 200 / da | Eligibilitate PoCIDIF 2.1 – firmă TIC, produs și parteneriat | Eligibilitate PoCIDIF 2.1 – IMM TIC, coduri CAEN și parteneriate | self | da | nu/nu | 3 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | page:eligibilitate-pocidif-21 | — | — | rută publică/indexabilă |
| [`/femeia-antreprenor-2026`](https://atelierdeconsultanta.ro/femeia-antreprenor-2026)<br><small>https://atelierdeconsultanta.ro/femeia-antreprenor-2026</small> | `femeia-antreprenor-2026/index.html` | program | 200 / da | Femeia Antreprenor 2024 – lista finală și căutare RUE | Femeia Antreprenor: evaluarea ediției 2024 și stadiul pentru 2026 | self | da | nu/da | 15 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 9/9 | program:femeia-antreprenor, page:femeia-antreprenor-2026 | — | antreprenoriat | apel_inchis — Apel 2024 închis – este publicată ordinea finală la evaluare |
| [`/femeia-antreprenor-2026-conditii-idei-afaceri`](https://atelierdeconsultanta.ro/femeia-antreprenor-2026-conditii-idei-afaceri)<br><small>https://atelierdeconsultanta.ro/femeia-antreprenor-2026-conditii-idei-afaceri</small> | `femeia-antreprenor-2026-conditii-idei-afaceri.html` | article/guide | 200 / da | Femeia Antreprenor – exemple de buget din ediția 2024 | Idei de afaceri și pregătirea dosarului Femeia Antreprenor | self | da | nu/nu | 3 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 3/3 | — | — | — | rută publică/indexabilă |
| [`/finantari-panouri-fotovoltaice`](https://atelierdeconsultanta.ro/finantari-panouri-fotovoltaice)<br><small>https://atelierdeconsultanta.ro/finantari-panouri-fotovoltaice</small> | `finantari-panouri-fotovoltaice/index.html` | hub | 200 / da | Finanțări fotovoltaice – ferme, firme și instituții publice | Finanțări pentru energie și eficiență energetică | self | da | da/nu | 113 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 5/5 | page:finantari-panouri-fotovoltaice | — | hub:energie | rută publică/indexabilă |
| [`/firma-consultanta-fonduri-europene`](https://atelierdeconsultanta.ro/firma-consultanta-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/firma-consultanta-fonduri-europene</small> | `firma-consultanta-fonduri-europene/index.html` | service | 200 / da | Firmă de consultanță fonduri europene: servicii \| FABER | Firmă de consultanță pentru fonduri europene | self | da | nu/nu | 9 | BreadcrumbList, Organization, ProfessionalService, Service, WebPage, WebSite | da | 0/0 | page:firma-consultanta-fonduri-europene | — | — | rută publică/indexabilă |
| [`/fondul-de-modernizare`](https://atelierdeconsultanta.ro/fondul-de-modernizare)<br><small>https://atelierdeconsultanta.ro/fondul-de-modernizare</small> | `fondul-de-modernizare/index.html` | program | 200 / da | Fondul pentru Modernizare – alege apelul după investiție | Fondul pentru Modernizare: apeluri de energie și statut | self | da | nu/nu | 12 | BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 7/7 | program:fondul-de-modernizare, page:fondul-de-modernizare | — | energie | calendar_estimativ — Program în implementare – statutul se verifică pentru fiecare apel în MySMIS |
| [`/fondul-de-modernizare-finantari-energie-fotovoltaice-autoconsum`](https://atelierdeconsultanta.ro/fondul-de-modernizare-finantari-energie-fotovoltaice-autoconsum)<br><small>https://atelierdeconsultanta.ro/fondul-de-modernizare-finantari-energie-fotovoltaice-autoconsum</small> | `fondul-de-modernizare-finantari-energie-fotovoltaice-autoconsum/index.html` | program | 200 / da | Autoconsum pentru firme – comparație PFM/320 și PFM/527 | Fondul de Modernizare: proiecte de fotovoltaice și autoconsum | self | da | nu/nu | 8 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 4/4 | program:fondul-modernizare-autoconsum, page:fondul-de-modernizare-finantari-energie-fotovoltaice-autoconsum | — | energie | apel_inchis — Apeluri finalizate în MySMIS – depunerea nu este deschisă |
| [`/fondul-de-participare-regional-bid`](https://atelierdeconsultanta.ro/fondul-de-participare-regional-bid)<br><small>https://atelierdeconsultanta.ro/fondul-de-participare-regional-bid</small> | `fondul-de-participare-regional-bid/index.html` | program | 200 / da | Fondul de Participare Regional BID – credit pentru IMM | Fondul de Participare Regional pentru competitivitatea IMM | self | da | nu/nu | 6 | BreadcrumbList, CreativeWork, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/fondul-modernizare-energie-regenerabila-2026`](https://atelierdeconsultanta.ro/fondul-modernizare-energie-regenerabila-2026)<br><small>https://atelierdeconsultanta.ro/fondul-modernizare-energie-regenerabila-2026</small> | `fondul-modernizare-energie-regenerabila-2026/index.html` | program | 200 / da | Energie regenerabilă – Fondul pentru Modernizare PFM/322 | Fondul pentru ModernizareEnergie regenerabilă | self | da | nu/nu | 10 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | program:fondul-modernizare-regenerabile, page:fondul-modernizare-energie-regenerabila-2026 | — | energie | apel_inchis — Apeluri finalizate în MySMIS – depunerea nu este deschisă |
| [`/fondul-modernizare-pc1-stocare`](https://atelierdeconsultanta.ro/fondul-modernizare-pc1-stocare)<br><small>https://atelierdeconsultanta.ro/fondul-modernizare-pc1-stocare</small> | `fondul-modernizare-pc1-stocare/index.html` | program | 200 / da | PC1 stocare stand-alone – plafon pe MWh și pe beneficiar | Fondul pentru Modernizare – PC1 Stocare stand-alone | self | da | da/nu | 113 | BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | program:fondul-modernizare-pc1-stocare | slide-fondul-modernizare-pc1-stocare | energie | apel_inchis — Apel închis — termenul prelungit a fost 15 noiembrie 2026 |
| [`/fondul-modernizare-pc1-stocare-entitati-publice`](https://atelierdeconsultanta.ro/fondul-modernizare-pc1-stocare-entitati-publice)<br><small>https://atelierdeconsultanta.ro/fondul-modernizare-pc1-stocare-entitati-publice</small> | `fondul-modernizare-pc1-stocare-entitati-publice/index.html` | program | 200 / da | PC1 stocare publică – baterii la centrale regenerabile existente | PC1 Stocare 2026 pentru entități publice – baterii în spatele contorului | self | da | da/nu | 113 | BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 9/9 | program:fondul-modernizare-pc1-stocare-entitati-publice | slide-fondul-modernizare-pc1-stocare-entitati-publice | energie-public | apel_inchis — Apel închis — termenul anunțat a fost 20 noiembrie 2026 |
| [`/fonduri-europene`](https://atelierdeconsultanta.ro/fonduri-europene)<br><small>https://atelierdeconsultanta.ro/fonduri-europene</small> | `fonduri-europene/index.html` | hub | 200 / da | Programe de finanțare pentru firme, ferme și instituții | Fonduri europene: alege traseul potrivit investiției | self | da | da/da | 113 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:fonduri-europene | — | — | rută publică/indexabilă |
| [`/fonduri-europene-agricultura`](https://atelierdeconsultanta.ro/fonduri-europene-agricultura)<br><small>https://atelierdeconsultanta.ro/fonduri-europene-agricultura</small> | `fonduri-europene-agricultura/index.html` | hub | 200 / da | Fonduri pentru agricultură – fermă, utilaje sau procesare | Fonduri europene pentru agricultură | self | da | nu/nu | 4 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 4/4 | page:fonduri-europene-agricultura | — | — | rută publică/indexabilă |
| [`/fonduri-europene-bucuresti`](https://atelierdeconsultanta.ro/fonduri-europene-bucuresti)<br><small>https://atelierdeconsultanta.ro/fonduri-europene-bucuresti</small> | `fonduri-europene-bucuresti/index.html` | landing local | 200 / da | Finanțări București-Ilfov – digitalizare IMM și investiții regionale | Fonduri europene București-Ilfov: programe și apeluri | self | da | nu/nu | 3 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 10/10 | — | — | — | rută publică/indexabilă |
| [`/fonduri-europene-caen/0111-culturi-cereale`](https://atelierdeconsultanta.ro/fonduri-europene-caen/0111-culturi-cereale)<br><small>https://atelierdeconsultanta.ro/fonduri-europene-caen/0111-culturi-cereale</small> | `fonduri-europene-caen/0111-culturi-cereale/index.html` | landing CAEN | 200 / da | Fonduri europene pentru CAEN 0111 - culturi de cereale | Fonduri europene pentru CAEN 0111 - culturi de cereale | self | da | nu/nu | 3 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 11/11 | — | — | — | rută publică/indexabilă |
| [`/fonduri-europene-caen/4321-instalatii-electrice`](https://atelierdeconsultanta.ro/fonduri-europene-caen/4321-instalatii-electrice)<br><small>https://atelierdeconsultanta.ro/fonduri-europene-caen/4321-instalatii-electrice</small> | `fonduri-europene-caen/4321-instalatii-electrice/index.html` | landing CAEN | 200 / da | Fonduri europene pentru CAEN 4321 - instalații electrice | Fonduri europene pentru CAEN 4321 - instalații electrice | self | da | nu/nu | 3 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 10/10 | — | — | — | rută publică/indexabilă |
| [`/fonduri-europene-caen/5610-restaurante`](https://atelierdeconsultanta.ro/fonduri-europene-caen/5610-restaurante)<br><small>https://atelierdeconsultanta.ro/fonduri-europene-caen/5610-restaurante</small> | `fonduri-europene-caen/5610-restaurante/index.html` | landing CAEN | 200 / da | Fonduri europene CAEN 5610: restaurante | Fonduri europene CAEN 5610: restaurante | self | da | nu/nu | 3 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 10/10 | — | — | — | rută publică/indexabilă |
| [`/fonduri-europene-caen/6201-dezvoltare-software`](https://atelierdeconsultanta.ro/fonduri-europene-caen/6201-dezvoltare-software)<br><small>https://atelierdeconsultanta.ro/fonduri-europene-caen/6201-dezvoltare-software</small> | `fonduri-europene-caen/6201-dezvoltare-software/index.html` | landing CAEN | 200 / da | Fonduri europene pentru CAEN 6201 - dezvoltare software | Fonduri europene pentru CAEN 6201 - dezvoltare software | self | da | nu/nu | 3 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 11/11 | — | — | — | rută publică/indexabilă |
| [`/fonduri-europene-digitalizare`](https://atelierdeconsultanta.ro/fonduri-europene-digitalizare)<br><small>https://atelierdeconsultanta.ro/fonduri-europene-digitalizare</small> | `fonduri-europene-digitalizare/index.html` | hub | 200 / da | Finanțări pentru digitalizare IMM – apeluri regionale și PNRR | Programe pentru digitalizare și inovare | self | da | da/nu | 113 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 5/5 | page:fonduri-europene-digitalizare | — | hub:digitalizare-inovare | rută publică/indexabilă |
| [`/fonduri-europene-femei-antreprenor`](https://atelierdeconsultanta.ro/fonduri-europene-femei-antreprenor)<br><small>https://atelierdeconsultanta.ro/fonduri-europene-femei-antreprenor</small> | `fonduri-europene-femei-antreprenor/index.html` | hub | 200 / da | Finanțări pentru antreprenoare – rezultate și alternative pentru IMM | Programe de finanțare pentru femei antreprenor | self | da | nu/nu | 1 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:fonduri-europene-femei-antreprenor | — | — | rută publică/indexabilă |
| [`/fonduri-europene-imm`](https://atelierdeconsultanta.ro/fonduri-europene-imm)<br><small>https://atelierdeconsultanta.ro/fonduri-europene-imm</small> | `fonduri-europene-imm/index.html` | hub | 200 / da | Programe pentru IMM și antreprenori – alege după etapa firmei | Programe pentru antreprenoriat și inițiative GAL | self | da | da/nu | 113 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 5/5 | page:fonduri-europene-imm | — | hub:antreprenoriat-gal | rută publică/indexabilă |
| [`/fonduri-europene-nerambursabile-2026`](https://atelierdeconsultanta.ro/fonduri-europene-nerambursabile-2026)<br><small>https://atelierdeconsultanta.ro/fonduri-europene-nerambursabile-2026</small> | `fonduri-europene-nerambursabile-2026/index.html` | hub | 200 / da | Fonduri europene nerambursabile 2026: programe \| FABER | Fonduri europene nerambursabile 2026 | self | da | nu/nu | 3 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:fonduri-europene-nerambursabile-2026 | — | — | rută publică/indexabilă |
| [`/fonduri-europene-nord-est`](https://atelierdeconsultanta.ro/fonduri-europene-nord-est)<br><small>https://atelierdeconsultanta.ro/fonduri-europene-nord-est</small> | `fonduri-europene-nord-est/index.html` | landing local | 200 / da | Finanțări IMM Nord-Est – apeluri ADR și instrumente BID | Fonduri europene în regiunea Nord-Est | self | da | nu/nu | 4 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 8/8 | — | — | — | rută publică/indexabilă |
| [`/fonduri-nerambursabile`](https://atelierdeconsultanta.ro/fonduri-nerambursabile)<br><small>https://atelierdeconsultanta.ro/fonduri-nerambursabile</small> | `fonduri-nerambursabile/index.html` | hub | 200 / da | Fonduri nerambursabile: grant, contribuție și plăți | Fonduri nerambursabile: ce acoperă grantul și ce plătește beneficiarul | self | da | nu/da | 4 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:fonduri-nerambursabile | — | — | rută publică/indexabilă |
| [`/fonduri-pentru-ferme`](https://atelierdeconsultanta.ro/fonduri-pentru-ferme)<br><small>https://atelierdeconsultanta.ro/fonduri-pentru-ferme</small> | `fonduri-pentru-ferme/index.html` | hub | 200 / da | Fonduri pentru ferme - AFIR, DR12, DR14 și utilaje | Fonduri pentru ferme | self | da | nu/nu | 2 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:fonduri-pentru-ferme | — | — | rută publică/indexabilă |
| [`/fonduri-pentru-utilaje-agricole`](https://atelierdeconsultanta.ro/fonduri-pentru-utilaje-agricole)<br><small>https://atelierdeconsultanta.ro/fonduri-pentru-utilaje-agricole</small> | `fonduri-pentru-utilaje-agricole/index.html` | hub | 200 / da | Fonduri pentru utilaje agricole - eligibilitate și buget | Fonduri pentru utilaje agricole | self | da | nu/nu | 2 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:fonduri-pentru-utilaje-agricole | — | — | rută publică/indexabilă |
| [`/fonduri-regionale`](https://atelierdeconsultanta.ro/fonduri-regionale)<br><small>https://atelierdeconsultanta.ro/fonduri-regionale</small> | `fonduri-regionale/index.html` | program | 200 / da | Finanțări regionale pentru IMM – apeluri ADR după județ | Programe regionale și apeluri ADR | self | da | da/nu | 113 | BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 5/5 | program:fonduri-regionale | — | regional-adr | calendar_estimativ — Programe active – statutul și calendarul se verifică pentru fiecare apel |
| [`/gal-afir`](https://atelierdeconsultanta.ro/gal-afir)<br><small>https://atelierdeconsultanta.ro/gal-afir</small> | `gal-afir/index.html` | program | 200 / da | DR-36 LEADER – cine stabilește condițiile unui proiect GAL | GAL AFIR / DR-36 prin Grupuri de Acțiune Locală | self | da | nu/da | 11 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 9/9 | program:gal-afir-leader, page:gal-afir | — | afir-leader | calendar_estimativ — Apelurile și termenele se verifică separat pentru fiecare GAL |
| [`/ghiduri`](https://atelierdeconsultanta.ro/ghiduri)<br><small>https://atelierdeconsultanta.ro/ghiduri</small> | `ghiduri/index.html` | resource | 200 / da | Ghiduri fonduri europene \| bibliotecă FABER | Ghiduri și resurse pentru fonduri europene | self | da | nu/da | 9 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 7/7 | page:ghiduri | — | — | rută publică/indexabilă |
| [`/glosar-fonduri-europene`](https://atelierdeconsultanta.ro/glosar-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/glosar-fonduri-europene</small> | `glosar-fonduri-europene/index.html` | page | 200 / da | Glosar de termeni pentru fonduri europene | Termeni folosiți în ghidurile de finanțare | self | da | nu/nu | 10 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 4/4 | — | — | — | rută publică/indexabilă |
| [`/greseli-fonduri-europene`](https://atelierdeconsultanta.ro/greseli-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/greseli-fonduri-europene</small> | `greseli-fonduri-europene/index.html` | hub | 200 / da | Greșeli fonduri europene - ce verifici înainte | Greșeli frecvente la fonduri europene | self | da | nu/nu | 2 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:greseli-fonduri-europene | — | — | rută publică/indexabilă |
| [`/hg-486-2026-industria-prelucratoare`](https://atelierdeconsultanta.ro/hg-486-2026-industria-prelucratoare)<br><small>https://atelierdeconsultanta.ro/hg-486-2026-industria-prelucratoare</small> | `hg-486-2026-industria-prelucratoare/index.html` | program | 200 / da | HG 486/2026 – ajutor de stat în industria prelucrătoare | HG 486/2026 pentru produse cu deficit comercial din industria prelucrătoare | self | da | nu/nu | 3 | BreadcrumbList, CreativeWork, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/idei-afaceri-fonduri-europene`](https://atelierdeconsultanta.ro/idei-afaceri-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/idei-afaceri-fonduri-europene</small> | `idei-afaceri-fonduri-europene.html` | page | 200 / da | Idei de afaceri cu fonduri europene | Idei de afaceri cu fonduri europene | self | da | nu/nu | 3 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 4/4 | — | — | — | rută publică/indexabilă |
| [`/instrumente`](https://atelierdeconsultanta.ro/instrumente)<br><small>https://atelierdeconsultanta.ro/instrumente</small> | `instrumente/index.html` | tools | 200 / da | Instrumente fonduri europene - calculatoare și checklisturi | Instrumente interactive pentru fonduri europene | self | da | nu/nu | 13 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 4/4 | page:instrumente | — | — | rută publică/indexabilă |
| [`/instrumente-financiare-imm`](https://atelierdeconsultanta.ro/instrumente-financiare-imm)<br><small>https://atelierdeconsultanta.ro/instrumente-financiare-imm</small> | `instrumente-financiare-imm/index.html` | program | 200 / da | Instrumente financiare IMM – coduri CAEN și contribuție | Instrumente financiare pentru investiții productive ale IMM-urilor | self | da | nu/nu | 4 | BreadcrumbList, CreativeWork, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/intrebari-frecvente`](https://atelierdeconsultanta.ro/intrebari-frecvente)<br><small>https://atelierdeconsultanta.ro/intrebari-frecvente</small> | `intrebari-frecvente/index.html` | hub | 200 / da | Întrebări frecvente despre fonduri europene | Întrebări frecvente despre fonduri europene | self | da | nu/da | 3 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 2/2 | page:intrebari-frecvente | — | — | rută publică/indexabilă |
| [`/intrebari/ce-cheltuieli-sunt-eligibile-la-digitalizare-imm`](https://atelierdeconsultanta.ro/intrebari/ce-cheltuieli-sunt-eligibile-la-digitalizare-imm)<br><small>https://atelierdeconsultanta.ro/intrebari/ce-cheltuieli-sunt-eligibile-la-digitalizare-imm</small> | `intrebari/ce-cheltuieli-sunt-eligibile-la-digitalizare-imm/index.html` | answer page | 200 / da | Se poate finanța un ERP pentru IMM? Costuri și dovezi | Ce cheltuieli sunt eligibile la Digitalizare IMM? | self | da | nu/nu | 3 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | — | — | — | rută publică/indexabilă |
| [`/intrebari/ce-documente-sunt-necesare-pentru-dr12`](https://atelierdeconsultanta.ro/intrebari/ce-documente-sunt-necesare-pentru-dr12)<br><small>https://atelierdeconsultanta.ro/intrebari/ce-documente-sunt-necesare-pentru-dr12</small> | `intrebari/ce-documente-sunt-necesare-pentru-dr12/index.html` | answer page | 200 / da | Documente DR-12 AFIR – lista pe componenta dosarului | Ce documente sunt necesare pentru DR-12? | self | da | nu/nu | 3 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | — | — | — | rută publică/indexabilă |
| [`/intrebari/cum-se-calculeaza-cofinantarea-la-fonduri-europene`](https://atelierdeconsultanta.ro/intrebari/cum-se-calculeaza-cofinantarea-la-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/intrebari/cum-se-calculeaza-cofinantarea-la-fonduri-europene</small> | `intrebari/cum-se-calculeaza-cofinantarea-la-fonduri-europene/index.html` | answer page | 200 / da | Cum se calculează cofinanțarea la fonduri europene? | Cum se calculează cofinanțarea la fonduri europene? | self | da | nu/nu | 3 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | — | — | — | rută publică/indexabilă |
| [`/investitii-modernizarea-microintreprinderilor-apel-2`](https://atelierdeconsultanta.ro/investitii-modernizarea-microintreprinderilor-apel-2)<br><small>https://atelierdeconsultanta.ro/investitii-modernizarea-microintreprinderilor-apel-2</small> | `investitii-modernizarea-microintreprinderilor-apel-2/index.html` | program | 200 / da | Modernizarea microîntreprinderilor Nord-Est – punctaj Apel 2 | Modernizarea microîntreprinderilor din Nord-Est – Apelul 2 | self | da | da/da | 113 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 8/8 | program:modernizare-microintreprinderi-ne-2, page:investitii-modernizarea-microintreprinderilor-apel-2 | slide-micro-apel-2 | regional-adr | apel_inchis — Apel închis – sesiunea 28 septembrie–28 octombrie 2026 |
| [`/management-proiecte-fonduri-europene`](https://atelierdeconsultanta.ro/management-proiecte-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/management-proiecte-fonduri-europene</small> | `management-proiecte-fonduri-europene/index.html` | page | 200 / da | Management proiecte cu fonduri europene \| FABER | Managementul proiectelor finanțate din fonduri europene | self | da | da/da | 113 | BreadcrumbList, FAQPage, Organization, ProfessionalService, Service, WebPage, WebSite | da | 5/5 | — | — | — | rută publică/indexabilă |
| [`/metodologie-verificare-eligibilitate`](https://atelierdeconsultanta.ro/metodologie-verificare-eligibilitate)<br><small>https://atelierdeconsultanta.ro/metodologie-verificare-eligibilitate</small> | `metodologie-verificare-eligibilitate/index.html` | tool | 200 / da | Metodologia FABER pentru verificarea eligibilității | Metodologia FABER pentru verificarea eligibilității | self | da | da/nu | 113 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 3/3 | — | — | — | rută publică/indexabilă |
| [`/pap-2-2-1-procesare-peste`](https://atelierdeconsultanta.ro/pap-2-2-1-procesare-peste)<br><small>https://atelierdeconsultanta.ro/pap-2-2-1-procesare-peste</small> | `pap-2-2-1-procesare-peste/index.html` | program | 200 / da | PAP 2.2.1 – finanțare pentru procesarea peștelui | PAP 2.2.1 pentru procesarea peștelui și a produselor de acvacultură | self | da | nu/nu | 3 | BreadcrumbList, CreativeWork, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/plan-de-afaceri-fonduri-europene`](https://atelierdeconsultanta.ro/plan-de-afaceri-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/plan-de-afaceri-fonduri-europene</small> | `plan-de-afaceri-fonduri-europene/index.html` | page | 200 / da | Plan de afaceri pentru fonduri europene \| FABER | Plan de afaceri pentru proiecte finanțate | self | da | nu/nu | 6 | BreadcrumbList, FAQPage, Organization, ProfessionalService, Service, WebPage, WebSite | da | 5/5 | — | — | — | rută publică/indexabilă |
| [`/pnrr`](https://atelierdeconsultanta.ro/pnrr)<br><small>https://atelierdeconsultanta.ro/pnrr</small> | `pnrr/index.html` | program | 200 / da | PNRR România – componente, contracte și termene de implementare | PNRR: pagină-cadru pentru apeluri și digitalizare | self | da | nu/nu | 8 | BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 7/7 | program:pnrr, page:pnrr | — | pnrr | calendar_estimativ — Program în implementare – statutul se verifică pentru fiecare componentă și apel |
| [`/pnrr-digitalizare-imm-cheltuieli-eligibile`](https://atelierdeconsultanta.ro/pnrr-digitalizare-imm-cheltuieli-eligibile)<br><small>https://atelierdeconsultanta.ro/pnrr-digitalizare-imm-cheltuieli-eligibile</small> | `pnrr-digitalizare-imm-cheltuieli-eligibile.html` | article/guide | 200 / da | PNRR Digitalizare IMM – dovada cheltuielii la transfer | PNRR Digitalizare IMM: cheltuieli eligibile | self | da | nu/nu | 4 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 3/3 | — | — | — | rută publică/indexabilă |
| [`/pocidif-21`](https://atelierdeconsultanta.ro/pocidif-21)<br><small>https://atelierdeconsultanta.ro/pocidif-21</small> | `pocidif-21/index.html` | program | 200 / da | PoCIDIF 2.1 – inovare TIC, documente și punctaj după depunere | PoCIDIF 2.1 – inovare pentru IMM-uri TIC | self | da | da/da | 113 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 11/11 | program:pocidif-21, page:pocidif-21 | slide-pocidif-21 | digitalizare-inovare | apel_inchis — Apel închis – depuneri încheiate la 30 octombrie 2026 |
| [`/politica-de-confidentialitate`](https://atelierdeconsultanta.ro/politica-de-confidentialitate)<br><small>https://atelierdeconsultanta.ro/politica-de-confidentialitate</small> | `politica-de-confidentialitate.html` | legal | 200 / da | Politica de confidențialitate și drepturi GDPR \| FABER | Politica de Confidențialitate | self | da | nu/da | 16 | BreadcrumbList, CreativeWork, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/pro-infra`](https://atelierdeconsultanta.ro/pro-infra)<br><small>https://atelierdeconsultanta.ro/pro-infra</small> | `pro-infra/index.html` | program | 200 / da | PRO INFRA – producători eligibili, audit și stadiul schemei | PRO INFRA – utilaje pentru producția de materiale | self | da | da/nu | 113 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 8/8 | program:pro-infra, page:pro-infra | slide-pro-infra | energie | ghid_aprobat_nedeschis — Schemă aprobată · calendar de depunere neanunțat |
| [`/programul-tranzitie-justa`](https://atelierdeconsultanta.ro/programul-tranzitie-justa)<br><small>https://atelierdeconsultanta.ro/programul-tranzitie-justa</small> | `programul-tranzitie-justa/index.html` | program | 200 / da | Programul Tranziție Justă – apeluri și documente pe județ | Programul Tranziție Justă: județe, apeluri și verificări | self | da | nu/nu | 8 | BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 7/7 | program:programul-tranzitie-justa, page:programul-tranzitie-justa | — | tranzitie-justa | calendar_estimativ — Program în implementare – statutul se verifică pentru fiecare apel în MySMIS |
| [`/programul-tranzitie-justa-intrebari-documente`](https://atelierdeconsultanta.ro/programul-tranzitie-justa-intrebari-documente)<br><small>https://atelierdeconsultanta.ro/programul-tranzitie-justa-intrebari-documente</small> | `programul-tranzitie-justa-intrebari-documente/index.html` | article/guide | 200 / da | Documente PTJ – teritoriu, drept asupra terenului și cofinanțare | Tranziție Justă: documente și întrebări despre apeluri | self | da | nu/nu | 4 | Article, BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | — | — | — | rută publică/indexabilă |
| [`/proiectare-fonduri-europene`](https://atelierdeconsultanta.ro/proiectare-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/proiectare-fonduri-europene</small> | `proiectare-fonduri-europene/index.html` | page | 200 / da | Servicii de proiectare: SF, DALI, DTAC și PT \| FABER | Proiectare pentru investiții finanțate din fonduri europene | self | da | da/da | 113 | BreadcrumbList, FAQPage, Organization, ProfessionalService, Service, WebPage, WebSite | da | 5/5 | — | — | — | rută publică/indexabilă |
| [`/resurse`](https://atelierdeconsultanta.ro/resurse)<br><small>https://atelierdeconsultanta.ro/resurse</small> | `resurse/index.html` | resource | 200 / da | Resurse descărcabile fonduri europene - PDF și Excel | Resurse descărcabile pentru pregătirea dosarului | self | da | nu/nu | 48 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 4/4 | page:resurse | — | — | rută publică/indexabilă |
| [`/resurse-utile`](https://atelierdeconsultanta.ro/resurse-utile)<br><small>https://atelierdeconsultanta.ro/resurse-utile</small> | `resurse-utile/index.html` | page | 200 / da | Resurse oficiale pentru fonduri europene \| FABER | Resurse utile pentru proiecte cu fonduri europene | self | da | nu/nu | 3 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/sme-eco-tech`](https://atelierdeconsultanta.ro/sme-eco-tech)<br><small>https://atelierdeconsultanta.ro/sme-eco-tech</small> | `sme-eco-tech/index.html` | program | 200 / da | SME Eco-Tech 2026 – microîntreprinderi, CAEN și credit | SME Eco-Tech 2026: ghid, cod CAEN, grant și credit | self | da | da/nu | 113 | BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 6/6 | program:sme-eco-tech | slide-sme-eco-tech | antreprenoriat | apel_deschis — Înscrieri până la 30 decembrie 2026, ora 20:00 |
| [`/start-up-nation-2026`](https://atelierdeconsultanta.ro/start-up-nation-2026)<br><small>https://atelierdeconsultanta.ro/start-up-nation-2026</small> | `start-up-nation-2026/index.html` | program | 200 / da | Start-Up Nation 2026 – cursuri până pe 30 decembrie | Programul Start-Up Nation | self | da | nu/da | 23 | Article, BreadcrumbList, FAQPage, FinancialIncentive, Organization, ProfessionalService, WebPage, WebSite | da | 8/8 | program:start-up-nation, page:start-up-nation-2026 | — | antreprenoriat | apel_inchis — Cursuri până la 30 decembrie · prima sesiune pentru firme închisă |
| [`/start-up-nation-2026-cheltuieli-eligibile`](https://atelierdeconsultanta.ro/start-up-nation-2026-cheltuieli-eligibile)<br><small>https://atelierdeconsultanta.ro/start-up-nation-2026-cheltuieli-eligibile</small> | `start-up-nation-2026-cheltuieli-eligibile/index.html` | article/guide | 200 / da | Buget Start-Up Nation – cum justifici echipamentele și serviciile | Start Up Nation 2026: cheltuieli eligibile | self | da | nu/nu | 5 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:start-up-nation-2026-cheltuieli-eligibile | — | — | rută publică/indexabilă |
| [`/start-up-nation-2026-conditii`](https://atelierdeconsultanta.ro/start-up-nation-2026-conditii)<br><small>https://atelierdeconsultanta.ro/start-up-nation-2026-conditii</small> | `start-up-nation-2026-conditii/index.html` | article/guide | 200 / da | Condiții Start-Up Nation – cursant, firmă și etape | Start-Up Nation 2026: checklist de condiții | self | da | nu/nu | 7 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:start-up-nation-2026-conditii | — | — | rută publică/indexabilă |
| [`/start-up-nation-2026-idei-afaceri`](https://atelierdeconsultanta.ro/start-up-nation-2026-idei-afaceri)<br><small>https://atelierdeconsultanta.ro/start-up-nation-2026-idei-afaceri</small> | `start-up-nation-2026-idei-afaceri/index.html` | article/guide | 200 / da | Idei Start-Up Nation – cum verifici piața, investiția și costurile | Start Up Nation 2026: idei de afaceri | self | da | nu/nu | 2 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:start-up-nation-2026-idei-afaceri | — | — | rută publică/indexabilă |
| [`/start-up-nation-2026-plan-de-afaceri`](https://atelierdeconsultanta.ro/start-up-nation-2026-plan-de-afaceri)<br><small>https://atelierdeconsultanta.ro/start-up-nation-2026-plan-de-afaceri</small> | `start-up-nation-2026-plan-de-afaceri/index.html` | resource | 200 / da | Plan de afaceri Start-Up Nation – exemplu de venituri și salarii | Start Up Nation 2026: plan de afaceri | self | da | nu/nu | 6 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | page:start-up-nation-2026-plan-de-afaceri | — | — | rută publică/indexabilă |
| [`/studii-de-caz-fonduri-europene`](https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene</small> | `studii-de-caz-fonduri-europene/index.html` | page | 200 / da | Studii de caz FABER: documente și criterii de publicare | Studii de caz FABER: documente și criterii de publicare | self | da | da/nu | 113 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 5/5 | — | — | — | rută publică/indexabilă |
| [`/studiu-fezabilitate-fonduri-europene`](https://atelierdeconsultanta.ro/studiu-fezabilitate-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/studiu-fezabilitate-fonduri-europene</small> | `studiu-fezabilitate-fonduri-europene/index.html` | page | 200 / da | Studiu de fezabilitate pentru fonduri europene \| FABER | Studiu de fezabilitate pentru proiecte cu fonduri europene | self | da | nu/nu | 7 | BreadcrumbList, FAQPage, Organization, ProfessionalService, Service, WebPage, WebSite | da | 5/5 | — | — | — | rută publică/indexabilă |
| [`/surse-oficiale-fonduri-europene`](https://atelierdeconsultanta.ro/surse-oficiale-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/surse-oficiale-fonduri-europene</small> | `surse-oficiale-fonduri-europene/index.html` | page | 200 / da | Surse oficiale pentru fonduri europene \| FABER | Surse oficiale pentru fonduri europene \| FABER | self | da | nu/nu | 30 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 4/4 | — | — | — | rută publică/indexabilă |
| [`/termeni-si-conditii`](https://atelierdeconsultanta.ro/termeni-si-conditii)<br><small>https://atelierdeconsultanta.ro/termeni-si-conditii</small> | `termeni-si-conditii.html` | legal | 200 / da | Termeni și Condiții \| FABER – Atelier de Consultanță | Termeni și Condiții | self | da | nu/da | 5 | BreadcrumbList, Organization, ProfessionalService, WebPage, WebSite | da | 0/0 | — | — | — | rută publică/indexabilă |
| [`/verificare-eligibilitate-fonduri-europene`](https://atelierdeconsultanta.ro/verificare-eligibilitate-fonduri-europene)<br><small>https://atelierdeconsultanta.ro/verificare-eligibilitate-fonduri-europene</small> | `verificare-eligibilitate-fonduri-europene/index.html` | service | 200 / da | Verificare inițială eligibilitate proiecte \| FABER | Verificare inițială a eligibilității proiectului | self | da | da/da | 113 | BreadcrumbList, Organization, ProfessionalService, Service, WebPage, WebSite | da | 0/0 | page:verificare-eligibilitate-fonduri-europene | — | — | rută publică/indexabilă |
| [`/webinarii`](https://atelierdeconsultanta.ro/webinarii)<br><small>https://atelierdeconsultanta.ro/webinarii</small> | `webinarii/index.html` | resource | 200 / da | Webinarii fonduri europene - evenimente, ghiduri și rezumate | Webinarii și evenimente despre fonduri europene | self | da | nu/nu | 2 | BreadcrumbList, FAQPage, Organization, ProfessionalService, WebPage, WebSite | da | 4/4 | page:webinarii | — | — | rută publică/indexabilă |

## Reconcilierea programelor: registry vs pagină vs homepage/catalog/banner

Statusul este redat exact în taxonomia existentă din registry. Nu este reinterpretat într-o stare mai optimistă. Taxonomia mai granulară solicitată rămâne problema `T00-005` și nu este migrată în Task 01.

| ID / program | pageUrl → rută finală | Familie | Status registry | Catalog | Homepage | Banner | Definiție pagină | Probleme |
|---|---|---|---|---|---|---|---|---|
| `program-regional-nord-est`<br>Programul Regional Nord-Est 2021–2027 | `/por-adr-nord-est` → `/investitii-modernizarea-microintreprinderilor-apel-2` | regional-adr | `calendar_estimativ` | nu | nu | — | por-adr-nord-est | pageUrl redirectează la /investitii-modernizarea-microintreprinderilor-apel-2 |
| `fonduri-regionale`<br>Programele regionale 2021–2027 | `/fonduri-regionale` | regional-adr | `calendar_estimativ` | nu | nu | — | — | — |
| `dr12-afir`<br>DR-12 Investiții în consolidarea exploatațiilor tinerilor fermieri instalați și a fermierilor cu vârsta de pâ… | `/dr12-afir` | afir-agricultura | `apel_inchis` | da | da | slide-dr12-afir | dr12-afir | — |
| `dr14-afir`<br>DR-14 Investiții în fermele de mici dimensiuni | `/dr14` | afir-agricultura | `apel_inchis` | da | da | slide-dr14-afir | dr14 | — |
| `dr18-afir`<br>DR-18 Investiții în floricultură, plante medicinale și aromatice | `/dr18` | afir-agricultura | `apel_inchis` | da | da | slide-dr18-afir | dr18 | — |
| `start-up-nation`<br>Start-Up Nation, ediția 2024 – prima sesiune de finanțare a firmelor | `/start-up-nation-2026` | antreprenoriat | `apel_inchis` | da | nu | — | start-up-nation-2026 | — |
| `femeia-antreprenor`<br>Femeia Antreprenor: evaluarea ediției 2024 și stadiul pentru 2026 | `/femeia-antreprenor-2026` | antreprenoriat | `apel_inchis` | da | nu | — | femeia-antreprenor-2026 | — |
| `digitalizare-imm`<br>Digitalizarea IMM-urilor | `/digitalizare-imm` | digitalizare | `apel_inchis` | da | nu | — | digitalizare-imm | — |
| `modernizare-microintreprinderi-ne-2`<br>Investiții pentru modernizarea microîntreprinderilor – Apel 2 | `/investitii-modernizarea-microintreprinderilor-apel-2` | regional-adr | `apel_inchis` | da | da | slide-micro-apel-2 | investitii-modernizarea-microintreprinderilor-apel-2 | — |
| `fondul-modernizare-autoconsum`<br>Fondul pentru Modernizare – energie și autoconsum | `/fondul-de-modernizare-finantari-energie-fotovoltaice-autoconsum` | energie | `apel_inchis` | da | nu | — | fondul-de-modernizare-finantari-energie-fotovoltaice-autoconsum | — |
| `fondul-modernizare-regenerabile`<br>Fondul pentru Modernizare – energie regenerabilă | `/fondul-modernizare-energie-regenerabila-2026` | energie | `apel_inchis` | da | nu | — | fondul-modernizare-energie-regenerabila-2026 | — |
| `afir-energie-autoconsum`<br>Schema de ajutor privind sprijinirea investițiilor în noi capacități de producere a energiei electrice din su… | `/afir-autoconsum-agroalimentar` | afir-energie | `apel_inchis` | da | da | slide-afir-energie-autoconsum | afir-autoconsum-agroalimentar | — |
| `autoconsum-institutii-publice`<br>Sprijinirea investițiilor în noi capacități de producere și stocare a energiei solare pentru autoconsum – ent… | `/autoconsum-public-fotovoltaice-institutii-publice` | energie-public | `apel_inchis` | da | da | slide-autoconsum-publici | autoconsum-public-fotovoltaice-institutii-publice | — |
| `fondul-modernizare-pc1-stocare-entitati-publice`<br>Sprijinirea investițiilor în noi capacități de stocare a energiei regenerabile – entități publice | `/fondul-modernizare-pc1-stocare-entitati-publice` | energie-public | `apel_inchis` | da | da | slide-fondul-modernizare-pc1-stocare-entitati-publice | — | — |
| `pro-infra`<br>Schema de ajutor de stat PRO INFRA | `/pro-infra` | energie | `ghid_aprobat_nedeschis` | da | da | slide-pro-infra | pro-infra | — |
| `apeluri-gal`<br>Apeluri locale LEADER prin Grupuri de Acțiune Locală | `/apeluri-gal` | afir-leader | `calendar_estimativ` | da | nu | — | apeluri-gal | — |
| `gal-afir-leader`<br>GAL AFIR / DR-36 prin Grupuri de Acțiune Locală | `/gal-afir` | afir-leader | `calendar_estimativ` | da | nu | — | gal-afir | — |
| `e-move-ro`<br>Programul e-MOVE RO | `/e-move` | mobilitate-energie | `apel_deschis` | da | da | slide-e-move | e-move | — |
| `pocidif-21`<br>PoCIDIF – Acțiunea 2.1 Dezvoltarea de noi servicii, aplicații și produse prin inovare și adoptarea de tehnolo… | `/pocidif-21` | digitalizare-inovare | `apel_inchis` | da | da | slide-pocidif-21 | pocidif-21 | — |
| `pnrr`<br>Planul Național de Redresare și Reziliență | `/pnrr` | pnrr | `calendar_estimativ` | da | nu | — | pnrr | — |
| `diaspora-investeste-acasa`<br>Diaspora Investește Acasă | `/diaspora-investeste-acasa` | antreprenoriat | `ghid_aprobat_nedeschis` | da | da | slide-diaspora-investeste-acasa | — | — |
| `e-drive`<br>Programul e-DRIVE | `/e-drive` | mobilitate-energie | `consultare_publica` | da | da | slide-e-drive | — | — |
| `e-mobility-ro`<br>Programul e-Mobility RO | `/e-mobility` | mobilitate-energie | `apel_inchis` | da | da | slide-e-mobility-ro | — | — |
| `fondul-modernizare-pc1-stocare`<br>Fondul pentru Modernizare – PC1 Stocare stand-alone | `/fondul-modernizare-pc1-stocare` | energie | `apel_inchis` | da | da | slide-fondul-modernizare-pc1-stocare | — | — |
| `programul-tranzitie-justa`<br>Programul Tranziție Justă | `/programul-tranzitie-justa` | tranzitie-justa | `calendar_estimativ` | da | nu | — | programul-tranzitie-justa | — |
| `fondul-de-modernizare`<br>Fondul pentru Modernizare | `/fondul-de-modernizare` | energie | `calendar_estimativ` | da | nu | — | fondul-de-modernizare | — |
| `digitalizare-imm-regiunea-centru-apel-2`<br>Întreprinderi digitale pentru o economie avansată – Apel 2 | `/digitalizare-imm-regiunea-centru-apel-2` | digitalizare | `apel_deschis` | da | da | slide-digitalizare-imm-regiunea-centru-apel-2 | — | — |
| `sme-eco-tech`<br>Programul pentru consolidarea IMM-urilor prin acces îmbunătățit la finanțare – SME Eco-Tech | `/sme-eco-tech` | antreprenoriat | `apel_deschis` | da | da | slide-sme-eco-tech | — | — |

### Reconciliere cu baseline-ul istoric de 19 entități

Toate cele 19 entități istorice au corespondent în registry-ul curent. Nu a fost găsită o eliminare; aliasurile istorice sunt păstrate prin redirecturi. Cele **6 entități suplimentare** față de listă sunt: `program-regional-nord-est`, `fonduri-regionale`, `dr18-afir`, `pnrr`, `programul-tranzitie-justa` și `fondul-de-modernizare`.

| Entitate istorică | ID registry actual | Rută canonical actuală | Status registry | Rezultat |
|---|---|---|---|---|
| DR12 AFIR | `dr12-afir` | `/dr12-afir` | `apel_inchis` | regăsit |
| DR14 AFIR | `dr14-afir` | `/dr14` | `apel_inchis` | regăsit |
| AFIR Autoconsum Agroalimentar | `afir-energie-autoconsum` | `/afir-autoconsum-agroalimentar` | `apel_inchis` | regăsit |
| Autoconsum instituții publice | `autoconsum-institutii-publice` | `/autoconsum-public-fotovoltaice-institutii-publice` | `apel_inchis` | regăsit |
| Digitalizare IMM | `digitalizare-imm` | `/digitalizare-imm` | `apel_inchis` | regăsit |
| Femeia Antreprenor | `femeia-antreprenor` | `/femeia-antreprenor-2026` | `apel_inchis` | regăsit |
| PRO INFRA | `pro-infra` | `/pro-infra` | `ghid_aprobat_nedeschis` | regăsit |
| Start-Up Nation | `start-up-nation` | `/start-up-nation-2026` | `apel_inchis` | regăsit |
| Modernizarea microîntreprinderilor – Apel 2 | `modernizare-microintreprinderi-ne-2` | `/investitii-modernizarea-microintreprinderilor-apel-2` | `apel_inchis` | regăsit |
| Fondul pentru Modernizare – energie regenerabilă | `fondul-modernizare-regenerabile` | `/fondul-modernizare-energie-regenerabila-2026` | `apel_inchis` | regăsit |
| Apeluri GAL | `apeluri-gal` | `/apeluri-gal` | `calendar_estimativ` | regăsit |
| e-MOVE RO | `e-move-ro` | `/e-move` | `apel_deschis` | regăsit |
| GAL-AFIR / LEADER | `gal-afir-leader` | `/gal-afir` | `calendar_estimativ` | regăsit |
| Fondul pentru Modernizare – autoconsum | `fondul-modernizare-autoconsum` | `/fondul-de-modernizare-finantari-energie-fotovoltaice-autoconsum` | `apel_inchis` | regăsit |
| Diaspora Investește Acasă | `diaspora-investeste-acasa` | `/diaspora-investeste-acasa` | `ghid_aprobat_nedeschis` | regăsit |
| e-DRIVE | `e-drive` | `/e-drive` | `consultare_publica` | regăsit |
| e-Mobility RO | `e-mobility-ro` | `/e-mobility` | `apel_inchis` | regăsit |
| PC1 Stocare stand-alone | `fondul-modernizare-pc1-stocare` | `/fondul-modernizare-pc1-stocare` | `apel_inchis` | regăsit |
| PoCIDIF 2.1 | `pocidif-21` | `/pocidif-21` | `apel_inchis` | regăsit |

Diferențe de suprafață:

- Cele 23 programe `listed=true` au `presentation.carousel=true` în registrul unic și câte un banner generat activ; nu există banner fără program și nici program listat fără banner.
- `program-regional-nord-est` și `fonduri-regionale` au `listed=false`; primul folosește `/por-adr-nord-est`, care redirecționează la pagina Apelului 2, iar al doilea este hubul canonical `/fonduri-regionale`.
- Sitemap-ul `programs` conține 26 URL-uri: cele 23 programe listate, hubul `/fonduri-regionale` și două ghiduri DR12/DR14 clasificate editorial în familia sitemap `programs`.

### Definiții de pagină care indică rute retrase/redirectate

| Slug config | Tip | Sursă 301 | Destinație canonical |
|---|---|---|---|
| `dr14-afir-ferme-mici` | program | `/dr14-afir-ferme-mici` | `/dr14` |
| `por-adr-nord-est` | program | `/por-adr-nord-est` | `/investitii-modernizarea-microintreprinderilor-apel-2` |
| `studii-de-caz` | trust | `/studii-de-caz` | `/studii-de-caz-fonduri-europene` |
| `portofoliu` | trust | `/portofoliu` | `/studii-de-caz-fonduri-europene` |
| `testimoniale` | trust | `/testimoniale` | `/studii-de-caz-fonduri-europene` |
| `granturi-digitalizare-imm` | hub | `/granturi-digitalizare-imm` | `/digitalizare-imm` |

## Duplicate canonical fizice

Acestea sunt fișiere sursă multiple care declară același canonical. Verificarea nouă eșuează pentru duplicate în setul canonical publicat sau pentru sluguri duplicate în registre, dar raportează separat aliasurile fizice cunoscute deoarece build-ul le sincronizează în `dist/`.

| Canonical | Fișiere | Identice byte-for-byte |
|---|---|---|
| https://atelierdeconsultanta.ro/acte-necesare-fonduri-europene-nerambursabile | `acte-necesare-fonduri-europene-nerambursabile/index.html`, `acte-necesare-fonduri-europene-nerambursabile.html` | nu |
| https://atelierdeconsultanta.ro/afir | `afir/index.html`, `afir.html` | nu |
| https://atelierdeconsultanta.ro/afir-autoconsum-agroalimentar | `afir-autoconsum-agroalimentar/index.html`, `afir-autoconsum-agroalimentar.html` | nu |
| https://atelierdeconsultanta.ro/autoconsum-public-fotovoltaice-institutii-publice | `autoconsum-public-fotovoltaice-institutii-publice/index.html`, `autoconsum-public-fotovoltaice-institutii-publice.html`, `autoconsum-publici.html` | nu |
| https://atelierdeconsultanta.ro/blog | `blog/index.html`, `blog.html` | nu |
| https://atelierdeconsultanta.ro/calculator-soc | `calculator-so-afir.html`, `calculator-soc.html` | nu |
| https://atelierdeconsultanta.ro/calendar-fonduri-europene | `calendar-fonduri-europene/index.html`, `calendar-fonduri-europene.html` | nu |
| https://atelierdeconsultanta.ro/cat-costa-consultanta-fonduri-europene | `cat-costa-consultanta-fonduri-europene/index.html`, `cat-costa-consultanta-fonduri-europene.html` | nu |
| https://atelierdeconsultanta.ro/cheltuieli-eligibile-pocidif-21 | `cheltuieli-eligibile-pocidif-21/index.html`, `cheltuieli-eligibile-pocidif-21.html` | nu |
| https://atelierdeconsultanta.ro/cod-caen-start-up-nation-2026 | `cod-caen-start-up-nation-2026/index.html`, `cod-caen-startup-nation.html` | nu |
| https://atelierdeconsultanta.ro/consultant-fonduri-europene-imm | `consultant-fonduri-europene-imm/index.html`, `consultant-fonduri-europene-imm.html` | nu |
| https://atelierdeconsultanta.ro/consultanta-afir | `consultanta-afir/index.html`, `consultanta-afir.html` | nu |
| https://atelierdeconsultanta.ro/consultanta-fonduri-europene | `consultanta-fonduri-europene/index.html`, `consultanta-fonduri-europene.html` | nu |
| https://atelierdeconsultanta.ro/consultanta-pnrr-digitalizare | `consultanta-pnrr-digitalizare/index.html`, `consultanta-pnrr-digitalizare.html` | nu |
| https://atelierdeconsultanta.ro/consultanta-start-up-nation-2026 | `consultanta-start-up-nation/index.html`, `consultanta-start-up-nation-2026/index.html`, `consultanta-start-up-nation.html` | nu |
| https://atelierdeconsultanta.ro/contact | `contact/index.html`, `contact.html` | nu |
| https://atelierdeconsultanta.ro/cum-alegi-consultant-fonduri-europene | `cum-alegi-consultant-fonduri-europene/index.html`, `cum-alegi-consultant-fonduri-europene.html` | nu |
| https://atelierdeconsultanta.ro/digitalizare-imm | `digitalizare-imm/index.html`, `digitalizare-imm.html`, `granturi-digitalizare-imm/index.html`, `granturi-digitalizare-imm.html` | nu |
| https://atelierdeconsultanta.ro/digitalizare-imm-pnrr | `digitalizare-imm-pnrr/index.html`, `digitalizare-imm-pnrr.html`, `pnrr-digitalizare-imm/index.html`, `pnrr-digitalizare-imm.html` | nu |
| https://atelierdeconsultanta.ro/documente-punctaj-pocidif-21 | `documente-punctaj-pocidif-21/index.html`, `documente-punctaj-pocidif-21.html` | nu |
| https://atelierdeconsultanta.ro/dr12-afir | `dr12-afir/index.html`, `dr12-afir-tineri-fermieri.html` | nu |
| https://atelierdeconsultanta.ro/dr14 | `dr14/index.html`, `dr14-afir-ferme-mici/index.html`, `dr14-afir-ferme-mici.html`, `dr14.html` | nu |
| https://atelierdeconsultanta.ro/eligibilitate-fonduri-europene | `eligibilitate-fonduri-europene/index.html`, `eligibilitate-fonduri-europene.html` | nu |
| https://atelierdeconsultanta.ro/eligibilitate-pocidif-21 | `eligibilitate-pocidif-21/index.html`, `eligibilitate-pocidif-21.html` | nu |
| https://atelierdeconsultanta.ro/femeia-antreprenor-2026 | `femeia-antreprenor-2026/index.html`, `femeia-antreprenor-2026.html` | nu |
| https://atelierdeconsultanta.ro/finantari-panouri-fotovoltaice | `finantari-panouri-fotovoltaice/index.html`, `finantari-panouri-fotovoltaice.html` | nu |
| https://atelierdeconsultanta.ro/firma-consultanta-fonduri-europene | `firma-consultanta-fonduri-europene/index.html`, `firma-consultanta-fonduri-europene.html` | nu |
| https://atelierdeconsultanta.ro/fondul-de-modernizare | `fondul-de-modernizare/index.html`, `fondul-de-modernizare.html` | nu |
| https://atelierdeconsultanta.ro/fondul-de-modernizare-finantari-energie-fotovoltaice-autoconsum | `fondul-de-modernizare-finantari-energie-fotovoltaice-autoconsum/index.html`, `fondul-de-modernizare-finantari-energie-fotovoltaice-autoconsum.html` | nu |
| https://atelierdeconsultanta.ro/fondul-modernizare-energie-regenerabila-2026 | `fondul-modernizare-energie-regenerabila-2026/index.html`, `fondul-modernizare-energie-regenerabila-2026.html` | nu |
| https://atelierdeconsultanta.ro/fonduri-europene | `fonduri-europene/index.html`, `fonduri-europene.html` | nu |
| https://atelierdeconsultanta.ro/fonduri-europene-agricultura | `fonduri-europene-agricultura/index.html`, `fonduri-europene-agricultura.html` | nu |
| https://atelierdeconsultanta.ro/fonduri-europene-digitalizare | `fonduri-europene-digitalizare/index.html`, `fonduri-europene-digitalizare.html` | nu |
| https://atelierdeconsultanta.ro/fonduri-europene-femei-antreprenor | `fonduri-europene-femei-antreprenor/index.html`, `fonduri-europene-femei-antreprenor.html` | nu |
| https://atelierdeconsultanta.ro/fonduri-europene-imm | `fonduri-europene-imm/index.html`, `fonduri-europene-imm.html` | nu |
| https://atelierdeconsultanta.ro/fonduri-europene-nerambursabile-2026 | `fonduri-europene-herambursabile-2026/index.html`, `fonduri-europene-herambursabile-2026.html`, `fonduri-europene-nerambursabile-2026/index.html`, `fonduri-europene-nerambursabile-2026.html`, `fonduri-nerambursabile.html` | nu |
| https://atelierdeconsultanta.ro/fonduri-europene-nord-est | `consultanta-fonduri-europene-bacau/index.html`, `consultanta-fonduri-europene-iasi/index.html`, `consultanta-fonduri-europene-suceava/index.html`, `fonduri-europene-bacau/index.html`, `fonduri-europene-iasi/index.html`, `fonduri-europene-nord-est/index.html`, `fonduri-europene-suceava/index.html` | nu |
| https://atelierdeconsultanta.ro/fonduri-pentru-ferme | `fonduri-pentru-ferme/index.html`, `fonduri-pentru-ferme.html` | nu |
| https://atelierdeconsultanta.ro/fonduri-pentru-utilaje-agricole | `fonduri-pentru-utilaje-agricole/index.html`, `fonduri-pentru-utilaje-agricole.html` | nu |
| https://atelierdeconsultanta.ro/ghiduri | `ghiduri/index.html`, `ghiduri.html` | nu |
| https://atelierdeconsultanta.ro/greseli-fonduri-europene | `greseli-fonduri-europene/index.html`, `greseli-fonduri-europene.html` | nu |
| https://atelierdeconsultanta.ro/intrebari-frecvente | `intrebari-frecvente/index.html`, `intrebari-frecvente.html` | nu |
| https://atelierdeconsultanta.ro/investitii-modernizarea-microintreprinderilor-apel-2 | `investitii-modernizarea-microintreprinderilor-apel-2/index.html`, `investitii-modernizarea-microintreprinderilor-apel-2.html`, `por-adr-nord-est/index.html` | nu |
| https://atelierdeconsultanta.ro/pnrr | `pnrr/index.html`, `pnrr.html` | nu |
| https://atelierdeconsultanta.ro/start-up-nation-2026 | `start-up-nation/index.html`, `start-up-nation-2026/index.html`, `start-up-nation-2026.html`, `start-up-nation.html` | nu |
| https://atelierdeconsultanta.ro/start-up-nation-2026-cheltuieli-eligibile | `cheltuieli-eligibile-startup-nation.html`, `start-up-nation-2026-cheltuieli-eligibile/index.html`, `start-up-nation-2026-cheltuieli-eligibile.html` | nu |
| https://atelierdeconsultanta.ro/start-up-nation-2026-conditii | `start-up-nation-2026-conditii/index.html`, `start-up-nation-2026-conditii.html`, `startup-nation-2026-conditii.html` | nu |
| https://atelierdeconsultanta.ro/start-up-nation-2026-idei-afaceri | `start-up-nation-2026-idei-afaceri/index.html`, `start-up-nation-2026-idei-afaceri-plan.html`, `start-up-nation-2026-idei-afaceri.html` | nu |
| https://atelierdeconsultanta.ro/start-up-nation-2026-plan-de-afaceri | `start-up-nation-2026-plan-de-afaceri/index.html`, `start-up-nation-2026-plan-de-afaceri.html` | nu |
| https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene | `portofoliu/index.html`, `studii-de-caz/index.html`, `studii-de-caz-fonduri-europene/index.html`, `studii-de-caz.html`, `testimoniale/index.html`, `testimoniale.html` | nu |

## Rute legacy și redirecturi exacte

Pentru aceste rute, title/H1/canonical/schema/breadcrumb/FAQ nu se aplică: răspunsul așteptat este redirect și ruta nu trebuie indexată ori inclusă în sitemap. Incoming este urmărit de auditurile de linkuri; validatorul SEO baseline raportează încă linkuri interne către câteva surse de redirect (`T00-017`).

| Sursă | Destinație | HTTP | Indexabilă | Sursă regulă | Sitemap |
|---|---|---:|---|---|---|
| `/index.html` | / | 301 | nu | `_redirects` | nu |
| `/gdpr` | https://atelierdeconsultanta.ro/politica-de-confidentialitate | 301 | nu | `_redirects` | nu |
| `/gdpr/` | https://atelierdeconsultanta.ro/politica-de-confidentialitate | 301 | nu | `_redirects` | nu |
| `/gdpr.html` | https://atelierdeconsultanta.ro/politica-de-confidentialitate | 301 | nu | `_redirects` | nu |
| `/gdpr/index.html` | https://atelierdeconsultanta.ro/politica-de-confidentialitate | 301 | nu | `_redirects` | nu |
| `/granturi-digitalizare-imm` | https://atelierdeconsultanta.ro/digitalizare-imm | 301 | nu | `_redirects` | nu |
| `/granturi-digitalizare-imm/` | https://atelierdeconsultanta.ro/digitalizare-imm | 301 | nu | `_redirects` | nu |
| `/granturi-digitalizare-imm.html` | https://atelierdeconsultanta.ro/digitalizare-imm | 301 | nu | `_redirects` | nu |
| `/granturi-digitalizare-imm/index.html` | https://atelierdeconsultanta.ro/digitalizare-imm | 301 | nu | `_redirects` | nu |
| `/testimoniale` | https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene | 301 | nu | `_redirects` | nu |
| `/testimoniale/` | https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene | 301 | nu | `_redirects` | nu |
| `/testimoniale.html` | https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene | 301 | nu | `_redirects` | nu |
| `/testimoniale/index.html` | https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene | 301 | nu | `_redirects` | nu |
| `/portofoliu` | https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene | 301 | nu | `_redirects` | nu |
| `/portofoliu/` | https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene | 301 | nu | `_redirects` | nu |
| `/portofoliu.html` | https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene | 301 | nu | `_redirects` | nu |
| `/portofoliu/index.html` | https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene | 301 | nu | `_redirects` | nu |
| `/dr12-afir.html` | https://atelierdeconsultanta.ro/dr12-afir | 301 | nu | `_redirects` | nu |
| `/dr12-afir/index.html` | https://atelierdeconsultanta.ro/dr12-afir | 301 | nu | `_redirects` | nu |
| `/dr14.html` | https://atelierdeconsultanta.ro/dr14 | 301 | nu | `_redirects` | nu |
| `/dr14/index.html` | https://atelierdeconsultanta.ro/dr14 | 301 | nu | `_redirects` | nu |
| `/dr14-afir-ferme-mici` | https://atelierdeconsultanta.ro/dr14 | 301 | nu | `_redirects` | nu |
| `/dr14-afir-ferme-mici/` | https://atelierdeconsultanta.ro/dr14 | 301 | nu | `_redirects` | nu |
| `/dr14-afir-ferme-mici.html` | https://atelierdeconsultanta.ro/dr14 | 301 | nu | `_redirects` | nu |
| `/dr14-afir-ferme-mici/index.html` | https://atelierdeconsultanta.ro/dr14 | 301 | nu | `_redirects` | nu |
| `/por-adr-nord-est` | https://atelierdeconsultanta.ro/investitii-modernizarea-microintreprinderilor-apel-2 | 301 | nu | `_redirects` | nu |
| `/por-adr-nord-est/` | https://atelierdeconsultanta.ro/investitii-modernizarea-microintreprinderilor-apel-2 | 301 | nu | `_redirects` | nu |
| `/por-adr-nord-est.html` | https://atelierdeconsultanta.ro/investitii-modernizarea-microintreprinderilor-apel-2 | 301 | nu | `_redirects` | nu |
| `/por-adr-nord-est/index.html` | https://atelierdeconsultanta.ro/investitii-modernizarea-microintreprinderilor-apel-2 | 301 | nu | `_redirects` | nu |
| `/afir-autoconsum-agroalimentar.html` | https://atelierdeconsultanta.ro/afir-autoconsum-agroalimentar | 301 | nu | `_redirects` | nu |
| `/afir-autoconsum-agroalimentar/index.html` | https://atelierdeconsultanta.ro/afir-autoconsum-agroalimentar | 301 | nu | `_redirects` | nu |
| `/pro-infra.html` | https://atelierdeconsultanta.ro/pro-infra | 301 | nu | `_redirects` | nu |
| `/pocidif-21.html` | https://atelierdeconsultanta.ro/pocidif-21 | 301 | nu | `_redirects` | nu |
| `/studii-de-caz` | https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene | 301 | nu | `_redirects` | nu |
| `/studii-de-caz/` | https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene | 301 | nu | `_redirects` | nu |
| `/studii-de-caz.html` | https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene | 301 | nu | `_redirects` | nu |
| `/studii-de-caz/index.html` | https://atelierdeconsultanta.ro/studii-de-caz-fonduri-europene | 301 | nu | `_redirects` | nu |
| `/calculator-so-afir` | https://atelierdeconsultanta.ro/calculator-soc | 301 | nu | `_redirects` | nu |
| `/calculator-so-afir.html` | https://atelierdeconsultanta.ro/calculator-soc | 301 | nu | `_redirects` | nu |
| `/calculator-so-afir/` | https://atelierdeconsultanta.ro/calculator-soc | 301 | nu | `_redirects` | nu |
| `/dr12-afir-tineri-fermieri` | https://atelierdeconsultanta.ro/dr12-afir | 301 | nu | `_redirects` | nu |
| `/dr12-afir-tineri-fermieri.html` | https://atelierdeconsultanta.ro/dr12-afir | 301 | nu | `_redirects` | nu |
| `/startup-nation-2026-conditii` | https://atelierdeconsultanta.ro/start-up-nation-2026-conditii | 301 | nu | `_redirects` | nu |
| `/startup-nation-2026-conditii.html` | https://atelierdeconsultanta.ro/start-up-nation-2026-conditii | 301 | nu | `_redirects` | nu |
| `/startup-nation-2026-conditii/` | https://atelierdeconsultanta.ro/start-up-nation-2026-conditii | 301 | nu | `_redirects` | nu |
| `/start-up-nation` | https://atelierdeconsultanta.ro/start-up-nation-2026 | 301 | nu | `_redirects` | nu |
| `/start-up-nation/` | https://atelierdeconsultanta.ro/start-up-nation-2026 | 301 | nu | `_redirects` | nu |
| `/start-up-nation.html` | https://atelierdeconsultanta.ro/start-up-nation-2026 | 301 | nu | `_redirects` | nu |
| `/consultanta-start-up-nation` | https://atelierdeconsultanta.ro/consultanta-start-up-nation-2026 | 301 | nu | `_redirects` | nu |
| `/consultanta-start-up-nation/` | https://atelierdeconsultanta.ro/consultanta-start-up-nation-2026 | 301 | nu | `_redirects` | nu |
| `/consultanta-start-up-nation.html` | https://atelierdeconsultanta.ro/consultanta-start-up-nation-2026 | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-imm` | https://atelierdeconsultanta.ro/consultant-fonduri-europene-imm | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-imm/` | https://atelierdeconsultanta.ro/consultant-fonduri-europene-imm | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-imm.html` | https://atelierdeconsultanta.ro/consultant-fonduri-europene-imm | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-iasi` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-iasi/` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-iasi.html` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-iasi/index.html` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-iasi` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-iasi/` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-iasi.html` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-iasi/index.html` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-suceava` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-suceava/` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-suceava.html` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-suceava/index.html` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-suceava` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-suceava/` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-suceava.html` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-suceava/index.html` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-bacau` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-bacau/` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-bacau.html` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-bacau/index.html` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-bacau` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-bacau/` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-bacau.html` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/consultanta-fonduri-europene-bacau/index.html` | https://atelierdeconsultanta.ro/fonduri-europene-nord-est | 301 | nu | `_redirects` | nu |
| `/pnrr-digitalizare-imm` | https://atelierdeconsultanta.ro/digitalizare-imm-pnrr | 301 | nu | `_redirects` | nu |
| `/pnrr-digitalizare-imm/` | https://atelierdeconsultanta.ro/digitalizare-imm-pnrr | 301 | nu | `_redirects` | nu |
| `/pnrr-digitalizare-imm.html` | https://atelierdeconsultanta.ro/digitalizare-imm-pnrr | 301 | nu | `_redirects` | nu |
| `/pnrr-digitalizare-imm/index.html` | https://atelierdeconsultanta.ro/digitalizare-imm-pnrr | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-herambursabile-2026` | https://atelierdeconsultanta.ro/fonduri-europene-nerambursabile-2026 | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-herambursabile-2026/` | https://atelierdeconsultanta.ro/fonduri-europene-nerambursabile-2026 | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-herambursabile-2026.html` | https://atelierdeconsultanta.ro/fonduri-europene-nerambursabile-2026 | 301 | nu | `_redirects` | nu |
| `/fonduri-europene-herambursabile-2026/index.html` | https://atelierdeconsultanta.ro/fonduri-europene-nerambursabile-2026 | 301 | nu | `_redirects` | nu |
| `/autoconsum-publici` | https://atelierdeconsultanta.ro/autoconsum-public-fotovoltaice-institutii-publice | 301 | nu | `_redirects` | nu |
| `/autoconsum-publici/` | https://atelierdeconsultanta.ro/autoconsum-public-fotovoltaice-institutii-publice | 301 | nu | `_redirects` | nu |
| `/autoconsum-publici.html` | https://atelierdeconsultanta.ro/autoconsum-public-fotovoltaice-institutii-publice | 301 | nu | `_redirects` | nu |
| `/dr14-afir` | https://atelierdeconsultanta.ro/dr14 | 301 | nu | `_redirects` | nu |
| `/dr14-afir/` | https://atelierdeconsultanta.ro/dr14 | 301 | nu | `_redirects` | nu |
| `/dr14-afir.html` | https://atelierdeconsultanta.ro/dr14 | 301 | nu | `_redirects` | nu |
| `/dr-14-afir` | https://atelierdeconsultanta.ro/dr14 | 301 | nu | `_redirects` | nu |
| `/dr-14-afir/` | https://atelierdeconsultanta.ro/dr14 | 301 | nu | `_redirects` | nu |
| `/dr-14-afir.html` | https://atelierdeconsultanta.ro/dr14 | 301 | nu | `_redirects` | nu |
| `/start-up-nation-2026-idei-afaceri-plan` | https://atelierdeconsultanta.ro/start-up-nation-2026-idei-afaceri | 301 | nu | `_redirects` | nu |
| `/start-up-nation-2026-idei-afaceri-plan/` | https://atelierdeconsultanta.ro/start-up-nation-2026-idei-afaceri | 301 | nu | `_redirects` | nu |
| `/start-up-nation-2026-idei-afaceri-plan.html` | https://atelierdeconsultanta.ro/start-up-nation-2026-idei-afaceri | 301 | nu | `_redirects` | nu |
| `/idei-afaceri-start-up-nation-2026` | https://atelierdeconsultanta.ro/start-up-nation-2026-idei-afaceri | 301 | nu | `_redirects` | nu |
| `/idei-afaceri-start-up-nation-2026/` | https://atelierdeconsultanta.ro/start-up-nation-2026-idei-afaceri | 301 | nu | `_redirects` | nu |
| `/plan-afaceri-start-up-nation-2026` | https://atelierdeconsultanta.ro/start-up-nation-2026-plan-de-afaceri | 301 | nu | `_redirects` | nu |
| `/plan-afaceri-start-up-nation-2026/` | https://atelierdeconsultanta.ro/start-up-nation-2026-plan-de-afaceri | 301 | nu | `_redirects` | nu |
| `/blog/safir-fotovoltaice-ferme-2026.html` | https://atelierdeconsultanta.ro/blog-afir-fotovoltaice-ferme-2026 | 301 | nu | `_redirects` | nu |
| `/blog/safir-fotovoltaice-ferme-2026` | https://atelierdeconsultanta.ro/blog-afir-fotovoltaice-ferme-2026 | 301 | nu | `_redirects` | nu |
| `/blog/safir-fotovoltaice-ferme-2026/` | https://atelierdeconsultanta.ro/blog-afir-fotovoltaice-ferme-2026 | 301 | nu | `_redirects` | nu |
| `/intrebari/ce-documente-sunt-necesare-pentru-afir` | https://atelierdeconsultanta.ro/afir | 301 | nu | `_redirects` | nu |
| `/intrebari/ce-documente-sunt-necesare-pentru-afir/` | https://atelierdeconsultanta.ro/afir | 301 | nu | `_redirects` | nu |
| `/intrebari/ce-documente-sunt-necesare-pentru-afir.html` | https://atelierdeconsultanta.ro/afir | 301 | nu | `_redirects` | nu |
| `/intrebari/ce-documente-sunt-necesare-pentru-afir/index.html` | https://atelierdeconsultanta.ro/afir | 301 | nu | `_redirects` | nu |
| `/dr12-afir-tineri-fermieri/` | https://atelierdeconsultanta.ro/dr12-afir | 301 | nu | `_redirects` | nu |
| `/dr12-afir-tineri-fermieri/index.html` | https://atelierdeconsultanta.ro/dr12-afir | 301 | nu | `_redirects` | nu |
| `/calculator-so-afir/index.html` | https://atelierdeconsultanta.ro/calculator-soc | 301 | nu | `_redirects` | nu |
| `/startup-nation-2026-conditii/index.html` | https://atelierdeconsultanta.ro/start-up-nation-2026-conditii | 301 | nu | `_redirects` | nu |
| `/cod-caen-startup-nation` | https://atelierdeconsultanta.ro/cod-caen-start-up-nation-2026 | 301 | nu | `_redirects` | nu |
| `/cod-caen-startup-nation.html` | https://atelierdeconsultanta.ro/cod-caen-start-up-nation-2026 | 301 | nu | `_redirects` | nu |
| `/cod-caen-startup-nation/` | https://atelierdeconsultanta.ro/cod-caen-start-up-nation-2026 | 301 | nu | `_redirects` | nu |
| `/cod-caen-startup-nation/index.html` | https://atelierdeconsultanta.ro/cod-caen-start-up-nation-2026 | 301 | nu | `_redirects` | nu |
| `/cheltuieli-eligibile-startup-nation` | https://atelierdeconsultanta.ro/start-up-nation-2026-cheltuieli-eligibile | 301 | nu | `_redirects` | nu |
| `/cheltuieli-eligibile-startup-nation.html` | https://atelierdeconsultanta.ro/start-up-nation-2026-cheltuieli-eligibile | 301 | nu | `_redirects` | nu |
| `/cheltuieli-eligibile-startup-nation/` | https://atelierdeconsultanta.ro/start-up-nation-2026-cheltuieli-eligibile | 301 | nu | `_redirects` | nu |
| `/cheltuieli-eligibile-startup-nation/index.html` | https://atelierdeconsultanta.ro/start-up-nation-2026-cheltuieli-eligibile | 301 | nu | `_redirects` | nu |
| `/consultanta-start-up-nation/index.html` | https://atelierdeconsultanta.ro/consultanta-start-up-nation-2026 | 301 | nu | `_redirects` | nu |
| `/start-up-nation/index.html` | https://atelierdeconsultanta.ro/start-up-nation-2026 | 301 | nu | `_redirects` | nu |
| `/emove` | https://atelierdeconsultanta.ro/e-move | 301 | nu | `_redirects` | nu |
| `/emove/` | https://atelierdeconsultanta.ro/e-move | 301 | nu | `_redirects` | nu |
| `/e-move-ro` | https://atelierdeconsultanta.ro/e-move | 301 | nu | `_redirects` | nu |
| `/e-move-ro/` | https://atelierdeconsultanta.ro/e-move | 301 | nu | `_redirects` | nu |
| `/gal-leader` | https://atelierdeconsultanta.ro/gal-afir | 301 | nu | `_redirects` | nu |
| `/gal-leader/` | https://atelierdeconsultanta.ro/gal-afir | 301 | nu | `_redirects` | nu |
| `/leader-afir` | https://atelierdeconsultanta.ro/gal-afir | 301 | nu | `_redirects` | nu |
| `/leader-afir/` | https://atelierdeconsultanta.ro/gal-afir | 301 | nu | `_redirects` | nu |

### Reguli dinamice de normalizare

| Pattern | Destinație | HTTP |
|---|---|---:|
| `/:slug/index.html` | https://atelierdeconsultanta.ro/:slug | 301 |
| `/:section/:slug/index.html` | https://atelierdeconsultanta.ro/:section/:slug | 301 |
| `/:section/:category/:slug/index.html` | https://atelierdeconsultanta.ro/:section/:category/:slug | 301 |
| `/:slug.html` | https://atelierdeconsultanta.ro/:slug | 301 |
| `/:section/:slug.html` | https://atelierdeconsultanta.ro/:section/:slug | 301 |
| `/:section/:category/:slug.html` | https://atelierdeconsultanta.ro/:section/:category/:slug | 301 |
| `/:slug/` | https://atelierdeconsultanta.ro/:slug | 301 |
| `/:section/:slug/` | https://atelierdeconsultanta.ro/:section/:slug | 301 |
| `/:section/:category/:slug/` | https://atelierdeconsultanta.ro/:section/:category/:slug | 301 |

Workerul de domeniu normalizează suplimentar HTTP→HTTPS, `www`→apex, `.html`, `/index.html`, slash final, query-ul istoric de căutare și query-urile de contact. `_redirects` rămâne fallback-ul static reviewable.

## Fișiere HTML necanonice și fragmente de generare

| Rută | Sursă | HTTP | Indexabilitate | Metadata/schema | Problemă |
|---|---|---:|---|---|---|
| `/404` | `404.html` | 404 explicit și ca fallback pentru URL inexistent | nu (meta + X-Robots-Tag) | title/H1, fără canonical și fără sitemap | Comportament intenționat; workerul păstrează navigația utilă și emite `noindex, follow`. |
| `/admin` | `admin/index.html` | 200 | nu (meta + X-Robots-Tag) | title/H1, fără sitemap | Panou client-side public; nu este o zonă autentificată server-side. Necesită review separat de securitate/operare. |
| `/google8bbb9999c523a3bd` | `google8bbb9999c523a3bd.html` | 200 | tehnic | lipsesc canonical/metadata/schema de pagină | Fișier de verificare; normalizarea redirecționează forma .html. |
| `/partials/global-header` | `partials/global-header.html` | 404 | nu | lipsesc canonical/metadata/schema de pagină | Fișier de generare sau instrument intern, exclus din pachetul Cloudflare. |
| `/partials/preferred-source` | `partials/preferred-source.html` | 404 | nu | lipsesc canonical/metadata/schema de pagină | Fișier de generare sau instrument intern, exclus din pachetul Cloudflare. |
| `/templates/dr14-final-content` | `templates/dr14-final-content.html` | 404 | nu | lipsesc canonical/metadata/schema de pagină | Fișier de generare sau instrument intern, exclus din pachetul Cloudflare. |
| `/templates/dr18-final-content` | `templates/dr18-final-content.html` | 404 | nu | lipsesc canonical/metadata/schema de pagină | Fișier de generare sau instrument intern, exclus din pachetul Cloudflare. |
| `/templates/regional-adr-editorial` | `templates/regional-adr-editorial.html` | 404 | nu | lipsesc canonical/metadata/schema de pagină | Fișier de generare sau instrument intern, exclus din pachetul Cloudflare. |
| `/tools/chrome-extension/popup` | `tools/chrome-extension/popup.html` | 404 | nu | lipsesc canonical/metadata/schema de pagină | Fișier de generare sau instrument intern, exclus din pachetul Cloudflare. |
| `/tools/chrome-extension/privacy` | `tools/chrome-extension/privacy.html` | 404 | nu | lipsesc canonical/metadata/schema de pagină | Fișier de generare sau instrument intern, exclus din pachetul Cloudflare. |

## Endpointuri și fișiere publice non-page

Activele CSS/JS/imagini nu sunt enumerate individual; tabelul include endpointurile tehnice, feed-urile și descărcările care fac parte din suprafața publică funcțională/crawlable.

| Rută | Tip | HTTP așteptat | Indexabilitate |
|---|---|---|---|
| `/robots.txt` | robots policy | 200 | nu |
| `/sitemap.xml` | sitemap index | 200 | nu (X-Robots-Tag) |
| `/sitemap-programs.xml` | sitemap urlset | 200 | nu |
| `/sitemap-guides.xml` | sitemap urlset | 200 | nu |
| `/sitemap-core.xml` | sitemap urlset | 200 | nu |
| `/feed.xml` | feed XML | 200 | nu |
| `/llms.txt` | crawler/LLM index | 200 | nu (X-Robots-Tag) |
| `/blog.json` | date blog runtime | 200 | nu |
| `/official-guides.json` | surse oficiale runtime | 200 | nu (X-Robots-Tag) |
| `/site.webmanifest` | web manifest | 200 | nu |
| `/release.json` | artefact build/SHA | 200 | nu (X-Robots-Tag) |
| `/indexnow-key.txt` | cheie publică IndexNow | 200 | nu |
| `/a54d3e71f7854ddd9b9fc4cb91c7d681.txt` | token verificare | 200 | nu |
| `/google8bbb9999c523a3bd.html` | token Google legacy | 301 spre forma fără .html | nu |
| `/resurse/descarcari/checklist-documente-fonduri-europene.pdf` | download | 200 | nu |
| `/resurse/descarcari/checklist-afir-dr12-dr14.pdf` | download | 200 | nu |
| `/resurse/descarcari/calendar-pregatire-depunere.xlsx` | download | 200 | nu |
| `/resurse/descarcari/buget-digitalizare-imm.xlsx` | download | 200 | nu |
| `/api/contact-triage` | API formular; POST | GET 405; POST 200/4xx/5xx | nu; /api blocat în robots |
| `/api/crm/qualified-lead` | API server-side; POST autentificat | GET 405; POST 202/4xx/5xx | nu; /api blocat în robots |
| `/api/company/:cui` | API verificare firmă; GET cu CUI valid | 200/400/404/429/503; răspuns no-store | nu; /api blocat în robots |

## Diferențe repo vs sitemap vs homepage vs catalog

- Repo public vs sitemap local: **0 rute repo lipsă din sitemap** (`—`) și **0 URL-uri sitemap fără rută**.
- Orfane indexabile după scanarea linkurilor din cele 114 surse canonical: **0**.
- Homepage/catalog: **16** programe configurate pe homepage, **26** listate și **16** bannere active.
- Bannere fără program: **0**; programe listate fără banner: **0**.
- Suprafețe publice servite dar intenționat în afara sitemap-ului: redirecturile, `/404`, `/admin`, endpointurile tehnice și fișierele non-page.
- Fragmentele din `/partials/` și `/templates/` sunt excluse din pachetul public.

## Verificare live

- `/release.json`: commit `069c6526f497c436f0731090874e9767796e2b39`, build `2026-12-04T06:26:19.884Z`.
- Sitemap live: **110** URL-uri; numai live: **0**; numai repo: **4**.
- Numai live: `—`; numai în suprafața publică repo: `/dr26-afir-irigatii, /hg-486-2026-industria-prelucratoare, /instrumente-financiare-imm, /pap-2-2-1-procesare-peste`.

| Rută verificată | HTTP live | Location | X-Robots-Tag |
|---|---:|---|---|
| `/` | 200 | — | — |
| `/verificare-eligibilitate-fonduri-europene` | 200 | — | — |
| `/consultanta-fonduri-europene` | 200 | — | — |
| `/proiectare-fonduri-europene` | 200 | — | — |
| `/management-proiecte-fonduri-europene` | 200 | — | — |
| `/calculator-soc` | 200 | — | — |
| `/contact` | 200 | — | — |
| `/despre-faber` | 200 | — | — |
| `/metodologie-verificare-eligibilitate` | 200 | — | — |
| `/studii-de-caz-fonduri-europene` | 200 | — | — |
| `/politica-de-confidentialitate` | 200 | — | — |
| `/termeni-si-conditii` | 200 | — | — |
| `/admin` | 200 | — | noindex, nofollow |
| `/404` | 404 | — | noindex, follow |
| `/partials/global-header` | 404 | — | noindex, follow |
| `/partials/preferred-source` | 404 | — | noindex, follow |
| `/templates/dr14-final-content` | 404 | — | noindex, follow |
| `/templates/dr18-final-content` | 404 | — | noindex, follow |
| `/templates/regional-adr-editorial` | 404 | — | noindex, follow |
| `/start-up-nation` | 301 | https://atelierdeconsultanta.ro/start-up-nation-2026 | — |
| `/definitely-missing-route-task-01` | 404 | — | noindex, follow |

## Probleme și priorități rămase (fără remediere în Task 01)

- **P0 existent:** `/contact` păstrează inconsistența de stare legală, iar Clarity nu are un gate de consent identificabil (`T00-003`, `T00-004`).
- Pachetul Cloudflare exclude fișierele de generare din `/partials/` și `/templates/`.
- **P1:** registry-ul de pagini conține definiții pentru rute care sunt acum 301; trebuie consolidat fără pierderea URL equity.
- `/gdpr` și variantele sale răspund 301 direct către politica de confidențialitate.
- **P1 existent:** fișierele fizice duplicate și listele de precedență canonical rămân surse paralele (`T00-007`, `T00-008`).
- **P1 existent:** validatorul SEO raportează linkuri interne către surse de redirect (`T00-017`).
- **P1:** `/admin` este o suprafață publică protejată doar prin UI/localStorage, nu o zonă autentificată server-side; rolul ei operațional și expunerea trebuie revizuite separat.
- **P2:** `/cookies`, `/echipa`, `/date-companie` și `/anpc` nu există ca rute standalone; conținutul/destinația există în paginile canonical sau extern și nu justifică automat URL-uri noi.
- **Rezolvat în Task 10–11:** forma explicită `/404` și fallback-ul necunoscut răspund 404, fără canonical și cu meta/X-Robots-Tag `noindex, follow` coerente.

## Verificarea automată adăugată

`npm run test:route-inventory` validează unicitatea rutelor/canonicalelor publicate, slugurile de program/pagină, ID-urile de banner, paritatea sitemap, acoperirea bannerelor și lipsa rutelor orfane. Duplicatele fizice intenționate sunt enumerate în raport și rămân vizibile pentru review.
