# Taxonomia unică de status FABER

Revizie semantică: **2026-11-04**. Definiții canonice: `config/program-status-taxonomy.json`; atribuiri per program: `config/seo-programs.json#programs[*].canonicalStatus`. Acest document este generat de `tools/generate-status-governance-docs.js` și nu este o pagină publică.

## Contractul mecanismului

Starea canonică descrie un program, apel, ediție sau sesiune la granularitatea declarată. Ea este separată de publicare/indexare: o pagină `CLOSED` sau `COMPLETED` poate rămâne indexabilă dacă are valoare evergreen, iar o pagină `UNCONFIRMED` nu capătă certitudine doar pentru că este publicată.

Reguli invariabile:

1. `acceptsApplications=true` există exclusiv pentru `OPEN`.
2. `APPROVED_SCHEME` și `FINAL_GUIDE` nu sunt sinonime cu `OPEN`.
3. `SCHEDULED` cere o fereastră oficială viitoare; data de început nu promovează automat starea la `OPEN` fără reverificarea sesiunii.
4. `OPEN` cere dovadă oficială de sesiune, interval curent și verificarea unei eventuale suspendări, închideri anticipate, prelungiri ori corrigenda.
5. După deadline, `OPEN` este interzis. Se folosește `CLOSED` când închiderea este dovedită sau `UNCONFIRMED` când nu pot fi excluse actualizări oficiale.
6. Starea unui apel punctual nu se propagă asupra unei pagini-umbrelă cu apeluri multiple.
7. O tranziție este acceptată numai cu o dovadă nouă, versionată în registrul oficial; trecerea timpului este un semnal de reverificare, nu singura dovadă.

Fluxul de evaluare este: identificarea granularității → verificarea emitentului și documentului → clasificarea tipului de dovadă → evaluarea ferestrei calendaristice → controlul corrigenda/clarificărilor → emiterea statusului și label-ului public. În caz de conflict sau lipsă, rezultatul este `UNCONFIRMED`.

## Mapare status tehnic → label public

| Status tehnic | Depunere | Label public recomandat | Definiție scurtă |
|---|---|---|---|
| `ANNOUNCED` | nu | Program anunțat — depunerea nu este deschisă | Instituția competentă a anunțat oficial intenția, programul sau viitorul apel, dar documentația operațională și fereastra de depunere nu sunt încă publicate complet. |
| `PREPARATION` | nu | În pregătire — depunerea nu este deschisă | Autoritatea a confirmat că mecanismul sau documentația este în pregătire, fără o consultare publică activă, ghid final ori sesiune deschisă dovedită. |
| `PUBLIC_CONSULTATION` | nu | În consultare publică — depunerea nu este deschisă | Autoritatea primește oficial observații asupra unui proiect de document într-o perioadă de consultare încă activă; trimiterea observațiilor nu este depunere de proiect. |
| `CONSULTATIVE_GUIDE` | nu | Ghid consultativ publicat — depunerea nu este deschisă | Există un ghid explicit consultativ sau draft; perioada de consultare poate fi activă ori închisă, însă condițiile nu sunt finale. |
| `FINAL_GUIDE` | nu | Ghid final publicat — depunerea nu este deschisă | Ghidul final a fost aprobat ori publicat oficial, dar nu există încă dovadă suficientă că o sesiune de depunere este deschisă. |
| `APPROVED_SCHEME` | nu | Schemă aprobată — depunerea nu este deschisă | Schema de ajutor, ordinul sau cadrul juridic a fost aprobat, fără ca aprobarea să constituie singură dovadă de deschidere a unei sesiuni. |
| `SCHEDULED` | nu | Apel programat — depuneri între {startDate} și {endDate} | Autoritatea a confirmat oficial o dată viitoare de început a depunerii, iar data curentă este anterioară începerii. Termenul de închidere se publică numai dacă este confirmat; simpla trecere a timpului nu promovează automat starea la OPEN. |
| `OPEN` | da | Apel deschis — depuneri până la {endDate} | Sesiunea acceptă depuneri la data curentă, conform unei dovezi oficiale aplicabile și unei ferestre confirmate neexpirate. |
| `CLOSED` | nu | Apel închis — depunerea nu este deschisă | Fereastra de depunere s-a încheiat ori sesiunea a fost închisă; evaluarea, contractarea sau implementarea pot continua. |
| `SUSPENDED` | nu | Apel suspendat — depunerea nu este disponibilă | Autoritatea a suspendat oficial și temporar sesiunea sau procedura; depunerea nu este permisă până la o reluare expresă. |
| `CANCELLED` | nu | Apel anulat — depunerea nu este deschisă | Autoritatea a anulat oficial apelul, sesiunea sau procedura identificată; o relansare ulterioară este tratată ca proces nou. |
| `COMPLETED` | nu | Apel finalizat — depunerea nu este deschisă | Autoritatea marchează procedura ori apelul ca finalizat sau există dovadă oficială că etapele relevante s-au încheiat; această stare este mai puternică decât simpla închidere a depunerii. |
| `UNCONFIRMED` | nu | Status neconfirmat — verifică sursa oficială | Dovada este insuficientă, contradictorie, expirată sau are o granularitate diferită de pagina evaluată; platforma nu afirmă un stadiu cert până la reverificare. |

Placeholder-ele `{startDate}` și `{endDate}` se înlocuiesc numai cu date absolute confirmate; formatul recomandat public este `ZZ.LL.AAAA`. Label-ul poate adăuga identificatorul apelului, dar nu poate schimba sensul stării.

## Definiții, dovezi și tranziții

### `ANNOUNCED`

**Definiție:** Instituția competentă a anunțat oficial intenția, programul sau viitorul apel, dar documentația operațională și fereastra de depunere nu sunt încă publicate complet.

**Dovadă minimă necesară:**

- comunicat, program de lucru sau anunț publicat de autoritatea competentă
- identificarea fără echivoc a programului ori a apelului anunțat

**Depunere posibilă:** Nu.

**Label public recomandat:** „Program anunțat — depunerea nu este deschisă”

**Wording public interzis:** „apel deschis”; „finanțare disponibilă acum”; „poți depune”; „deadline confirmat”.

**Exemple de tranziții valide:** `ANNOUNCED → PREPARATION`, `ANNOUNCED → PUBLIC_CONSULTATION`, `ANNOUNCED → CONSULTATIVE_GUIDE`, `ANNOUNCED → CANCELLED`, `ANNOUNCED → UNCONFIRMED`. Fiecare cere dovada specifică stării-destinație.

### `PREPARATION`

**Definiție:** Autoritatea a confirmat că mecanismul sau documentația este în pregătire, fără o consultare publică activă, ghid final ori sesiune deschisă dovedită.

**Dovadă minimă necesară:**

- calendar, program de lucru sau comunicare oficială care indică pregătirea
- absența unei dovezi mai noi pentru consultare, programare sau deschidere

**Depunere posibilă:** Nu.

**Label public recomandat:** „În pregătire — depunerea nu este deschisă”

**Wording public interzis:** „apel deschis”; „ghid final”; „schema garantează finanțarea”; „data lansării este certă”.

**Exemple de tranziții valide:** `PREPARATION → PUBLIC_CONSULTATION`, `PREPARATION → CONSULTATIVE_GUIDE`, `PREPARATION → FINAL_GUIDE`, `PREPARATION → CANCELLED`, `PREPARATION → UNCONFIRMED`. Fiecare cere dovada specifică stării-destinație.

### `PUBLIC_CONSULTATION`

**Definiție:** Autoritatea primește oficial observații asupra unui proiect de document într-o perioadă de consultare încă activă; trimiterea observațiilor nu este depunere de proiect.

**Dovadă minimă necesară:**

- pagină oficială de consultare publică
- document supus consultării și interval de consultare care include data curentă

**Depunere posibilă:** Nu.

**Label public recomandat:** „În consultare publică — depunerea nu este deschisă”

**Wording public interzis:** „apel deschis”; „depuneri deschise”; „condiții finale”; „ghid aprobat”.

**Exemple de tranziții valide:** `PUBLIC_CONSULTATION → CONSULTATIVE_GUIDE`, `PUBLIC_CONSULTATION → FINAL_GUIDE`, `PUBLIC_CONSULTATION → PREPARATION`, `PUBLIC_CONSULTATION → CANCELLED`, `PUBLIC_CONSULTATION → UNCONFIRMED`. Fiecare cere dovada specifică stării-destinație.

### `CONSULTATIVE_GUIDE`

**Definiție:** Există un ghid explicit consultativ sau draft; perioada de consultare poate fi activă ori închisă, însă condițiile nu sunt finale.

**Dovadă minimă necesară:**

- ghid oficial marcat consultativ, draft sau publicat pentru observații
- versiunea și data documentului

**Depunere posibilă:** Nu.

**Label public recomandat:** „Ghid consultativ publicat — depunerea nu este deschisă”

**Wording public interzis:** „ghid final”; „condiții definitive”; „apel deschis”; „eligibilitate garantată”.

**Exemple de tranziții valide:** `CONSULTATIVE_GUIDE → PUBLIC_CONSULTATION`, `CONSULTATIVE_GUIDE → FINAL_GUIDE`, `CONSULTATIVE_GUIDE → PREPARATION`, `CONSULTATIVE_GUIDE → CANCELLED`, `CONSULTATIVE_GUIDE → UNCONFIRMED`. Fiecare cere dovada specifică stării-destinație.

### `FINAL_GUIDE`

**Definiție:** Ghidul final a fost aprobat ori publicat oficial, dar nu există încă dovadă suficientă că o sesiune de depunere este deschisă.

**Dovadă minimă necesară:**

- ghid final oficial și actul de aprobare, dacă există
- versiunea și data aplicabile
- verificare separată a lipsei unei sesiuni deschise

**Depunere posibilă:** Nu.

**Label public recomandat:** „Ghid final publicat — depunerea nu este deschisă”

**Wording public interzis:** „apel deschis”; „poți depune acum”; „schema este deschisă”; „depuneri active”.

**Exemple de tranziții valide:** `FINAL_GUIDE → APPROVED_SCHEME`, `FINAL_GUIDE → SCHEDULED`, `FINAL_GUIDE → OPEN`, `FINAL_GUIDE → SUSPENDED`, `FINAL_GUIDE → CANCELLED`, `FINAL_GUIDE → UNCONFIRMED`. Fiecare cere dovada specifică stării-destinație.

### `APPROVED_SCHEME`

**Definiție:** Schema de ajutor, ordinul sau cadrul juridic a fost aprobat, fără ca aprobarea să constituie singură dovadă de deschidere a unei sesiuni.

**Dovadă minimă necesară:**

- act normativ, ordin sau schemă publicată de emitent ori în Portalul Legislativ/Monitorul Oficial
- numărul, data și versiunea actului aplicabil
- verificare separată a lipsei unei sesiuni deschise

**Depunere posibilă:** Nu.

**Label public recomandat:** „Schemă aprobată — depunerea nu este deschisă”

**Wording public interzis:** „apel deschis”; „poți aplica acum”; „depuneri active”; „aprobarea schemei deschide automat apelul”.

**Exemple de tranziții valide:** `APPROVED_SCHEME → PUBLIC_CONSULTATION`, `APPROVED_SCHEME → FINAL_GUIDE`, `APPROVED_SCHEME → SCHEDULED`, `APPROVED_SCHEME → OPEN`, `APPROVED_SCHEME → SUSPENDED`, `APPROVED_SCHEME → CANCELLED`, `APPROVED_SCHEME → UNCONFIRMED`. Fiecare cere dovada specifică stării-destinație.

### `SCHEDULED`

**Definiție:** Autoritatea a confirmat oficial o dată viitoare de început a depunerii, iar data curentă este anterioară începerii. Termenul de închidere se publică numai dacă este confirmat; simpla trecere a timpului nu promovează automat starea la OPEN.

**Dovadă minimă necesară:**

- anunț oficial de sesiune sau pagină oficială echivalentă
- dată de început viitoare confirmată; sfârșitul se păstrează null și se explică public când nu este confirmat în sursele verificate
- identificarea apelului și a autorității

**Depunere posibilă:** Nu.

**Label public recomandat:** „Apel programat — depuneri între {startDate} și {endDate}”

**Wording public interzis:** „apel deschis”; „depuneri active”; „poți depune acum”; „calendar estimativ”.

**Exemple de tranziții valide:** `SCHEDULED → OPEN`, `SCHEDULED → SUSPENDED`, `SCHEDULED → CANCELLED`, `SCHEDULED → FINAL_GUIDE`, `SCHEDULED → UNCONFIRMED`. Fiecare cere dovada specifică stării-destinație.

### `OPEN`

**Definiție:** Sesiunea acceptă depuneri la data curentă, conform unei dovezi oficiale aplicabile și unei ferestre confirmate neexpirate.

**Dovadă minimă necesară:**

- anunț oficial de lansare, platformă oficială de depunere sau pagină oficială care confirmă sesiunea
- data curentă inclusă între începutul și sfârșitul oficial
- verificarea corrigenda, prelungirilor, suspendărilor și închiderilor anticipate

**Depunere posibilă:** Da, numai în fereastra oficială curentă.

**Label public recomandat:** „Apel deschis — depuneri până la {endDate}”

**Wording public interzis:** „termen nelimitat”; „finanțare garantată”; „prelungit fără corrigendă sau comunicat oficial”.

**Exemple de tranziții valide:** `OPEN → CLOSED`, `OPEN → SUSPENDED`, `OPEN → CANCELLED`, `OPEN → UNCONFIRMED`. Fiecare cere dovada specifică stării-destinație.

### `CLOSED`

**Definiție:** Fereastra de depunere s-a încheiat ori sesiunea a fost închisă; evaluarea, contractarea sau implementarea pot continua.

**Dovadă minimă necesară:**

- termen oficial depășit fără prelungire sau comunicare oficială de închidere
- verificarea eventualelor redeschideri și prelungiri

**Depunere posibilă:** Nu.

**Label public recomandat:** „Apel închis — depunerea nu este deschisă”

**Wording public interzis:** „apel deschis”; „poți depune”; „program finalizat”; „proiecte aprobate”.

**Exemple de tranziții valide:** `CLOSED → OPEN`, `CLOSED → COMPLETED`, `CLOSED → CANCELLED`, `CLOSED → UNCONFIRMED`. Fiecare cere dovada specifică stării-destinație.

### `SUSPENDED`

**Definiție:** Autoritatea a suspendat oficial și temporar sesiunea sau procedura; depunerea nu este permisă până la o reluare expresă.

**Dovadă minimă necesară:**

- comunicat, decizie sau mesaj al platformei oficiale care declară suspendarea
- data efectului și sfera suspendării

**Depunere posibilă:** Nu.

**Label public recomandat:** „Apel suspendat — depunerea nu este disponibilă”

**Wording public interzis:** „apel deschis”; „pauză tehnică neconfirmată”; „se va relua la {date} fără dovadă oficială”; „poți depune”.

**Exemple de tranziții valide:** `SUSPENDED → OPEN`, `SUSPENDED → CLOSED`, `SUSPENDED → CANCELLED`, `SUSPENDED → UNCONFIRMED`. Fiecare cere dovada specifică stării-destinație.

### `CANCELLED`

**Definiție:** Autoritatea a anulat oficial apelul, sesiunea sau procedura identificată; o relansare ulterioară este tratată ca proces nou.

**Dovadă minimă necesară:**

- act, decizie sau comunicat oficial de anulare
- identificarea exactă a apelului afectat și data anulării

**Depunere posibilă:** Nu.

**Label public recomandat:** „Apel anulat — depunerea nu este deschisă”

**Wording public interzis:** „apel închis”; „apel deschis”; „suspendat temporar”; „relansare sigură”.

**Exemple de tranziții valide:** `CANCELLED → ANNOUNCED`, `CANCELLED → PREPARATION`, `CANCELLED → UNCONFIRMED`. Fiecare cere dovada specifică stării-destinație.

### `COMPLETED`

**Definiție:** Autoritatea marchează procedura ori apelul ca finalizat sau există dovadă oficială că etapele relevante s-au încheiat; această stare este mai puternică decât simpla închidere a depunerii.

**Dovadă minimă necesară:**

- status oficial FINALIZAT/COMPLETED sau document oficial de finalizare
- identificarea exactă a apelului ori ediției finalizate

**Depunere posibilă:** Nu.

**Label public recomandat:** „Apel finalizat — depunerea nu este deschisă”

**Wording public interzis:** „apel deschis”; „poți depune”; „program desființat”; „o nouă ediție este sigură”.

**Exemple de tranziții valide:** `COMPLETED → ANNOUNCED`, `COMPLETED → PREPARATION`, `COMPLETED → SCHEDULED`, `COMPLETED → UNCONFIRMED`. Fiecare cere dovada specifică stării-destinație.

### `UNCONFIRMED`

**Definiție:** Dovada este insuficientă, contradictorie, expirată sau are o granularitate diferită de pagina evaluată; platforma nu afirmă un stadiu cert până la reverificare.

**Dovadă minimă necesară:**

- consemnarea surselor verificate și a informației lipsă ori contradictorii
- o nouă verificare în sursa primară înainte de atribuirea oricărei stări certe

**Depunere posibilă:** Nu.

**Label public recomandat:** „Status neconfirmat — verifică sursa oficială”

**Wording public interzis:** „apel deschis”; „apel închis cu certitudine”; „deadline confirmat”; „eligibilitate confirmată”.

**Exemple de tranziții valide:** `UNCONFIRMED → ANNOUNCED`, `UNCONFIRMED → PREPARATION`, `UNCONFIRMED → PUBLIC_CONSULTATION`, `UNCONFIRMED → CONSULTATIVE_GUIDE`, `UNCONFIRMED → FINAL_GUIDE`, `UNCONFIRMED → APPROVED_SCHEME`, `UNCONFIRMED → SCHEDULED`, `UNCONFIRMED → OPEN`, `UNCONFIRMED → CLOSED`, `UNCONFIRMED → SUSPENDED`, `UNCONFIRMED → CANCELLED`, `UNCONFIRMED → COMPLETED`. Fiecare cere dovada specifică stării-destinație.

## Compatibilitatea cu taxonomia legacy

Valorile de mai jos sunt citite încă de suprafețele publice existente. Ele nu sunt stări canonice și nu au mapare optimistă implicită. Normalizarea folosește atribuirea explicită din fiecare înregistrare de program până la migrarea controlată a consumatorilor.

| Status legacy | Stări canonice posibile | Regulă de normalizare |
|---|---|---|
| `calendar_estimativ` | `ANNOUNCED`, `PREPARATION`, `SCHEDULED`, `UNCONFIRMED` | Nu are mapare implicită la OPEN; se decide după granularitatea paginii și dovada oficială. |
| `consultare_publica` | `PUBLIC_CONSULTATION`, `CONSULTATIVE_GUIDE`, `UNCONFIRMED` | PUBLIC_CONSULTATION numai cât intervalul de consultare este activ; după închidere, un draft rămas public este CONSULTATIVE_GUIDE. |
| `ghid_aprobat_nedeschis` | `FINAL_GUIDE`, `APPROVED_SCHEME`, `SCHEDULED`, `UNCONFIRMED` | Tipul documentului și existența unei ferestre viitoare confirmate decid starea; nu se promovează la OPEN. |
| `apel_deschis` | `OPEN`, `UNCONFIRMED` | OPEN numai cu dovadă oficială de sesiune și fereastră curentă; o dovadă expirată sau contradictorie devine UNCONFIRMED. |
| `apel_inchis` | `CLOSED`, `COMPLETED`, `CANCELLED`, `UNCONFIRMED` | CLOSED descrie doar depunerea încheiată; COMPLETED și CANCELLED cer dovezi oficiale distincte. |
| `arhivat` | `CLOSED`, `COMPLETED`, `CANCELLED`, `UNCONFIRMED` | Arhivarea este o decizie editorială/indexare, nu un stadiu factual; pagina se clasifică după ultima dovadă oficială. |

## Maparea snapshot-ului curent

Maparea de mai jos folosește snapshot-ul factual de bază verificat în registry la **2026-08-23**. Înregistrările pot avea o reverificare ulterioară, indicată individual prin `verifiedAt`.

| Stable program ID | Status legacy | Status canonic | Label public recomandat | Scope | Motiv |
|---|---|---|---|---|---|
| `program-regional-nord-est` | `calendar_estimativ` | `UNCONFIRMED` | Status neconfirmat — verifică sursa oficială | umbrella_program | Apelurile au stări și calendare distincte; pagina agregată nu poate moșteni o singură stare de apel. |
| `fonduri-regionale` | `calendar_estimativ` | `UNCONFIRMED` | Status neconfirmat — verifică sursa oficială | umbrella_program | Catalogul agregă programe și apeluri cu stări diferite. |
| `dr12-afir` | `apel_inchis` | `CLOSED` | Apel închis — depunerea nu este deschisă | program_call | AFIR afișează fonduri epuizate la ambele componente. Alte sectoare s-a închis la 11 noiembrie, iar Sector zootehnic la 24 noiembrie 2026. |
| `dr14-afir` | `apel_inchis` | `CLOSED` | Apel închis — depunerea nu este deschisă | session | Termenul prelungit pentru zootehnie, legumicultură și alte sectoare a fost 16 noiembrie 2026, ora 16:00. Componenta Achiziții simple s-a închis la 6 octombrie prin epuizarea fondurilor. |
| `dr18-afir` | `apel_inchis` | `CLOSED` | Apel închis — depunerea nu este deschisă | session | Sesiunea DR-18 a avut termenul prelungit până la 16 noiembrie 2026, ora 16:00. |
| `start-up-nation` | `apel_inchis` | `CLOSED` | Apel închis — depunerea nu este deschisă | edition_2024_legal_entities_first_session | Prima sesiune pentru persoane juridice s-a închis la 29 mai 2026. MEDAT a prelungit a doua înscriere la cursuri până la 30 decembrie 2026, ora 20:00. |
| `femeia-antreprenor` | `apel_inchis` | `CLOSED` | Apel închis — depunerea nu este deschisă | edition | Depunerea ediției 2024 este închisă, iar ordinea finală la evaluare nu dovedește finalizarea întregii proceduri. |
| `digitalizare-imm` | `apel_inchis` | `CLOSED` | Apel închis — depunerea nu este deschisă | program_call | Ordinul MIPE nr. 964/23.06.2026 a mutat data maximă de implementare și de depunere a ultimei cereri de transfer la 31 iulie 2026, în condițiile ghidului. Apelul pentru cereri noi s-a încheiat. |
| `modernizare-microintreprinderi-ne-2` | `apel_inchis` | `CLOSED` | Apel închis — depunerea nu este deschisă | program_call | Pagina oficială ADR Nord-Est marchează explicit apelul 2 ca închis (28.09–28.10.2026). |
| `fondul-modernizare-autoconsum` | `apel_inchis` | `COMPLETED` | Apel finalizat — depunerea nu este deschisă | program_call | MySMIS marchează apelurile înregistrate drept FINALIZAT. |
| `fondul-modernizare-regenerabile` | `apel_inchis` | `COMPLETED` | Apel finalizat — depunerea nu este deschisă | program_call | MySMIS marchează apelurile înregistrate drept FINALIZAT. |
| `afir-energie-autoconsum` | `apel_inchis` | `CLOSED` | Apel închis — depunerea nu este deschisă | session | Depunerea sesiunii 03/2026 s-a încheiat la 14.08.2026. AFIR a publicat la 03.11.2026 raportul final de selecție pentru solar peste 1 MW; contractarea proiectelor selectate urmează procedura AFIR și notificarea fiecărui solicitant. |
| `autoconsum-institutii-publice` | `apel_inchis` | `CLOSED` | Apel închis — depunerea nu este deschisă | program_call | Termenul anunțat de AFIR pentru depunere a fost 20 noiembrie 2026, ora 23:59. |
| `fondul-modernizare-pc1-stocare-entitati-publice` | `apel_inchis` | `CLOSED` | Apel închis — depunerea nu este deschisă | program_call | Termenul anunțat de AFIR pentru depunere a fost 20 noiembrie 2026, ora 23:59. |
| `pro-infra` | `ghid_aprobat_nedeschis` | `APPROVED_SCHEME` | Schemă aprobată — depunerea nu este deschisă | scheme | Schema consolidată include modificarea din februarie privind bugetul. Depunerile vor avea un calendar aprobat pentru fiecare procedură. |
| `apeluri-gal` | `calendar_estimativ` | `UNCONFIRMED` | Status neconfirmat — verifică sursa oficială | umbrella_program | Fiecare GAL are propriul apel și termen; starea agregată nu poate fi prezentată drept OPEN. |
| `gal-afir-leader` | `calendar_estimativ` | `UNCONFIRMED` | Status neconfirmat — verifică sursa oficială | umbrella_program | Fiecare GAL are propriul apel și termen; starea agregată nu poate fi prezentată drept OPEN. |
| `e-move-ro` | `apel_deschis` | `OPEN` | Apel deschis — depuneri până la 15.01.2027 | call_submeasure_3 | Exportul MySMIS din 3 decembrie 2026 afișează DESCHIS pentru e-MOVE RO, Submăsura 3. Calendarul autorității stabilește termenul de depunere. |
| `pocidif-21` | `apel_inchis` | `CLOSED` | Apel închis — depunerea nu este deschisă | session | Pagina MIPE afișează stadiul Închis și data de închidere 30.10.2026; include Ordinul nr. 1500/29.09.2026. |
| `pnrr` | `calendar_estimativ` | `UNCONFIRMED` | Status neconfirmat — verifică sursa oficială | umbrella_program | Componentele și apelurile PNRR au stări distincte; implementarea programului nu înseamnă depunere deschisă. |
| `diaspora-investeste-acasa` | `ghid_aprobat_nedeschis` | `APPROVED_SCHEME` | Schemă aprobată — depunerea nu este deschisă | program | Program aprobat, în curs de operaționalizare la BID; lista băncilor partenere urmează să fie publicată. |
| `e-drive` | `consultare_publica` | `CONSULTATIVE_GUIDE` | Ghid consultativ publicat — depunerea nu este deschisă | scheme | Consultarea s-a încheiat la 18 noiembrie 2026. La verificarea din 25 noiembrie, MTI nu publicase ghidurile finale sau calendarul de depunere pentru Măsurile 1 și 2. |
| `e-mobility-ro` | `apel_inchis` | `CLOSED` | Apel închis — depunerea nu este deschisă | call_submeasure_1 | MySMIS 2021 a marcat apelul Submăsurii 1 drept finalizat. Termenul de depunere a fost 27 noiembrie 2026, ora 23:59. |
| `fondul-modernizare-pc1-stocare` | `apel_inchis` | `CLOSED` | Apel închis — depunerea nu este deschisă | program_call | Termenul prelungit pentru depunere în MySMIS 2021 a fost 15 noiembrie 2026, ora 23:59, potrivit anunțului Ministerului Energiei din 22 octombrie. |
| `programul-tranzitie-justa` | `calendar_estimativ` | `UNCONFIRMED` | Status neconfirmat — verifică sursa oficială | umbrella_program | Apelurile din program au stări distincte în MySMIS. |
| `fondul-de-modernizare` | `calendar_estimativ` | `UNCONFIRMED` | Status neconfirmat — verifică sursa oficială | umbrella_program | Apelurile Fondului pentru Modernizare au stări distincte în MySMIS. |
| `digitalizare-imm-regiunea-centru-apel-2` | `ghid_aprobat_nedeschis` | `SCHEDULED` | Apel programat — depuneri între 02.12.2026 și 02.02.2027 | program_call | Intervalul anunțat de ADR Centru a început la 2 decembrie, ora 12.00. La ora 15.44, exportul public MySMIS nu identifica separat al doilea apel. Verificarea transmiterii se face în cont după codul PRC/1059. |
| `sme-eco-tech` | `apel_deschis` | `OPEN` | Apel deschis — depuneri până la 30.12.2026 | program_call | Ministerul Economiei a prelungit înscrierile până la 30 decembrie 2026, ora 20:00, în limita bugetului. |

## Păstrarea paginilor închise/finalizate

`CLOSED`, `CANCELLED` și `COMPLETED` nu produc automat `noindex`, redirect sau ștergere. Decizia SEO rămâne separată și se bazează pe valoarea evergreen, unicitatea conținutului, intenția de căutare și existența unei destinații canonice mai bune. Pagina păstrată trebuie să arate clar că depunerea nu este deschisă și să indice sursa oficială verificată.

## Limita Task 02

Contractul canonic și rolurile surselor sunt păstrate în înregistrarea unică a programului. HTML-ul, bannerele și celelalte suprafețe continuă să consume temporar codul operațional legacy `status`, dar nu îi mai păstrează atribuirea într-un config concurent.
