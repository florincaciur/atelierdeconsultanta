"use strict";

// Decorative, symbolic illustrations. Program facts stay in the public registry.
const sun = '<g class="pv-sun"><circle cx="334" cy="54" r="18"/><path d="M334 24v-8m0 76v-8m30-30h8m-76 0h8m9-21-6-6m48 48-6-6m0-42 6-6m-48 48 6-6"/></g>';
const plant = '<path class="pv-grow" d="M103 203v-52m0 27c-28 0-37-17-30-29 25 1 30 15 30 29Zm0-9c1-26 15-37 32-28-1 22-17 28-32 28Z"/>';
const house = '<g class="pv-building"><path d="m139 135 69-57 71 57v77H139Z"/><path class="pv-accent" d="m128 136 80-67 82 67-10 12-72-59-69 59Z"/><path class="pv-glass" d="M156 146h28v30h-28Zm71 0h30v30h-30Z"/><path d="M194 175h28v37h-28"/></g>';
const battery = (x, y) => `<g transform="translate(${x} ${y})"><path class="pv-building" d="m0 12 21-9 41 14v99l-21 9L0 111Z"/><path d="m0 12 41 15 21-10M41 27v98"/><path class="pv-charge" d="m12 38 17 6v13l-17-6Zm0 23 17 6v13l-17-6Zm0 23 17 6v13l-17-6Z"/><path d="m43 2 11 4v12l-11-4Z"/></g>`;
const panels = '<g class="pv-panels"><path d="m100 127 127-33 75 64-127 33Z"/><path d="m142 116 75 63m-32-75 75 64m-139-20 128-33m-107 51 129-33M148 184v31m110-50v38"/><path class="pv-glint" d="m162 113 13-3 75 64-13 3Z"/></g>';
const wheels = (x1, x2, y=202) => `<g class="pv-wheels"><circle cx="${x1}" cy="${y}" r="18"/><circle cx="${x2}" cy="${y}" r="18"/><circle cx="${x1}" cy="${y}" r="7"/><circle cx="${x2}" cy="${y}" r="7"/></g>`;
const scenes = {
  "dr26-afir-irigatii": sun +
    '<path class="pv-field-bed" d="m52 203 136-46 182 34-141 51Z"/><path class="pv-crops" d="m94 207 115-41m-74 51 115-43m-70 51 114-43m-67 51 107-44"/>' +
    '<path class="pv-building" d="M75 186V85h10v101zm0-101 127-30 135 30v10H75zm225 12-17 99h10l13-63 15 63h10l-23-99Z"/><path d="m97 82 48 10 54-34 46 34 58-13M134 95v20m94-20v20"/>' +
    '<g class="pv-wheels"><circle cx="287" cy="197" r="13"/><circle cx="327" cy="197" r="13"/><circle cx="287" cy="197" r="4"/><circle cx="327" cy="197" r="4"/></g>' +
    '<path class="pv-flow" style="stroke:#95e6ff" d="M87 176Q98 95 134 115q35-19 47 61m0 0q14-80 47-61 36-19 49 61m-143-61v76m94-76v76"/><path class="pv-accent" d="M124 111h20v7h-20zm94 0h20v7h-20Z"/>',
  "instrumente-financiare-imm":
    '<path class="pv-building" d="M68 196h178v18H68zm14-86h149v86H82z"/><path class="pv-glass" d="M64 109l91-53 93 53Zm33 12h14v63H97zm53 0h14v63h-14zm53 0h14v63h-14z"/><circle class="pv-charge" cx="156" cy="87" r="10"/>' +
    '<g class="pv-float"><rect class="pv-building" x="238" y="46" width="102" height="128" rx="9"/><path d="M258 73h56m-56 18h37m-37 18h49"/><path class="pv-flow" d="m268 133 12 13 32-32"/></g>' +
    '<g class="pv-accent"><circle cx="289" cy="188" r="39"/><path style="stroke:#fff;fill:none" d="M300 167c-32-14-36 56 1 43m-36-26h31m-31 10h27"/></g>',
  "pap-2-2-1-procesare-peste":
    '<path class="pv-building" d="M79 195v23h16v-23m232 0v23h16v-23"/><rect class="pv-building" x="55" y="157" width="315" height="40" rx="20"/><path class="pv-flow" d="M84 178h258"/><circle class="pv-accent" cx="76" cy="177" r="10"/><circle class="pv-accent" cx="349" cy="177" r="10"/>' +
    '<g class="pv-drive"><path class="pv-glass" d="M124 109q85-87 181 0-96 87-181 0L71 146l12-37-12-37Z"/><path class="pv-building" d="M161 81l25-33 42 17m-46 47 35 6-37 20Z"/><circle cx="269" cy="103" r="5" style="fill:#123454"/><path d="M252 80q-29 28-1 59" style="stroke:#244a6b;fill:none"/></g>' +
    '<path class="pv-pulse" d="M335 45v72m-31-54 62 36m-62 0 62-36m-47 4 16 15 16-15m-32 31 16-15 16 15"/>',
  "hg-486-2026-industria-prelucratoare":
    '<path class="pv-building" d="M78 142 89 48h29l8 66 64-35v46l75-46v46l75-46v132H78Z"/><path class="pv-accent" d="M88 55h31v13H87Z"/><path class="pv-glass" d="M98 146h31v23H98zm48 0h31v23h-31zm141 0h31v23h-31z"/>' +
    '<g class="pv-rise"><path class="pv-accent" d="M208 119h27l3 15 12 5 13-9 19 19-9 13 5 12 15 3v26l-15 3-5 12 9 13-19 19-13-9-12 5-3 15h-27l-3-15-12-5-13 9-19-19 9-13-5-12-15-3v-26l15-3 5-12-9-13 19-19 13 9 12-5Z" transform="translate(48 34) scale(.8)"/><circle class="pv-building" cx="225" cy="186" r="25"/><circle class="pv-glass" cx="225" cy="186" r="11"/></g><path class="pv-flow" d="M85 199h66m140 0h45"/>',
  "sme-eco-tech": '<g class="pv-rise"><rect class="pv-building" x="85" y="112" width="145" height="94" rx="12"/><rect class="pv-glass" x="101" y="126" width="113" height="53" rx="5"/><path class="pv-charge" d="m116 163 22-16 19 7 37-19v29Z"/><path class="pv-accent" d="M139 206h39v13h31v9H108v-9h31Z"/></g><g class="pv-grow"><path class="pv-building" d="M261 207h63l-12 25h-39Z"/><path class="pv-accent" d="M292 207v-85c-1-25 19-42 50-47 1 34-18 52-50 53-18-4-37-11-46-39 24-3 46 8 46 32Z"/></g><path class="pv-flow" d="M231 177h43m-28-37h27"/><circle class="pv-pulse pv-charge" cx="255" cy="164" r="8"/>',
  "autoconsum-institutii-publice": sun + '<g transform="translate(-22 12) scale(.72)">' + panels + '</g><g class="pv-building"><path d="M246 114h98v99h-98Zm-9 0 57-38 59 38Z"/><path class="pv-glass" d="M260 131h15v27h-15Zm31 0h15v27h-15Zm30 0h12v27h-12Z"/><path d="M281 177h29v36"/></g><g transform="translate(160 132) scale(.65)">' + battery(0,0) + '</g><path class="pv-flow" d="M131 184v44h163v-12"/>',
  "fondul-modernizare-pc1-stocare-entitati-publice": '<g class="pv-building"><path d="M73 107h118v102H73Zm-10 0 69-42 70 42Z"/><path class="pv-glass" d="M89 125h19v32H89Zm37 0h19v32h-19Zm38 0h14v32h-14Z"/><path d="M121 178h27v31"/></g>' + battery(230,88) + battery(299,105) + '<g class="pv-pulse"><rect class="pv-glass" x="183" y="154" width="33" height="41" rx="5"/><path d="M191 168h17m-12 14h7"/></g><path class="pv-flow" d="M138 219h61v-24m17-19h14m34 43h70"/>',
  "pro-infra": '<g class="pv-rise"><path class="pv-building" d="M88 146h71v-34h146v96H88Z"/><path class="pv-accent" d="m88 146 71-38v38l73-38v38l73-38v38Z"/><path class="pv-glass" d="M104 163h34v27h-34Zm73 0h33v27h-33Zm73 0h32v27h-32Z"/></g><path class="pv-flow" d="M65 234h284M86 250h246"/><g class="pv-crane"><path d="M322 207V64H178m140 0-46-30h-94v30m36-30 42 30m24-20 35 20M193 64v42"/><path class="pv-accent" d="m182 111 12-7 13 7v18h-25Z"/></g>',
  "pocidif-21": '<g class="pv-rise"><path class="pv-building" d="M81 85h73v134H81Zm201 0h73v134h-73Z"/><path class="pv-glass" d="M94 102h46v17H94Zm0 36h46v17H94Zm201-36h46v17h-46Zm0 36h46v17h-46Z"/></g><g class="pv-float"><path class="pv-accent" d="m179 131 39-24 39 24v49l-39 23-39-23Z"/><path d="m179 131 39 24 39-24m-39 24v48"/></g><path class="pv-flow" d="M154 156h25m78 0h25M218 108V69h86m-86 134v31H112"/><circle class="pv-pulse pv-charge" cx="218" cy="60" r="9"/>',
  "digitalizare-imm": '<g class="pv-rise"><path class="pv-building" d="M97 91h230v121H97Z"/><path class="pv-glass" d="M114 109h59v39h-59Zm76 0h117v16H190Zm0 32h117v16H190Zm-76 24h89v27h-89Z"/><path class="pv-accent" d="M82 212h260v16H82Z"/></g><g class="pv-float"><path class="pv-building" d="M281 154h55v83h-55Z"/><path class="pv-glass" d="M291 166h35v45h-35Z"/><circle class="pv-charge" cx="309" cy="223" r="4"/></g><path class="pv-flow" d="M166 71h98m-84-13h67"/>',
  "modernizare-microintreprinderi-ne-2": '<g class="pv-rise"><path class="pv-building" d="m131 108 111-30 71 37v95l-113 31-69-35Z"/><path d="m131 108 69 34 113-27M200 142v99"/><path class="pv-glass" d="m146 133 36 17v23l-36-17Zm71 15 30-8v25l-30 8Zm45-12 32-9v25l-32 9Z"/><path class="pv-accent" d="m130 108 111-30 71 37-111 28Z"/></g><g class="pv-crane"><path d="M104 196V49h156M94 49h174l-35-20H104Zm13-20 50 20m-8-20 47 20m-5-20 41 20M253 49v42"/><path class="pv-accent" d="m241 94 12-6 14 7v15l-13 6-13-7Z"/></g>',
  "dr12-afir": house + plant + '<g class="pv-sprout"><path d="M315 207v-70m0 28c-31 2-43-18-34-33 25 1 34 17 34 33Zm0-10c0-27 21-41 39-28-7 23-22 28-39 28Z"/></g><path class="pv-field" d="m85 224 230-9m-202 19 182-9"/>',
  "dr14-afir": '<g class="pv-field"><path class="pv-field-bed" d="m64 215 140-47 151 47-143 44Z"/><path class="pv-furrows" d="m94 217 111-38m-72 52 104-40m-65 54 97-41m-149 0 143 31m-114-45 142 31"/></g><g class="pv-grow pv-crops"><path d="M92 211v-34m0 13-12-12m12 23 14-14M326 211v-39m0 14-13-13m13 25 15-15"/></g><g class="pv-drive pv-tractor"><path class="pv-accent" d="M119 181v-40h91l18 40h83v24H119Z"/><path class="pv-building" d="M210 141V93h57l25 48Z"/><path class="pv-glass" d="M223 105h34l19 34h-53Z"/><path d="M210 112h-13V80m84 73h34v20m-190 10h181"/><g class="pv-wheels"><circle cx="169" cy="204" r="29"/><circle cx="289" cy="204" r="19"/><circle cx="169" cy="204" r="10"/><circle cx="289" cy="204" r="7"/></g></g><path class="pv-flow" d="M73 235h284"/>',
  "dr18-afir": '<g class="pv-greenhouse"><path d="M106 205v-89l103-52 105 52v89Zm0-89h208M209 64v141m-54-116v116m108-116v116M107 157h206"/><path class="pv-glass" d="m113 116 42-23v108h-42Zm100-44 45 22v107h-45Z"/></g><g class="pv-grow"><path d="M178 210v-49m63 49v-33"/><g class="pv-accent"><path d="M178 162c-30-4-20-34-1-16 10-25 36-5 11 11 27 9 3 33-10 5Zm63 17c-23-4-18-28-2-16 14-21 30 0 12 7 19 15-3 30-10 9Z"/></g></g>',
  "afir-energie-autoconsum": sun + '<path class="pv-building" d="m261 116 51-37 42 26v70h-76v-46Z"/>' + panels + '<path class="pv-flow" d="M199 195v30h129v-43"/>',
  "e-move-ro": '<g class="pv-drive"><path class="pv-building" d="M80 116h173v83H80Z"/><path class="pv-accent" d="M253 141h49l32 31v27h-81Z"/><path class="pv-glass" d="M269 151h27l20 22h-47Z"/><path class="pv-bolt" d="m178 130-25 33h21l-13 22 39-38h-24Z"/>' + wheels(129, 295) + '</g><path class="pv-flow" d="M59 230h296"/>',
  "diaspora-investeste-acasa": house + '<g class="pv-orbit"><path class="pv-flow" d="M78 156C19 11 336 5 351 125"/><path class="pv-accent" d="m335 95 29 9-17 25-2-18-10-16Z"/></g><circle class="pv-pulse" cx="105" cy="74" r="9"/>' + plant,
  "e-drive": '<g class="pv-drive"><path class="pv-accent" d="M79 198V108q0-16 16-16h218q22 0 22 22v84Z"/><path class="pv-glass" d="M96 110h35v42H96Zm48 0h35v42h-35Zm48 0h35v42h-35Zm49 0h35v42h-35Zm48 0h27v77h-27Z"/><path d="M81 171h191"/>' + wheels(136, 277) + '</g><path class="pv-flow" d="M58 230h301"/>',
  "e-mobility-ro": '<g class="pv-station"><rect class="pv-building" x="90" y="76" width="56" height="137" rx="10"/><path class="pv-glass" d="M103 89h30v35h-30Z"/><path class="pv-flow" d="M145 130h18q12 0 12 15v33q0 12 13 12h16"/><path class="pv-bolt" d="m119 143-13 24h13l-6 17 19-29h-13Z"/></g><g class="pv-drive"><path class="pv-accent" d="m191 168 24-36h61l30 36 29 10v25H183v-25Z"/><path class="pv-glass" d="m208 164 14-22h48l20 22Z"/>' + wheels(220, 303, 205) + '</g>',
  "fondul-modernizare-pc1-stocare": battery(105, 99) + battery(181, 78) + battery(257, 99) + '<path class="pv-flow" d="M143 229h152m-76-7v-20"/><g class="pv-float"><path class="pv-bolt" d="m221 16-33 40h24l-10 26 35-41h-24Z"/></g>'
};

const familyScenes = {
  agriculture: house + plant + '<path class="pv-field" d="m74 226 272-12m-239 28 205-12"/>',
  digital: '<g class="pv-rise"><path class="pv-building" d="M105 92h210v119H105Z"/><path class="pv-glass" d="M126 115h63v43h-63Zm84 0h84v22h-84Zm0 38h84v37h-84Z"/><path class="pv-accent" d="M91 211h238v19H91Z"/></g><g class="pv-orbit"><circle cx="102" cy="74" r="10"/><circle cx="329" cy="72" r="8"/><path class="pv-flow" d="M112 74h207M102 84v34m227-38v38"/></g>',
  energy: sun + panels + '<path class="pv-flow" d="M149 211v24h129v-47"/>',
  mobility: scenes["e-mobility-ro"],
  regional: scenes["modernizare-microintreprinderi-ne-2"],
  entrepreneur: house + '<g class="pv-rise"><path class="pv-accent" d="M107 125h83l-8-35h-67Z"/><path class="pv-building" d="M113 125h72v76h-72Z"/><path class="pv-glass" d="M130 144h38v26h-38Z"/></g>' + plant,
  generic: '<g class="pv-rise"><path class="pv-building" d="M119 74h174l35 35v114H119Z"/><path class="pv-glass" d="M145 112h117v15H145Zm0 34h117v15H145Zm0 34h80v15h-80Z"/><path class="pv-accent" d="M293 74v36h35Z"/></g>'
};

function sceneArtwork(program = {}) {
  if (scenes[program.id]) return scenes[program.id];
  const family = String(program.family || "");
  if (/afir|agricultur|leader/iu.test(family)) return familyScenes.agriculture;
  if (/mobilitate/iu.test(family)) return familyScenes.mobility;
  if (/energie/iu.test(family)) return familyScenes.energy;
  if (/digital|pnrr/iu.test(family)) return familyScenes.digital;
  if (/regional|tranzitie/iu.test(family)) return familyScenes.regional;
  if (/antrepren/iu.test(family)) return familyScenes.entrepreneur;
  return familyScenes.generic;
}

const sceneDescriptions = {
  "dr26-afir-irigatii": "Un sistem mobil de irigații deasupra rândurilor cultivate.",
  "instrumente-financiare-imm": "O bancă, un contract de credit și o monedă.",
  "pap-2-2-1-procesare-peste": "Un pește pe o linie de procesare la rece.",
  "hg-486-2026-industria-prelucratoare": "O hală de producție și o roată dințată.",
  "diaspora-investeste-acasa": "O casă și traseul de întoarcere în România.",
  "sme-eco-tech": "Un ecran cu un grafic și o plantă în ghiveci.",
  "autoconsum-institutii-publice": "Panouri fotovoltaice și o baterie lângă o clădire publică.",
  "fondul-modernizare-pc1-stocare-entitati-publice": "Două baterii lângă o clădire și tabloul ei electric.",
  "pro-infra": "O fabrică, o macara și o cale ferată.",
  "pocidif-21": "Un prototip între două unități conectate.",
  "digitalizare-imm": "Un calculator și un telefon afișează interfețe de lucru.",
  "modernizare-microintreprinderi-ne-2": "O macara lângă o clădire în construcție.",
  "dr12-afir": "O clădire de fermă și plante pe un teren cultivat.",
  "dr14-afir": "Un tractor traversează un câmp cultivat.",
  "dr18-afir": "O seră cu două plante înflorite.",
  "afir-energie-autoconsum": "Panouri fotovoltaice lângă o clădire agricolă.",
  "e-move-ro": "Un camion electric lângă o stație de încărcare."
};

function sceneDescription(program) {
  if (sceneDescriptions[program.id]) return sceneDescriptions[program.id];
  const family = String(program.family || "");
  if (/afir|agricultur|leader/iu.test(family)) return sceneDescriptions["dr12-afir"];
  if (/mobilitate/iu.test(family)) return "Vehicul electric și punct de încărcare.";
  if (/energie/iu.test(family)) return "Panouri fotovoltaice și traseul de alimentare.";
  if (/digital|pnrr/iu.test(family)) return "Ecran cu interfețe conectate.";
  if (/regional|tranzitie/iu.test(family)) return sceneDescriptions["modernizare-microintreprinderi-ne-2"];
  if (/antrepren/iu.test(family)) return "Spațiu comercial lângă o clădire.";
  return "Document cu câmpuri pentru datele proiectului.";
}

function renderProgramScenes(programs) {
  return `<div class="hero-program-visuals" id="hero-program-visuals" aria-hidden="true">
    <div class="hero-program-gridfloor"></div>
    ${programs.map((program, index) => `<div class="hero-program-scene${index === 0 ? ' is-active' : ''}" data-program-scene="${program.id}"${index ? ' hidden' : ''}>
      <svg viewBox="0 0 420 270" focusable="false"><ellipse class="pv-shadow" cx="213" cy="231" rx="142" ry="18"/><path class="pv-platform" d="m55 216 149-51 158 51-150 48Z"/>${sceneArtwork(program)}</svg>
    </div>`).join("\n")}
  </div>`;
}

module.exports = { renderProgramScenes, sceneArtwork, sceneDescription };
