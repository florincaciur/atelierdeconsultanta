(() => {
  "use strict";
  const box = document.querySelector("[data-fund]");
  if (!box) return;
  const output = box.querySelector("output");
  const fields = [...box.querySelectorAll("input, select")];
  const format = new Intl.NumberFormat("ro-RO", { maximumFractionDigits: 2 });
  const fmt = number => format.format(number);
  const type = box.dataset.fund;

  function checkCode(revision, code) {
    if (!/^[0-9]{4}$/.test(code)) return "Introdu un cod de patru cifre.";
    const present = box.getAttribute("data-rev" + revision).split(" ").includes(code);
    if (!present) return "Codul " + code + " nu apare în lista transcrisă pentru Rev. " + revision + ". Verifică revizia și originalul anexei 1 înainte de a exclude proiectul.";
    return "Codul " + code + " apare în lista Rev. " + revision + ". " + (code === "1721" && revision === "3" ? "Se admite doar fabricarea ambalajelor din hârtie și carton." : "Verifică limitele activității din anexa 1, localitatea și excluderile sectoriale.");
  }

  function result() {
    if (type === "caen") return checkCode(fields[0].value, fields[1].value.trim());
    const [a, b] = fields.map(field => field.valueAsNumber);
    if (fields.some(field => !field.validity.valid || !Number.isFinite(field.valueAsNumber) || field.valueAsNumber > 1e12)) {
      return type === "peste" ? "Completează cantitatea și un randament între 0 și 100%." : "Completează ambele sume cu valori pozitive sau zero și cel mult două zecimale.";
    }
    if (type === "irigatii") {
      const grant = Math.min(500000, Math.round(Math.round(a * 100) * 65 / 100) / 100);
      return "Sprijin estimat de " + fmt(grant) + " €. Ferma acoperă " + fmt(a - grant + b) + " €, inclusiv costurile neeligibile." + (a * 0.65 > 500000 ? " Se aplică plafonul de 500.000 €." : "");
    }
    if (type === "peste") {
      const product = a * b / 100;
      return "Rezultă " + fmt(product) + " kg de produs finit pe zi. Diferența de justificat în bilanțul de masă este de " + fmt(a - product) + " kg.";
    }
    if (b > a) return "Cheltuielile excluse depășesc totalul. Verifică sumele.";
    const base = Math.round(a * 100) - Math.round(b * 100);
    return "Baza estimată este de " + fmt(base / 100) + " lei. " + (base < 5000000000 ? "Mai lipsesc " + fmt((5000000000 - base) / 100) + " lei până la prag." : "Pragul valoric este atins. Verifică și celelalte condiții ale schemei.");
  }
  function update(event) {
    output.textContent = result();
    if (!event || !window.FaberAnalytics) return;
    const context = { cta_id: "verificare_" + type, program_slug: location.pathname.slice(1) };
    window.FaberAnalytics.trackOnce("calculator_start", context);
    const valid = type === "caen"
      ? /^[0-9]{4}$/.test(fields[1].value.trim())
      : fields.every(field => field.validity.valid && Number.isFinite(field.valueAsNumber) && field.valueAsNumber <= 1e12)
        && (type !== "industrie" || fields[0].valueAsNumber >= fields[1].valueAsNumber);
    if (valid && event.type === "change") window.FaberAnalytics.trackOnce("calculator_complete", context);
  }
  box.addEventListener("input", update);
  box.addEventListener("change", update);
  update();
  box.hidden = false;
})();
