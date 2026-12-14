(function () {
  "use strict";
  function normalized(s) {
    return s.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]/g, "");
  }

  function territorySearch(panel, box, text, status) {
    const gal = box.id === "alegere-gal";
    const results = document.createElement("ul");
    results.className = "territory-matches";
    panel.after(results);
    const key = value => normalized(value.toLowerCase().replace(/î/g, "â"));
    const make = (name, label) => {
      const node = document.createElement(name);
      node.textContent = label;
      return node;
    };
    function link(parent, url, label) {
      const anchor = make("a", label);
      anchor.href = url;
      parent.append(" ", anchor);
    }
    function choice(label, value) {
      const option = make("option", label);
      option.value = value;
      return option;
    }
    const county = document.createElement("select");
    county.append(choice("Toate județele", ""));
    const title = make("label", "Județ");
    title.append(county);
    panel.prepend(title);
    let records = [];
    function render() {
      results.replaceChildren();
      const needle = key(text.value);
      if (!county.value && needle.length < 2) {
        status.textContent = needle ? "Scrie cel puțin două litere sau alege un județ." : "";
        return;
      }
      const found = records.filter(record =>
        (!county.value || record.counties.includes(county.value)) && record.search.includes(needle)
      );
      found.sort((a, b) => Number(b.local === needle) - Number(a.local === needle) ||
        Number(b.local.startsWith(needle)) - Number(a.local.startsWith(needle)) || a.name.localeCompare(b.name, "ro"));
      status.textContent = found.length ? "Rezultate pentru verificare · " + found.length +
        (found.length > 20 ? ". Sunt afișate primele 20. Scrie numele localității pentru a restrânge lista." : "") :
        (gal ? "Nu am găsit o potrivire. Caută denumirea comunei, apoi verifică lista AFIR de mai jos." :
          "Nu am găsit această denumire în cele șase județe. Caută comuna sau orașul de care aparține satul.");
      found.slice(0, 20).forEach(record => {
        const row = document.createElement("li");
        row.append(make("strong", record.name + " · " + record.counties.join(" / ")));
        if (gal) {
          row.append(make("p", record.group));
          if (record.counties.length > 1) row.append(make("p", "Nume comun mai multor județe. Confirmă localitatea cu GAL-ul."));
          link(row, "https://gal.afir.ro/Gal?g=" + record.id, "Teritoriu și intervenții");
          link(row, "https://gal.afir.ro/GalApel/Lista?g=" + record.id, "Apeluri și termene AFIR");
        } else {
          row.append(make("p", record.iti ? "ITI Valea Jiului · dosare PTJ/670" :
            record.counties[0] === "Hunedoara" ? "Hunedoara, în afara ITI · dosare PTJ/669" :
              "Selectează județul " + record.counties[0] + " și verifică anexa teritorială pentru investiția ta."));
          link(row, "/programul-tranzitie-justa-intrebari-documente#documente-judete", "Acte pentru amplasament");
          link(row, "#ghid-micro-ptj", "Ghid și erată");
        }
        results.append(row);
      });
    }
    const url = gal ? "/assets/teritorii-gal.json" : "/assets/teritorii-ptj.json";
    fetch(url).then(response => {
      if (!response.ok) throw new Error("Unavailable");
      return response.json();
    }).then(data => {
      if (gal) {
        for (const [id, group, areas] of data) {
          for (const [area, names] of Object.entries(areas)) {
            for (const name of names) records.push({ id, group, name, counties: area.split(" / ") });
          }
        }
      } else {
        records = data.map(([name, area, iti]) => ({ name, counties: [area], iti }));
      }
      const areas = new Set();
      for (const record of records) {
        record.local = key(record.name);
        record.search = key([record.name, ...record.counties, record.group || ""].join(" "));
        record.counties.forEach(item => areas.add(item));
      }
      Array.from(areas).sort((a,b) => a.localeCompare(b, "ro")).forEach(name => county.append(choice(name, name)));
      text.addEventListener("input", render);
      county.addEventListener("change", render);
      panel.hidden = false;
      render();
    }).catch(() => {
      panel.after(make("p", "Lista locală este indisponibilă. Folosește sursele oficiale de mai jos."));
    });
  }

  document.querySelectorAll("[data-choice-controls]").forEach(function (panel) {
    var box = panel.parentElement;
    var text = panel.querySelector("input");
    var family = panel.querySelector("select");
    var status = panel.querySelector('[role="status"]');
    if (box.id === "alegere-gal" || box.id === "alegere-ptj") {
      territorySearch(panel, box, text, status);
      return;
    }
    var region = box.id === "cautare-judet";
    var list = box.querySelector("[data-matches]");
    var entries = Array.from(region ? box.parentElement.querySelectorAll("tbody tr") : box.querySelectorAll("[data-choice-row]"))
      .map(function (row) {
        return { row: row, label: normalized(row.textContent), group: row.getAttribute("data-choice-row") };
      });
    if (!entries.length) return;
    function filterRows() {
      var needle = normalized(text.value);
      var shown = 0;
      entries.forEach(function (entry) {
        var match = (!family || !family.value || family.value === entry.group) && entry.label.indexOf(needle) !== -1;
        entry.row.toggleAttribute("data-faber-hidden", !match);
        if (match) shown++;
      });
      if (list) list.hidden = !needle;
      status.textContent = !needle && (!family || !family.value) ? "" :
        shown ? "Rezultate găsite · " + shown : "Nicio potrivire în această listă. Verifică denumirea și anexa oficială.";
    }
    text.addEventListener("input", filterRows);
    if (family) family.addEventListener("change", filterRows);
    panel.hidden = false;
    filterRows();
  });
})();
