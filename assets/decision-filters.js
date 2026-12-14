(function () {
  "use strict";
  function normalized(s) {
    return s.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]/g, "");
  }

  document.querySelectorAll("[data-choice-controls]").forEach(function (panel) {
    var box = panel.parentElement;
    var text = panel.querySelector("input");
    var family = panel.querySelector("select");
    var status = panel.querySelector('[role="status"]');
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
