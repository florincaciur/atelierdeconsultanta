(function () {
  "use strict";
  if (window.FaberMeasurement) return;
  const id = document.currentScript.dataset.measurement;
  const key = "faber_measurement_v1";
  const privacy = navigator.globalPrivacyControl === true || navigator.doNotTrack === "1";
  const disabled = "ga-disable-" + id;
  const queue = window.dataLayer = window.dataLayer || [];
  const previous = queue.slice().reverse().find(item => item && item[0] === "consent" && item[2] && item[2].analytics_storage);
  const forced = privacy || window[disabled] === true || !!(previous && previous[2].analytics_storage !== "granted");
  function saved() {
    try {
      const current = JSON.parse(localStorage.getItem(key));
      if (current && current.until > Date.now() && ["granted", "denied"].includes(current.choice)) return current.choice;
    } catch (_) {}
    return "";
  }
  let choice = forced ? "denied" : saved() || (previous ? "granted" : "");
  let started = false;
  function command() { queue.push(arguments); }
  const adsOff = { ad_storage: "denied", ad_user_data: "denied", ad_personalization: "denied" };
  window[disabled] = true;
  command("consent", "default", Object.assign({ analytics_storage: "denied" }, adsOff));
  window.FaberMeasurement = Object.freeze({ allowed: () => choice === "granted" && !window[disabled] });
  function clearStats() {
    try { sessionStorage.removeItem("faber_first_touch_v1"); } catch (_) {}
    document.cookie.split(";").forEach(pair => {
      const name = pair.split("=")[0].trim();
      if (!/^(?:_ga(?:_[A-Za-z0-9]+)?|_gid|_clck|_clsk)$/.test(name)) return;
      const expired = name + "=; Max-Age=0; Path=/";
      document.cookie = expired;
      document.cookie = expired + "; Domain=" + location.hostname.replace(/^www\./, "");
    });
  }
  function apply(value, remember) {
    choice = forced || value !== "granted" ? "denied" : "granted";
    const allow = choice === "granted";
    if (remember) {
      try { localStorage.setItem(key, JSON.stringify({ choice, until: Date.now() + 180 * 86400000 })); } catch (_) {}
    }
    window[disabled] = !allow;
    command("consent", "update", Object.assign({ analytics_storage: choice }, adsOff));
    if (allow && !started) {
      started = true;
      command("js", new Date());
      const config = {
        send_page_view: true, allow_google_signals: false, allow_ad_personalization_signals: false,
        page_location: location.origin + location.pathname,
        page_referrer: ""
      };
      try { if (document.referrer) config.page_referrer = new URL(document.referrer).origin + "/"; } catch (_) {}
      const params = new URLSearchParams(location.search);
      for (const part of ["source", "medium", "campaign", "content", "term"]) {
        const val = params.get("utm_" + part);
        if (val && /^[a-zA-Z0-9_.-]{1,72}$/.test(val)) config["campaign_" + (part === "campaign" ? "name" : part)] = val;
      }
      if (params.get("analytics_debug") === "1") config.debug_mode = true;
      command("config", id, config);
      const tag = document.createElement("script");
      tag.async = true;
      tag.src = "https://www.googletagmanager.com/gtag/js?id=" + encodeURIComponent(id);
      document.head.appendChild(tag);
    }
    if (!allow) {
      if (typeof window.clarity === "function" && started) {
        try { window.clarity("consentv2", { ad_Storage: "denied", analytics_Storage: "denied" }); } catch (_) {}
        try { window.clarity("stop"); } catch (_) {}
      }
      clearStats();
    }
    document.dispatchEvent(new CustomEvent("faber:measurement", { detail: { allowed: allow } }));
  }
  window.gtag = function (action, type, data) {
    if (action === "consent" && data && data.analytics_storage) {
      apply(data.analytics_storage, false);
    } else if (window.FaberMeasurement.allowed()) {
      queue.push(arguments);
    }
  };
  if (choice) apply(choice, false);
  else clearStats();

  const style = document.createElement("link");
  style.rel = "stylesheet";
  style.href = "/assets/measurement-choice.css";
  document.head.appendChild(style);
  const panel = document.createElement("aside");
  panel.id = "masurare-faber";
  panel.setAttribute("aria-label", "Preferințe de analiză");
  panel.setAttribute("data-clarity-mask", "true");
  panel.hidden = !!choice;
  panel.innerHTML = '<p>Accepți cookie-uri pentru statistici în Google Analytics și înregistrări de sesiune în Microsoft Clarity? <a href="/politica-de-confidentialitate#cookies">Detalii</a></p>' +
    '<div><button type="button" data-choice="denied">Refuz</button><button type="button" data-choice="granted">Accept</button></div>';
  if (forced) panel.innerHTML = '<p>Analiza este oprită conform preferințelor de confidențialitate.</p><button type="button">Închide</button>';
  const opener = document.createElement("button");
  opener.type = "button";
  opener.className = "faber-cookie-control";
  opener.setAttribute("aria-controls", panel.id);
  function reflect() {
    opener.textContent = "Cookie-uri de analiză" + (choice === "granted" ? " · active" : " · oprite");
    opener.setAttribute("aria-expanded", String(!panel.hidden));
  }
  function close() {
    panel.hidden = true;
    reflect();
    if (opener.dataset.used) opener.focus();
  }
  opener.addEventListener("click", () => {
    opener.dataset.used = "1";
    panel.hidden = false;
    reflect();
    panel.scrollIntoView({ block: "center" });
    panel.querySelector("button").focus({ preventScroll: true });
  });
  panel.addEventListener("keydown", e => { if (e.key === "Escape") close(); });
  panel.addEventListener("click", event => {
    const target = event.target.closest("button");
    if (!target) return;
    if (target.dataset.choice) apply(target.dataset.choice, true);
    close();
  });
  window.addEventListener("storage", event => {
    if (event.key === key || event.key === null) {
      apply(saved(), false);
      close();
    }
  });
  window.addEventListener("pageshow", e => {
    if (e.persisted && started && saved() !== "granted") { apply("denied", false); close(); }
  });
  // Some pages have the entire guide inside the first section.
  const main = document.querySelector("main");
  if (main) main.before(panel);
  else document.body.prepend(panel);
  const footer = document.querySelector("footer") || document.body;
  footer.appendChild(opener);
  reflect();
})();
