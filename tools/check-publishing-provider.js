"use strict";

const fs = require("node:fs");
const path = require("node:path");

// Stop automatic dependency installation even on a host that would publish
// the repository root without invoking the build command.
if (process.env.NETLIFY === "true" || fs.existsSync(path.join(__dirname, "..", "netlify.toml"))) {
  throw new Error("Publicarea site-ului este configurată exclusiv pentru Cloudflare Workers.");
}
