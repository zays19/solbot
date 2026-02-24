const path = require("path");
const { spawnSync } = require("child_process");

function useColor() {
  return Boolean(process.stdout?.isTTY) && process.env.NO_COLOR !== "1";
}

function paint(text, color) {
  if (!useColor()) return text;
  return `${color}${text}\x1b[0m`;
}

function showBanner() {
  const bannerPy = path.join(__dirname, "banner.py");
  const pyCandidates = [process.env.PYTHON, "python", "py"].filter(Boolean);

  for (const cmd of pyCandidates) {
    const args = cmd === "py" ? ["-3", bannerPy] : [bannerPy];
    const result = spawnSync(cmd, args, { stdio: "inherit", windowsHide: true });
    if (!result.error && result.status === 0) return;
  }

  const banner = [
    " ______     __     _______  ",
    "|___  /   /\\ \\   / / ____| ",
    "   / /   /  \\ \\_/ / (___    ",
    "  / /   / /\\ \\   / \\___ \\   ",
    " / /__ / ____ \\| |  ____) |  ",
    "/_____/_/    \\_\\_| |_____/   "
  ].join("\n");

  console.log(paint(banner, "\x1b[32m"));
  console.log(paint("coffe", "\x1b[32m"));
  console.log("");
  console.log(paint("EVM = 0xcff2ae6eb9fc8cca762055073cfc004f436219b0", "\x1b[32m"));
  console.log("");
}

function printSimpleTable(headers, rows) {
  const safeHeaders = Array.isArray(headers) ? headers.map((h) => String(h)) : [];
  const safeRows = Array.isArray(rows)
    ? rows.map((r) => (Array.isArray(r) ? r.map((v) => String(v)) : []))
    : [];

  if (safeHeaders.length === 0) return;

  const widths = safeHeaders.map((h, i) =>
    Math.max(h.length, ...safeRows.map((r) => String(r[i] ?? "").length))
  );

  const border = (left, mid, right) =>
    paint(`${left}${widths.map((w) => "-".repeat(w + 2)).join(mid)}${right}`, "\x1b[34m");

  const row = (cols, cellColor = null) =>
    paint("|", "\x1b[34m") +
    cols
      .map((v, i) => {
        const cell = ` ${String(v ?? "").padEnd(widths[i], " ")} `;
        return cellColor ? paint(cell, cellColor) : cell;
      })
      .join(paint("|", "\x1b[34m")) +
    paint("|", "\x1b[34m");

  console.log(border("+", "+", "+"));
  console.log(row(safeHeaders, "\x1b[33m"));
  console.log(border("+", "+", "+"));
  for (const r of safeRows) console.log(row(r));
  console.log(border("+", "+", "+"));
  console.log("");
}

module.exports = {
  showBanner,
  printSimpleTable
};
