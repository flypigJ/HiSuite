// Rebuild the status-bar labels and notification mark with Node, fontkit and sharp. The phone font
// stays outside the repository and is not installed or needed at runtime.
// Usage: node tools/package_cellular_labels.cjs <path-to-HMSymbolVF.ttf>
const fs = require("node:fs");
const path = require("node:path");
const { createHash } = require("node:crypto");
const fontkit = require("fontkit");
const sharp = require("sharp");

const bytes = fs.readFileSync(process.argv[2]);
if (createHash("sha256").update(bytes).digest("hex") !==
    "ba3479903cef82ccae3fce8eb989e3299754ff0f1aba16e21dcbc1df5632cdd1") {
    throw new Error("Unexpected HMSymbolVF.ttf. Check the symbol map before rebuilding.");
}
const font = fontkit.create(bytes);
// Default (LTR) statusbar_signal_left_top_{2G,3G,4G,5A} in SystemResources.hap.
// A shared crop keeps the original baselines, stroke weights and counters.
const labels = [0xf115c, 0xf115d, 0xf115e, 0xf1160];
const paths = labels.map((code, row) => {
    const glyph = font.glyphForCodePoint(code);
    const { minX, minY, maxX, maxY } = glyph.bbox;
    if (!glyph.id || minX < 70 || minY < 390 || maxX > 710 || maxY > 790)
        throw new Error("Invalid status-bar symbol " + code.toString(16));
    return `<path transform="translate(-70 ${790 + row * 400}) scale(1 -1)" d="${glyph.path.toSVG()}"/>`;
});
const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="128" height="320"
    viewBox="0 0 640 1600" fill="white">${paths.join("")}</svg>`;
// The standalone communicationsharing symbol has no app tile behind it.
const symbol = font.glyphForCodePoint(0xf0273);
const box = symbol.bbox;
const scale = 112 / Math.max(box.width, box.height);
const x = 64 - (box.minX + box.maxX) * scale / 2;
const y = 64 + (box.minY + box.maxY) * scale / 2;
const mark = `<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128">
    <path fill="white" transform="translate(${x} ${y}) scale(${scale} ${-scale})"
    d="${symbol.path.toSVG()}"/></svg>`;
const assets = path.join(__dirname, "../src/Desktop/Assets");
Promise.all([
    sharp(Buffer.from(svg)).png().toFile(path.join(assets, "cellular-labels.png")),
    sharp(Buffer.from(mark)).png().toFile(path.join(assets, "communicationsharing.png")),
]).catch(err => {
    console.error(err);
    process.exitCode = 1;
});
