import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const distDir = path.join(rootDir, 'dist');

fs.mkdirSync(distDir, { recursive: true });

// 1. Legacy standalone manifest.json (with dist/ prefix stripped)
const srcManifestPath = path.join(rootDir, 'manifest.json');
const distManifestPath = path.join(distDir, 'manifest.json');
const manifest = JSON.parse(fs.readFileSync(srcManifestPath, 'utf8'));

function stripDistPrefix(entry) {
  if (typeof entry !== 'string') return entry;
  return entry.replace(/^\.?\/?dist\//, '');
}

manifest.entry = stripDistPrefix(manifest.entry);
if (Array.isArray(manifest.ui?.sidebar)) {
  manifest.ui.sidebar = manifest.ui.sidebar.map((item) => ({
    ...item,
    entry: stripDistPrefix(item.entry),
  }));
}

fs.writeFileSync(distManifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
console.log(`Wrote ${distManifestPath} with entry=${manifest.entry}`);

// 2. Native OpenHands Canvas Extension manifest (canvas-extension.json)
const srcCanvasManifestPath = path.join(rootDir, 'canvas-extension.json');
const distCanvasManifestPath = path.join(distDir, 'canvas-extension.json');
const canvasManifest = JSON.parse(fs.readFileSync(srcCanvasManifestPath, 'utf8'));
if (canvasManifest.schema_version !== 1) {
  throw new Error(`Expected canvas-extension.json schema_version=1, got ${canvasManifest.schema_version}`);
}
fs.writeFileSync(
  distCanvasManifestPath,
  `${JSON.stringify(canvasManifest, null, 2)}\n`,
  'utf8',
);
console.log(
  `Wrote ${distCanvasManifestPath} (schema_version=${canvasManifest.schema_version}, entrypoint=${canvasManifest.entrypoint})`,
);

// 3. Extension icon SVG
const srcIconPath = path.join(rootDir, 'icon.svg');
const distIconPath = path.join(distDir, 'icon.svg');
fs.copyFileSync(srcIconPath, distIconPath);
console.log(`Copied ${distIconPath}`);

// 4. Verify all required dist artifacts exist
for (const requiredFile of [
  'canvas-extension.json',
  'extension.js',
  'icon.svg',
  'index.html',
  'manifest.json',
]) {
  const fullPath = path.join(distDir, requiredFile);
  if (!fs.existsSync(fullPath)) {
    throw new Error(`Missing required build output: ${fullPath}`);
  }
}
