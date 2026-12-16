// Writes the license texts of every runtime dependency (the code bundled
// into bulkhead-web) to dist/third-party-licenses.txt, served at
// /third-party-licenses.txt. Their licenses require shipping the notices.
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const outDir = process.argv[2] ?? '../internal/web/dist';
const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'));

const parts = [
  'Bulkhead web UI: third-party software\n',
  'The web UI bundles the following packages, under these licenses.\n',
];
const missing = [];
for (const [path, pkg] of Object.entries(lock.packages)) {
  if (path === '' || pkg.dev) continue;
  const name = path.replace(/^.*node_modules\//, '');
  const files = readdirSync(path).filter((f) => /^(licen[cs]e|copying)([.-]|$)/i.test(f));
  if (files.length === 0) {
    missing.push(name);
    continue;
  }
  parts.push(`\n${'='.repeat(78)}\n${name} ${pkg.version} (${pkg.license})\n${'='.repeat(78)}\n`);
  for (const f of files) parts.push('\n' + readFileSync(join(path, f), 'utf8').trim() + '\n');
}
if (missing.length > 0) {
  console.error(`no license file in: ${missing.join(', ')}`);
  process.exit(1);
}
writeFileSync(join(outDir, 'third-party-licenses.txt'), parts.join(''));
