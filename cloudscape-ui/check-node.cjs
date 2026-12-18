// Stops `npm install` / `npm ci` / `npm run build` with a clear message when
// Node is older than package.json's engines floor. Without it, npm only warns
// (EBADENGINE), skips Vite's native binding, and the build later fails with a
// confusing "Cannot find module '@rolldown/binding-*'".
'use strict';

const path = require('path');

function floor() {
  const engines = require(path.join(__dirname, 'package.json')).engines.node;
  const m = /^>=\s*(\d+)\.(\d+)\.(\d+)$/.exec(engines.trim());
  if (!m) throw new Error('package.json engines.node must look like ">=X.Y.Z", got ' + engines);
  return m.slice(1).map(Number);
}

// Returns an error message when `version` (e.g. "20.19.0") is below the floor, else null.
function check(version) {
  const want = floor();
  const have = String(version).replace(/^v/, '').split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    if ((have[i] || 0) > want[i]) return null;
    if ((have[i] || 0) < want[i]) {
      return 'ERROR: Node.js ' + version + ' is too old for the Cloudscape UI; it needs Node.js ' +
        want.join('.') + ' or later (see cloudscape-ui/.nvmrc). ' +
        'Run scripts/install.sh, or install it with nvm (docs/INSTALL.md, "Node.js is too old"), then run this command again.';
    }
  }
  return null;
}

module.exports = { check, floor };

if (require.main === module) {
  const msg = check(process.versions.node);
  if (msg) {
    console.error(msg);
    process.exit(1);
  }
}
