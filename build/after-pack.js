'use strict';
// Macs refuse an app whose signature does not cover the whole app. On a Mac, electron-builder signs it. Elsewhere this adds a basic (ad-hoc)
// signature with rcodesign (https://github.com/indygreg/apple-platform-rs), and stops the build if it is missing, so no broken app is shipped.
const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

module.exports = async ({ electronPlatformName, appOutDir, packager }) => {
  if (electronPlatformName !== 'darwin' || process.platform === 'darwin') return;
  const app = path.join(appOutDir, `${packager.appInfo.productFilename}.app`); const tool = process.env.RCODESIGN || 'rcodesign';
  try { execFileSync(tool, ['sign', app], { stdio: 'pipe' }); } catch (e) { throw new Error(e.code === 'ENOENT' ? 'Mac builds on this system need rcodesign. Install it, or set RCODESIGN to its path.' : `The Mac app could not be signed. ${String(e.stderr || e.message).slice(-400)}`); }
  if (!fs.existsSync(path.join(app, 'Contents', '_CodeSignature', 'CodeResources'))) throw new Error('The Mac app has no complete signature.');
};
