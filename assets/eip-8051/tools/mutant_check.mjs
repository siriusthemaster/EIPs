// mutant_check.mjs: runs faulty verifiers (comparator and hint off-by-one mutants of @noble/post-quantum 0.5.4, built by gen_boundary.mjs)
// against the old *_invalid.rsp corpus and the new *_boundary.rsp rows. usage: node mutant_check.mjs <dir with the .rsp files>
import fs from 'node:fs';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
const require = createRequire(import.meta.url);
const PKG = require.resolve('@noble/post-quantum/ml-dsa.js').replace(/ml-dsa\.js$/, '');
const names = ['m_le', 'm_lt_minus1', 'm_hint_ge', 'm_pad_last'];
const L = {}; for (const n of names) L[n] = await import(pathToFileURL(PKG + 'ml-dsa-' + n.replace(/_/g, '-') + '.js').href);
const { ml_dsa65, ml_dsa87 } = await import('@noble/post-quantum/ml-dsa.js');
const SETS = { 65: { fn: 'ml_dsa65', stock: ml_dsa65, sl: 3309 }, 87: { fn: 'ml_dsa87', stock: ml_dsa87, sl: 4627 } };
function rows(file) { const out = []; let cur = null; for (const line of fs.readFileSync(file, 'utf8').split('\n')) { const m = line.match(/^(\w+) = (.*)$/); if (!m) continue; if (m[1] === 'count') { cur = {}; out.push(cur); } cur[m[1]] = m[2]; } return out; }
for (const key of [65, 87]) {
  const S = SETS[key];
  for (const kind of ['invalid', 'boundary']) {
    const R = rows(process.argv[2] + '/mldsa' + key + '_32_' + kind + '.rsp').filter((r) => r.class !== 'length');
    const verdict = (lib, r) => { const raw = Buffer.from(r.input, 'hex'); try { return lib.verify(raw.subarray(32, 32 + S.sl), raw.subarray(0, 32), raw.subarray(32 + S.sl)) ? 1 : 0; } catch { return 0; } };
    for (const [label, lib] of [['stock', S.stock], ...names.map((n) => [n, L[n][S.fn]])]) {
      const wrong = R.filter((r) => verdict(lib, r) !== Number(r.expected)).map((r) => 'count ' + r.count + ' ' + r.case);
      console.log('ML-DSA-' + key, kind.padEnd(8), label.padEnd(13), wrong.length ? 'CAUGHT by ' + wrong.length + ': ' + wrong.join(', ') : 'passes all ' + R.length + ' rows (not caught)');
    }
  }
}
