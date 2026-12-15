// gen_boundary.mjs: exact-boundary vectors for EIP-8051 (ML-DSA-65 and ML-DSA-87), deterministic.
// usage: node gen_boundary.mjs <dir with mldsa65_32.rsp, mldsa87_32.rsp> <output dir>
// needs @noble/post-quantum 0.5.4 (npm i @noble/post-quantum@0.5.4). Writes helper builds of its ml-dsa.js
// into node_modules/@noble/post-quantum/ (nonorm = z norm check removed in sign and verify; mutants = faulty verifiers).
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
const require = createRequire(import.meta.url);
const PKG = require.resolve('@noble/post-quantum/ml-dsa.js').replace(/ml-dsa\.js$/, '');
const stockSrc = fs.readFileSync(PKG + 'ml-dsa.js', 'utf8');
const SIGN_CHK = 'if (polyChknorm(cs1[i], GAMMA1 - BETA))', V1 = 'if (polyChknorm(z[i], GAMMA1 - BETA))', V2 = 'if (polyChknorm(t, GAMMA1 - BETA))';
const HINT_CNT = 'buf[OMEGA + i] > OMEGA', PAD = 'for (let j = k; j < OMEGA; j++)';
for (const s of [SIGN_CHK, V1, V2, HINT_CNT, PAD]) if (stockSrc.split(s).length !== 2) throw new Error('pattern not unique: ' + s);
const variants = {
  nonorm: (s) => s.replace(SIGN_CHK, 'if (false)').replace(V1, 'if (false)').replace(V2, 'if (false)'),
  m_le: (s) => s.replace(V1, 'if (polyChknorm(z[i], GAMMA1 - BETA + 1))').replace(V2, 'if (polyChknorm(t, GAMMA1 - BETA + 1))'),
  m_lt_minus1: (s) => s.replace(V1, 'if (polyChknorm(z[i], GAMMA1 - BETA - 1))').replace(V2, 'if (polyChknorm(t, GAMMA1 - BETA - 1))'),
  m_hint_ge: (s) => s.replace(HINT_CNT, 'buf[OMEGA + i] >= OMEGA'),
  m_pad_last: (s) => s.replace(PAD, 'for (let j = k; j < OMEGA - 1; j++)'),
};
const L = {};
for (const [name, f] of Object.entries(variants)) { fs.writeFileSync(PKG + 'ml-dsa-' + name.replace(/_/g, '-') + '.js', f(stockSrc)); L[name] = await import(pathToFileURL(PKG + 'ml-dsa-' + name.replace(/_/g, '-') + '.js').href); }
const STOCK = await import('@noble/post-quantum/ml-dsa.js');

const EIPDIR = process.argv[2], OUT = process.argv[3];
const hex = (u) => Buffer.from(u).toString('hex').toUpperCase();
const unhex = (s) => new Uint8Array(Buffer.from(s, 'hex'));
function parse(file) { const out = []; let cur = null; for (const line of fs.readFileSync(file, 'utf8').split('\n')) { const m = line.match(/^(\w+) = (.*)$/); if (!m) continue; if (m[1] === 'count') { cur = {}; out.push(cur); } cur[m[1]] = m[2]; } return out; }
const SETS = {
  65: { name: 'ML-DSA-65', file: 'mldsa65_32.rsp', fn: 'ml_dsa65', oid: 0x12, sigLen: 3309, pkLen: 1952, ctLen: 48, zLen: 3200, omega: 55, k: 6, l: 5, beta: 196, pre: 'VERIFY_MLDSA65' },
  87: { name: 'ML-DSA-87', file: 'mldsa87_32.rsp', fn: 'ml_dsa87', oid: 0x13, sigLen: 4627, pkLen: 2592, ctLen: 64, zLen: 4480, omega: 75, k: 8, l: 7, beta: 120, pre: 'VERIFY_MLDSA87' },
};
const G1 = 1 << 19;
const der = (n) => n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255];
function opensslVerify(P, msg, sig, pk, tmp) {
  const oid = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, P.oid], algo = [0x30, 0x0b, ...oid], bits = [0x03, ...der(pk.length + 1), 0x00];
  const spki = Buffer.concat([Buffer.from([0x30, ...der(algo.length + bits.length + pk.length)]), Buffer.from(algo), Buffer.from(bits), Buffer.from(pk)]);
  fs.writeFileSync(tmp + '/pub.pem', '-----BEGIN PUBLIC KEY-----\n' + spki.toString('base64').replace(/(.{64})/g, '$1\n') + '\n-----END PUBLIC KEY-----\n');
  fs.writeFileSync(tmp + '/msg.bin', msg); fs.writeFileSync(tmp + '/sig.bin', sig);
  try { return /Successfully/.test(execFileSync('openssl', ['pkeyutl', '-verify', '-pubin', '-inkey', tmp + '/pub.pem', '-rawin', '-in', tmp + '/msg.bin', '-sigfile', tmp + '/sig.bin'], { stdio: ['ignore', 'pipe', 'pipe'] }).toString()); } catch { return false; }
}
const nv = (lib, m, s, pk) => { try { return lib.verify(s, m, pk); } catch { return false; } };
const getBits = (a, pos, n) => { let v = 0; for (let i = 0; i < n; i++) { const p = pos + i; v |= ((a[p >> 3] >> (p & 7)) & 1) << i; } return v; };
function zStats(P, sig) { // max |z| over all L*256 coefficients, the sign and index of the first coefficient that attains it, and whether both signs attain it
  const z = sig.subarray(P.ctLen, P.ctLen + P.zLen); let max = 0, idx = -1, sgn = 0, both = false;
  for (let i = 0; i < P.l * 256; i++) { const v = G1 - getBits(z, 20 * i, 20), a = Math.abs(v); if (a > max) { max = a; idx = i; sgn = Math.sign(v); both = false; } else if (a === max && Math.sign(v) !== sgn) both = true; }
  return { max, idx, sgn, both };
}
const hintCount = (P, sig) => sig[P.ctLen + P.zLen + P.omega + P.k - 1];
const seedOf = (P, n) => createHash('sha256').update('eip8051-boundary-v1|' + P.name + '|' + n).digest();

const TMP = '/tmp/vec8051b'; fs.mkdirSync(TMP, { recursive: true });
const summary = [];
for (const key of [65, 87]) {
  const P = SETS[key], B = G1 - P.beta;
  const E = parse(EIPDIR + '/' + P.file), nonorm = L.nonorm[P.fn], stock = STOCK[P.fn];
  const ent = (i) => ({ msg: unhex(E[i].msg), pk: unhex(E[i].pk), sk: unhex(E[i].sk) });
  const want = new Map(); // target id -> found candidate
  const zt = [['zminus1', B - 1], ['zat', B], ['zplus1', B + 1]];
  const targets = [];
  for (const [id, v] of zt) for (const sg of [1, -1]) targets.push({ id: id + (sg > 0 ? '-pos' : '-neg'), kind: 'z', max: v, sgn: sg });
  targets.push({ id: 'hint-omega', kind: 'h', cnt: P.omega }, { id: 'hint-omega-minus1', kind: 'h', cnt: P.omega - 1 });
  let n = 0;
  for (; targets.some((t) => !want.has(t.id)); n++) {
    if (n > 200000) throw new Error('search exhausted');
    const src = n % E.length, e = ent(src), rnd = new Uint8Array(seedOf(P, n));
    const sig = nonorm.sign(e.msg, e.sk, { extraEntropy: rnd });
    const zs = zStats(P, sig), hc = hintCount(P, sig);
    for (const t of targets) {
      if (want.has(t.id)) continue;
      if (t.kind === 'z' && zs.max === t.max && zs.sgn === t.sgn && !zs.both) want.set(t.id, { n, src, rnd, sig, zs, hc });
      if (t.kind === 'h' && hc === t.cnt && zs.max < B) want.set(t.id, { n, src, rnd, sig, zs, hc });
    }
  }
  const rows = [];
  const cat = (...a) => Buffer.concat(a.map((x) => Buffer.from(x)));
  const add = (cls, id, desc, expected, c, sig, extra = {}) => rows.push({ cls, id, desc, expected, c, sig, ...extra });
  const sgnName = (s) => (s > 0 ? 'positive' : 'negative');
  for (const t of targets.filter((x) => x.kind === 'z')) {
    const c = want.get(t.id), delta = t.max - B; // -1, 0, +1
    const rel = delta < 0 ? 'gamma1 - beta - 1' : delta === 0 ? 'gamma1 - beta' : 'gamma1 - beta + 1';
    add('norm', 'z-max-' + (delta < 0 ? 'bound-minus-1' : delta === 0 ? 'at-bound' : 'bound-plus-1') + '-' + sgnName(t.sgn),
      'max |z| = ' + rel + ' (' + t.max + '), attained with a ' + sgnName(t.sgn) + ' coefficient; c_tilde and hint are valid, only the z norm check decides' + (delta < 0 ? ': MUST be accepted' : ': MUST be rejected'),
      delta < 0 ? 1 : 0, c, c.sig);
  }
  const cw = want.get('hint-omega'), cw1 = want.get('hint-omega-minus1');
  add('hint', 'hint-count-omega-valid', 'exactly omega (' + P.omega + ') hint ones, the index list is full and has no padding: MUST be accepted', 1, cw, cw.sig);
  add('hint', 'hint-count-omega-minus-1-valid', 'omega - 1 (' + (P.omega - 1) + ') hint ones, one zero padding byte: MUST be accepted', 1, cw1, cw1.sig);
  { const s = Uint8Array.from(cw.sig); s[P.ctLen + P.zLen + P.omega + P.k - 1] = P.omega + 1;
    add('hint', 'hint-count-omega-plus-1', 'same signature as hint-count-omega-valid with the last cumulative count raised to omega + 1 (' + (P.omega + 1) + '): MUST be rejected', 0, cw, s); }
  { const s = Uint8Array.from(cw1.sig); s[P.ctLen + P.zLen + P.omega - 1] = 1;
    add('hint', 'hint-count-omega-minus-1-padding-nonzero', 'same signature as hint-count-omega-minus-1-valid with its only padding byte (slot omega - 1) set to 0x01: MUST be rejected', 0, cw1, s); }
  const lines = [
    '# ' + P.name + ' exact-boundary vectors with 32 byte messages for ' + P.pre,
    '# input = msg || sig || pk, as the input of ' + P.pre + ' (' + (32 + P.sigLen + P.pkLen) + ' bytes). expected = 1: the output MUST be the 32 byte value 1. expected = 0: the output MUST be the 32 byte value 0.',
    '# Norm check of FIPS 204 Algorithm 8: ||z||inf < gamma1 - beta, gamma1 = 524288, beta = ' + P.beta + ', so the bound is ' + B + ': ' + (B - 1) + ' is accepted, ' + B + ' and ' + (B + 1) + ' are rejected. Hint check: at most omega = ' + P.omega + ' ones.',
    '# Every z row has c_tilde and hint consistent with the signature, so only the norm check decides; an inclusive comparator (<= instead of <) accepts the row at the bound, an exclusive off-by-one (< bound - 1) rejects the row at bound - 1.',
    '# Deterministic: candidate n = 0, 1, 2, ... signs entry (n mod 100) of ' + P.file + ' with extraEntropy = SHA-256("eip8051-boundary-v1|' + P.name + '|" + n) using @noble/post-quantum 0.5.4 with the z norm check removed from the signer; the first candidate that hits each target is used (fields n, source, seed). See tools/gen_boundary.mjs and the README.',
    '',
  ];
  let ver = []; let cnt = 0;
  for (const r of rows) {
    const e = ent(r.c.src), sig = Buffer.from(r.sig), input = cat(e.msg, sig, e.pk);
    const ns = nv(stock, e.msg, sig, e.pk), no = nv(nonorm, e.msg, sig, e.pk), os = opensslVerify(P, e.msg, sig, e.pk, TMP);
    if (ns !== !!r.expected || os !== !!r.expected) throw new Error('verifier disagrees ' + P.name + ' ' + r.id + ' stock=' + ns + ' openssl=' + os);
    if (r.cls === 'norm' && !no) throw new Error('row fails for another reason than the norm: ' + r.id);
    if (r.expected === 1) { const again = stock.sign(e.msg, e.sk, { extraEntropy: r.c.rnd }); if (Buffer.compare(Buffer.from(again), sig) !== 0 && r.id.indexOf('padding') < 0) throw new Error('stock signer does not reproduce ' + r.id); }
    lines.push('count = ' + cnt++, 'source = ' + r.c.src, 'class = ' + r.cls, 'case = ' + r.id, 'description = ' + r.desc, 'expected = ' + r.expected,
      'n = ' + r.c.n, 'seed = ' + hex(r.c.rnd), 'zmax = ' + r.c.zs.max, 'zindex = ' + r.c.zs.idx, 'hintcount = ' + (r.id.indexOf('plus-1') >= 0 && r.cls === 'hint' ? P.omega + 1 : hintCount(P, sig)),
      'inputlen = ' + input.length, 'input = ' + hex(input), '');
    ver.push([P.name, r.id, r.expected, 'stock=' + ns, 'openssl=' + os, 'nonorm=' + no, 'n=' + r.c.n, 'zmax=' + r.c.zs.max, 'hc=' + hintCount(P, sig)].join(' | '));
  }
  fs.writeFileSync(OUT + '/mldsa' + key + '_32_boundary.rsp', lines.join('\n'));
  summary.push(...ver);
  console.log(P.name, 'candidates tried', n, 'rows', rows.length);
}
console.log(summary.join('\n'));
