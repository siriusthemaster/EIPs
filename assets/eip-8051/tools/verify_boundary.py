#!/usr/bin/env python3
# verify_boundary.py: checks the *_boundary.rsp files with dilithium-py (pip install dilithium-py==1.5.1), a pure Python FIPS 204 implementation
# independent of @noble/post-quantum and OpenSSL. usage: verify_boundary.py mldsa65_32_boundary.rsp mldsa87_32_boundary.rsp
import sys
from dilithium_py.ml_dsa import ML_DSA_65, ML_DSA_87
SETS = {'ML-DSA-65': (ML_DSA_65, 3309, 1952), 'ML-DSA-87': (ML_DSA_87, 4627, 2592)}
bad = 0
for path in sys.argv[1:]:
    text = open(path).read()
    name = text.split()[1]
    lib, sl, pl = SETS[name]
    entries, cur = [], None
    for l in text.splitlines():
        if l.startswith('#') or ' = ' not in l: continue
        k, v = l.split(' = ', 1)
        if k == 'count': cur = {}; entries.append(cur)
        cur[k] = v
    for f in entries:
        raw = bytes.fromhex(f['input'])
        msg, sig, pk = raw[:32], raw[32:32 + sl], raw[32 + sl:]
        assert len(pk) == pl
        try: ok = lib.verify(pk, msg, sig)
        except Exception as e: ok = False
        exp = f['expected'] == '1'
        print(name, f['case'], 'expected', int(exp), 'dilithium-py', int(ok), 'OK' if ok == exp else 'MISMATCH')
        bad += ok != exp
sys.exit(1 if bad else 0)
