import sys, struct
sys.path.insert(0, sys.path[0])
from svscan import read_pcap, ber_len, tlvs
from collections import Counter
def run(path):
    streams = {}; et_c = Counter(); lan = Counter(); lsdu = Counter(); ev = Counter(); prio = Counter()
    syn = Counter(); nas = Counter(); nch = Counter(); sim = Counter(); maxdt = 0; tags = Counter()
    for info, ts, fr, orig in read_pcap(path):
        o = 12; et = struct.unpack('>H', fr[o:o+2])[0]; vl = 0
        while et == 0x8100:
            prio[fr[o+2] >> 5] += 1; o += 4; vl += 1; et = struct.unpack('>H', fr[o:o+2])[0]
        et_c[hex(et)] += 1
        if et != 0x88BA: continue
        p = o + 2
        r1 = struct.unpack('>H', fr[p+4:p+6])[0]; sim[bool(r1 & 0x8000)] += 1
        if fr[-2:] == b'\x88\xfb':
            ls = struct.unpack('>H', fr[-4:-2])[0]
            lan[hex(ls >> 12)] += 1
            lsdu['ok' if (ls & 0xfff) == len(fr) - 14 - 4*vl else 'bad'] += 1
        pl, pj, _ = ber_len(fr, p + 9)
        for t, v, j in tlvs(fr, pj, pj + pl):
            if t == 0x80: nas[int.from_bytes(v, 'big')] += 1
            if t != 0xA2: continue
            for t2, v2, _ in tlvs(v, 0, len(v)):
                a = {t3: v3 for t3, v3, _ in tlvs(v2, 0, len(v2))}
                tags[''.join('%02X' % x for x in a)] += 1
                k = (a[0x80], fr[6:12]); c = int.from_bytes(a[0x82], 'big')
                syn[a[0x85][0]] += 1; nch[len(a[0x87]) // 8] += 1
                s = streams.setdefault(k, [None, None, 0])
                if s[0] is not None:
                    if c == s[0]: ev['dup'] += 1
                    elif c == s[0] + 1: pass
                    elif c == 0: s[2] = max(s[2], s[0])
                    elif c > s[0]: ev['gap'] += 1
                    else: ev['back'] += 1
                    if s[1] is not None: maxdt = max(maxdt, ts - s[1])
                s[0] = c; s[1] = ts
    rates = Counter(max(s[2], s[0]) + 1 for s in streams.values())
    print('%s | streams=%d rates=%s noASDU=%s nch=%s tags=%s smpSynch=%s prio=%s sim=%s lan=%s lsdu=%s ev=%s maxdt=%.1fms et=%s' % (
        path.replace('testdata/real/', ''), len(streams), dict(rates), dict(nas), dict(nch), list(tags), dict(syn), dict(prio), dict(sim), dict(lan), dict(lsdu), dict(ev), maxdt*1e3, dict(et_c)))
for p in sys.argv[1:]:
    run(p)
