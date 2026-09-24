import sys, struct
sys.path.insert(0, sys.path[0])
from svscan import read_pcap, ber_len, tlvs
from collections import defaultdict
def run(path):
    last = {}; out = []
    for n, (info, ts, fr, orig) in enumerate(read_pcap(path), 1):
        o = 12; et = struct.unpack('>H', fr[o:o+2])[0]
        while et == 0x8100:
            o += 4; et = struct.unpack('>H', fr[o:o+2])[0]
        if et != 0x88BA: continue
        p = o + 2
        pl, pj, _ = ber_len(fr, p + 9)
        for t, v, j in tlvs(fr, pj, pj + pl):
            if t != 0xA2: continue
            for t2, v2, _ in tlvs(v, 0, len(v)):
                a = {t3: v3 for t3, v3, _ in tlvs(v2, 0, len(v2))}
                sv = a[0x80].decode(); c = int.from_bytes(a[0x82], 'big')
                k = (sv, fr[6:12].hex())
                if k in last:
                    lc, lts, ln = last[k]
                    if c != (lc + 1) and not (c == 0 and lc > 0):
                        out.append((ts, n, sv, lc, c, (ts - lts) * 1e6, ln))
                last[k] = (c, ts, n)
    for x in out[:40]:
        print('%s t=%.6f frame=%d svID=%s prev=%d cur=%d dt=%.0fus prevframe=%d' % (path, *x))
    print(path, 'events', len(out))
for p in sys.argv[1:]: run(p)
