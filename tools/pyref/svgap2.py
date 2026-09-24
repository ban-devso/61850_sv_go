import sys, struct
sys.path.insert(0, sys.path[0])
from svscan import read_pcap, ber_len, tlvs
for path in sys.argv[1:]:
    last = {}; t0 = None; ev = []
    for n, (info, ts, fr, orig) in enumerate(read_pcap(path), 1):
        if t0 is None: t0 = ts
        o = 12; et = struct.unpack('>H', fr[o:o+2])[0]
        while et == 0x8100:
            o += 4; et = struct.unpack('>H', fr[o:o+2])[0]
        if et != 0x88BA: continue
        pl, pj, _ = ber_len(fr, o + 11)
        for t, v, j in tlvs(fr, pj, pj + pl):
            if t != 0xA2: continue
            for t2, v2, _ in tlvs(v, 0, len(v)):
                a = {t3: v3 for t3, v3, _ in tlvs(v2, 0, len(v2))}
                k = a[0x80]; c = int.from_bytes(a[0x82], 'big')
                if k in last:
                    lc = last[k]
                    rate = 4800 if b'AME' in k else (1000 if b'svpotok' in k else 4000)
                    if c != (lc + 1) % rate:
                        ev.append(ts - t0)
                last[k] = c
    if ev:
        early = sum(1 for x in ev if x < 0.05)
        print('%s events=%d early(<50ms)=%d late_at=%s' % (path, len(ev), early, ['%.3f' % x for x in ev if x >= 0.05][:6]))
