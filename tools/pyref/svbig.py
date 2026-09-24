import sys, struct
sys.path.insert(0, sys.path[0])
from svscan import read_pcap, ber_len, tlvs
def run(path, thr=0.002):
    last = {}; lastany = None
    for n, (info, ts, fr, orig) in enumerate(read_pcap(path), 1):
        if lastany is not None and ts - lastany > thr:
            print('  ANY-FRAME pause %.3f ms before frame %d at %.6f' % ((ts - lastany) * 1e3, n, ts))
        if lastany is not None and ts < lastany:
            print('  TIME BACKWARDS at frame %d' % n)
        lastany = ts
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
                k = a[0x80].decode(); c = int.from_bytes(a[0x82], 'big')
                if k in last and ts - last[k][1] > thr:
                    print('  %s frame=%d dt=%.3fms smpCnt %d -> %d' % (k, n, (ts - last[k][1]) * 1e3, last[k][0], c))
                last[k] = (c, ts)
for p in sys.argv[1:]:
    print('==', p); run(p)
