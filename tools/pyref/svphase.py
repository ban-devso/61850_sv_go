import sys, struct, statistics
sys.path.insert(0, sys.path[0])
from svscan import read_pcap, ber_len, tlvs
def run(path, maxf=150000):
    ph = {}; mx = {}
    for n, (info, ts, fr, orig) in enumerate(read_pcap(path), 1):
        if n > maxf: break
        o = 12; et = struct.unpack('>H', fr[o:o+2])[0]
        while et == 0x8100:
            o += 4; et = struct.unpack('>H', fr[o:o+2])[0]
        if et != 0x88BA: continue
        p = o + 2
        pl, pj, _ = ber_len(fr, p + 9)
        for t, v, j in tlvs(fr, pj, pj + pl):
            if t != 0xA2: continue
            asd = [{t3: v3 for t3, v3, _ in tlvs(v2, 0, len(v2))} for t2, v2, _ in tlvs(v, 0, len(v))]
            a = asd[-1]  # последний ASDU кадра определяет момент отправки
            k = a[0x80].decode(); c = int.from_bytes(a[0x82], 'big')
            ph.setdefault(k, []).append((ts, c)); mx[k] = max(mx.get(k, 0), c)
    print('==', path)
    for k, l in sorted(ph.items()):
        rate = mx[k] + 1
        d = [((ts - c / rate) % 1.0) for ts, c in l]
        # развернём около медианы
        m = statistics.median(d)
        d = [((x - m + 0.5) % 1.0) - 0.5 + m for x in d]
        print('  %-6s rate=%d offset_of_smpCnt0_vs_capture_clock: median=%.1fus min=%.1fus max=%.1fus' % (
            k, rate, (statistics.median(d) % 1) * 1e6, min(d) % 1 * 1e6, max(d) % 1 * 1e6))
for p in sys.argv[1:]: run(p)
