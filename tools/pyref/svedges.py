#!/usr/bin/env python3
"""Края потоков в файле: через сколько после первого кадра файла начался
поток (svID, src MAC) и за сколько до последнего кадра файла закончился.
Итог — число потоков, начавшихся через 0,8–0,91 с после старта файла."""
import struct
import sys

sys.path.insert(0, sys.path[0])
from svscan import read_pcap, ber_len, tlvs  # noqa: E402


def run(path):
    first = last = None
    edges = {}
    for info, ts, fr, orig in read_pcap(path):
        if first is None:
            first = ts
        last = ts if last is None else max(last, ts)
        o = 12
        et = struct.unpack('>H', fr[o:o + 2])[0]
        while et == 0x8100:
            o += 4
            et = struct.unpack('>H', fr[o:o + 2])[0]
        if et != 0x88BA:
            continue
        p = o + 2
        pl, pj, _ = ber_len(fr, p + 9)
        for t, v, j in tlvs(fr, pj, pj + pl):
            if t != 0xA2:
                continue
            for t2, v2, _ in tlvs(v, 0, len(v)):
                a = {t3: v3 for t3, v3, _ in tlvs(v2, 0, len(v2))}
                k = (a[0x80].decode(), fr[6:12].hex(':'))
                if k not in edges:
                    edges[k] = [ts, ts]
                edges[k][1] = ts
    return first, last, edges


def main(paths):
    late = 0
    for path in paths:
        first, last, edges = run(path)
        print('==', path)
        for (svid, src), (a, b) in sorted(edges.items()):
            d, e = a - first, last - b
            print('  %s %s start_delay=%.3fms end_early=%.3fms' % (svid, src, d * 1e3, e * 1e3))
            if 0.8 <= d <= 0.91:
                late += 1
    print('late_start_0.8-0.91s', late)


if __name__ == '__main__':
    main(sys.argv[1:])
