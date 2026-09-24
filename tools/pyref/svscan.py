#!/usr/bin/env python3
"""Быстрый срез SV-дампа: формат, L2, заголовок SV, ASDU, PRP/HSR, частоты."""
import struct
import sys
import zlib
from collections import Counter, defaultdict


def read_pcap(path):
    with open(path, 'rb') as f:
        data = f.read()
    magic = data[:4]
    if magic == b'\x0a\x0d\x0d\x0a':
        yield from read_pcapng(data)
        return
    if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'):
        e = '<'
    else:
        e = '>'
    ns = magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
    _, vmaj, vmin, _, _, snap, lt = struct.unpack(e + 'IHHiIII', data[:24])
    fcs_bits = lt >> 28
    info = {'fmt': 'pcap', 'ns': ns, 'linktype': lt & 0x0FFFFFFF,
            'fcs_hdr': fcs_bits, 'snaplen': snap}
    off = 24
    div = 1e9 if ns else 1e6
    while off + 16 <= len(data):
        s, us, incl, orig = struct.unpack(e + 'IIII', data[off:off + 16])
        off += 16
        yield info, s + us / div, data[off:off + incl], orig
        off += incl


def read_pcapng(data):
    off = 0
    e = '<'
    ifs = []
    while off + 12 <= len(data):
        bt, bl = struct.unpack(e + 'II', data[off:off + 8])
        if bt == 0x0A0D0D0A:
            bom = data[off + 8:off + 12]
            e = '<' if bom == b'\x4d\x3c\x2b\x1a' else '>'
            bt, bl = struct.unpack(e + 'II', data[off:off + 8])
            ifs = []
        body = data[off + 8:off + bl - 4]
        if bt == 1:
            lt, _, snap = struct.unpack(e + 'HHI', body[:8])
            tsres, fcslen = 6, None
            o = 8
            while o + 4 <= len(body):
                code, ln = struct.unpack(e + 'HH', body[o:o + 4])
                v = body[o + 4:o + 4 + ln]
                if code == 0:
                    break
                if code == 9:
                    tsres = v[0]
                if code == 13:
                    fcslen = v[0]
                o += 4 + ((ln + 3) & ~3)
            ifs.append({'fmt': 'pcapng', 'linktype': lt, 'tsres': tsres,
                        'fcs_hdr': fcslen, 'snaplen': snap})
        elif bt == 6:
            iid, th, tl, cap, orig = struct.unpack(e + 'IIIII', body[:20])
            info = ifs[iid]
            r = info['tsres']
            div = (2 ** (r & 0x7F)) if r & 0x80 else 10 ** r
            ts = ((th << 32) | tl) / div
            yield info, ts, body[20:20 + cap], orig
        off += bl


def ber_len(b, i):
    l = b[i]
    if l < 0x80:
        return l, i + 1, 1
    n = l & 0x7F
    return int.from_bytes(b[i + 1:i + 1 + n], 'big'), i + 1 + n, 1 + n


def tlvs(b, i, end):
    while i < end:
        t = b[i]
        l, j, _ = ber_len(b, i + 1)
        yield t, b[j:j + l], j
        i = j + l


def main(path, maxframes=200000):
    st = defaultdict(lambda: {
        'frames': 0, 'ts': [], 'noasdu': Counter(), 'tags': Counter(),
        'smpsynch': Counter(), 'nch': Counter(), 'smprate': Counter(),
        'smpcnt_max': 0, 'confrev': Counter(), 'appid': set(), 'dst': set(),
        'src': set(), 'vlan': Counter(), 'prp': Counter(), 'lsdu': Counter(),
        'simbit': Counter(), 'res2': Counter(), 'svlen_ok': Counter(),
        'q': Counter(), 'lastcnt': None, 'gaps': 0, 'dups': 0, 'back': 0,
        'lenform': Counter(), 'seqnr_lan': defaultdict(list)})
    etypes = Counter()
    info0 = None
    fcs_crc = Counter()
    n = 0
    for info, ts, fr, orig in read_pcap(path):
        info0 = info
        n += 1
        if n > maxframes:
            break
        if len(fr) >= 64:
            fcs_crc['crc_ok' if struct.pack('<I', zlib.crc32(fr[:-4]) & 0xffffffff) == fr[-4:] else 'no'] += 1
        o = 12
        et = struct.unpack('>H', fr[o:o + 2])[0]
        vl = []
        while et in (0x8100, 0x88A8):
            tci = struct.unpack('>H', fr[o + 2:o + 4])[0]
            vl.append((tci >> 13, tci & 0xFFF))
            o += 4
            et = struct.unpack('>H', fr[o:o + 2])[0]
        hsr = None
        if et == 0x892F:
            pl = struct.unpack('>H', fr[o + 2:o + 4])[0]
            hsr = (pl >> 12, pl & 0xFFF, struct.unpack('>H', fr[o + 4:o + 6])[0])
            o += 6
            et = struct.unpack('>H', fr[o:o + 2])[0]
        etypes[hex(et) + ('+vlan' if vl else '') + ('+hsr' if hsr else '')] += 1
        if et != 0x88BA:
            continue
        p = o + 2
        appid, svlen, r1, r2 = struct.unpack('>HHHH', fr[p:p + 8])
        if fr[p + 8] != 0x60:
            continue
        # svID первого ASDU для ключа потока
        pdul, pj, _ = ber_len(fr, p + 9)
        asdus = []
        noasdu = None
        for t, v, j in tlvs(fr, pj, pj + pdul):
            if t == 0x80:
                noasdu = int.from_bytes(v, 'big')
            if t == 0xA2:
                for t2, v2, _ in tlvs(v, 0, len(v)):
                    if t2 == 0x30:
                        asdus.append({t3: v3 for t3, v3, _ in tlvs(v2, 0, len(v2))})
                        asdus[-1]['_tags'] = tuple(t3 for t3, _, _ in tlvs(v2, 0, len(v2)))
                        asdus[-1]['_lenform'] = v2 and v2[1] >= 0x80
            elif t not in (0x80,):
                pass
        if not asdus:
            continue
        svid = asdus[0].get(0x80, b'?').decode('latin1')
        key = (svid, appid, fr[0:6].hex(':'), fr[6:12].hex(':'), vl[0][1] if vl else None)
        s = st[key]
        s['frames'] += 1
        s['ts'].append(ts)
        s['noasdu'][noasdu] += 1
        s['vlan'][tuple(vl)] += 1
        s['simbit'][bool(r1 & 0x8000)] += 1
        s['res2'][(r1, r2)] += 1
        payload_after_et = len(fr) - (o + 2)
        s['svlen_ok']['len==payload' if svlen == payload_after_et else
                      'len<payload(+%d)' % (payload_after_et - svlen) if svlen < payload_after_et else 'len>payload'] += 1
        # PRP RCT
        for fcs in (0, 4):
            tail = fr[:len(fr) - fcs] if fcs else fr
            if len(tail) >= 6 and tail[-2:] == b'\x88\xfb':
                seq, ls = struct.unpack('>HH', tail[-6:-2])
                lan = ls >> 12
                lsdu = ls & 0xFFF
                exp = len(tail) - 14 - 4 * len(vl)
                s['prp'][('fcs%d' % fcs, hex(lan))] += 1
                s['lsdu']['ok' if lsdu == exp else 'bad(%d vs %d)' % (lsdu, exp)] += 1
                s['seqnr_lan'][lan].append(seq)
                break
        else:
            s['prp']['none'] += 1
        if hsr:
            s['prp'][('hsr', hsr[0])] += 1
        for a in asdus:
            s['tags'][' '.join('%02X' % t for t in a['_tags'])] += 1
            sc = a.get(0x82)
            if sc is not None:
                c = int.from_bytes(sc, 'big')
                s['smpcnt_max'] = max(s['smpcnt_max'], c)
                lc = s['lastcnt']
                if lc is not None:
                    if c == lc:
                        s['dups'] += 1
                    elif c != lc + 1 and c != 0:
                        if c > lc:
                            s['gaps'] += 1
                        else:
                            s['back'] += 1
                s['lastcnt'] = c
            if 0x85 in a:
                s['smpsynch'][int.from_bytes(a[0x85], 'big')] += 1
            if 0x86 in a:
                s['smprate'][int.from_bytes(a[0x86], 'big')] += 1
            if 0x83 in a:
                s['confrev'][int.from_bytes(a[0x83], 'big')] += 1
            d = a.get(0x87, b'')
            s['nch'][len(d) / 8] += 1
            for k in range(0, len(d) - 7, 8):
                s['q'][struct.unpack('>I', d[k + 4:k + 8])[0]] += 1
    print('=== %s' % path)
    print('format:', info0, 'frames:', n)
    print('ethertypes:', dict(etypes))
    print('fcs crc check:', dict(fcs_crc))
    for key, s in st.items():
        ts = s['ts']
        dur = ts[-1] - ts[0] if len(ts) > 1 else 0
        dts = sorted(b - a for a, b in zip(ts, ts[1:]))
        med = dts[len(dts) // 2] if dts else 0
        print('-- stream svID=%r APPID=0x%04X dst=%s src=%s vlan=%s' % key)
        print('   frames=%d dur=%.3fs fps=%.1f med_dt=%.1fus min_dt=%.1fus max_dt=%.1fus p99=%.1fus' % (
            s['frames'], dur, (s['frames'] - 1) / dur if dur else 0, med * 1e6,
            dts[0] * 1e6 if dts else 0, dts[-1] * 1e6 if dts else 0,
            dts[int(len(dts) * .99)] * 1e6 if dts else 0))
        print('   noASDU', dict(s['noasdu']), 'tags', dict(s['tags']))
        print('   smpCnt max', s['smpcnt_max'], 'gaps', s['gaps'], 'back', s['back'], 'dups', s['dups'])
        print('   smpSynch', dict(s['smpsynch']), 'smpRate', dict(s['smprate']), 'confRev', dict(s['confrev']))
        print('   nch', dict(s['nch']), 'vlan', dict(s['vlan']), 'simbit', dict(s['simbit']), 'res', dict(s['res2']))
        print('   svLen', dict(s['svlen_ok']), 'prp', dict(s['prp']), 'lsdu', dict(s['lsdu']))
        print('   quality top', s['q'].most_common(6))
        for lan, seqs in s['seqnr_lan'].items():
            g = sum(1 for a, b in zip(seqs, seqs[1:]) if (b - a) % 65536 != 1)
            print('   prp lan %x seq gaps %d of %d' % (lan, g, len(seqs)))


if __name__ == '__main__':
    for p in sys.argv[1:]:
        main(p)
