# -*- coding: utf-8 -*-
"""稳健的 TCP 下行乱序/重复分类（区间合并法），用于校验收到的 pcap。

用法:
    python tcp_reorder_robust.py a.pcap [b.pcap ...]  [--json out.json]

对每条 TCP 流（有负载的包，按方向分组）维护"已收到的字节区间集合"：
  cont      交付位置正好接在已收连续区末尾（连续）
  jump      比已收连续区末尾更远 -> 提前到达，中间留下空洞
  late_new  落在已收字节区间之内但未被完全覆盖 -> 迟到补位（填洞/部分重叠）
  dup       完全落在已收区间内 -> 重复段
并给出：
  data_coverage_pct  已收区间并集 / 流总跨度（若抓包完整应接近 100%）
  holes / missing_bytes  跨度内始终没抓到的字节（用于判断是否抓包丢包）
  non_cont_pct  = (jump + late_new + dup) / 全部有载包
注意：该比例是"按抓到的段计"，抓包点段的聚合/拆分（GRO/LSO）会影响口径，
      比较不同抓包点的结果前先看 max_payload 与段长分布。
"""
import sys, json, struct, collections

def parse_pcap(path):
    d = open(path, 'rb').read()
    magic = d[:4]
    if magic == b'\xd4\xc3\xb2\xa1':
        end = '<'
    elif magic == b'\xa1\xb2\xc3\xd4':
        end = '>'
    else:
        raise SystemExit('not classic pcap: %s' % magic.hex())
    off = 24
    n = len(d)
    while off + 16 <= n:
        ts, tus, cl, ol = struct.unpack_from(end + 'IIII', d, off)
        off += 16
        pkt = d[off:off + cl]
        off += cl
        if len(pkt) < 34:
            continue
        et = struct.unpack_from('!H', pkt, 12)[0]
        ip = 14
        while et == 0x8100:
            et = struct.unpack_from('!H', pkt, ip + 2)[0]
            ip += 4
        if et != 0x0800:
            continue
        ihl = (pkt[ip] & 0x0f) * 4
        if pkt[ip + 9] != 6:
            continue
        tot = struct.unpack_from('!H', pkt, ip + 2)[0]
        tcp = ip + ihl
        doff = (pkt[tcp + 12] >> 4) * 4
        plen = tot - ihl - doff
        if plen <= 0:
            continue
        sport, dport = struct.unpack_from('!HH', pkt, tcp)
        seq = struct.unpack_from('!I', pkt, tcp + 4)[0]
        src = '.'.join(str(b) for b in pkt[ip + 12:ip + 16])
        dst = '.'.join(str(b) for b in pkt[ip + 16:ip + 20])
        yield ts + tus / 1e6, src, sport, dst, dport, seq, plen

class Flow:
    def __init__(self):
        self.iv = []      # merged intervals [(s,e)] sorted
        self.starts = []  # parallel starts for bisect
        self.cnt = collections.Counter()
        self.bytes = collections.Counter()
        self.pkts = 0
        self.t0 = None
        self.t1 = None
        self.minseq = None
        self.maxend = None
        self.maxpay = 0

    def feed(self, t, seq, ln):
        self.pkts += 1
        if self.t0 is None:
            self.t0 = t
        self.t1 = t
        if ln > self.maxpay:
            self.maxpay = ln
        e = seq + ln
        if self.minseq is None or seq < self.minseq:
            self.minseq = seq
        iv, st = self.iv, self.starts
        if not iv:
            cat = 'cont'
        else:
            i = _bisect_right(st, seq) - 1
            if i >= 0 and iv[i][1] >= e:      # 完全落在已收区间里
                cat = 'dup'
            elif seq > self.maxend:
                cat = 'jump'
            elif seq == self.maxend:
                cat = 'cont'
            else:
                cat = 'late_new'
        self.cnt[cat] += 1
        self.bytes[cat] += ln
        if self.maxend is None or e > self.maxend:
            self.maxend = e
        # merge [seq, e)
        j = _bisect_left(st, seq)
        lo, hi, ns, ne = j, j, seq, e
        if j > 0 and iv[j - 1][1] >= seq:
            lo = j - 1
            ns = iv[lo][0]
            ne = max(ne, iv[lo][1])
        while hi < len(iv) and iv[hi][0] <= ne:
            ne = max(ne, iv[hi][1])
            hi += 1
        if lo < hi:
            iv[lo:hi] = [(ns, ne)]
            st[lo:hi] = [ns]
        else:
            iv.insert(lo, (ns, ne))
            st.insert(lo, ns)

    def report(self):
        span = (self.maxend - self.minseq) if self.maxend else 0
        got = sum(b - a for a, b in self.iv)
        holes = sum(1 for k in range(1, len(self.iv)) if self.iv[k][0] > self.iv[k - 1][1])
        missing = span - got
        p = self.pkts or 1
        return {
            'pkts': self.pkts,
            'bytes': int(sum(self.bytes.values())),
            'dur': round((self.t1 - self.t0), 4) if self.t0 is not None else 0,
            'mbps': round(sum(self.bytes.values()) * 8 / max(1e-9, (self.t1 - self.t0)) / 1e6, 2) if self.t0 is not None else 0,
            'max_payload': self.maxpay,
            'cats': {k: {'pkts': self.cnt[k], 'pct': round(100.0 * self.cnt[k] / p, 2),
                         'bytes': int(self.bytes[k])} for k in ('cont', 'jump', 'late_new', 'dup')},
            'non_cont_pct': round(100.0 * (self.cnt['jump'] + self.cnt['late_new'] + self.cnt['dup']) / p, 2),
            'span_bytes': int(span),
            'missing_bytes': int(missing),
            'holes': int(holes),
            'data_coverage_pct': round(100.0 * got / span, 4) if span else 0.0,
        }

def _bisect_left(a, x):
    import bisect
    return bisect.bisect_left(a, x)

def _bisect_right(a, x):
    import bisect
    return bisect.bisect_right(a, x)

def analyze(path, min_pkts=50):
    flows = {}
    for t, src, sport, dst, dport, seq, plen in parse_pcap(path):
        k = (src, sport, dst, dport)
        f = flows.get(k)
        if f is None:
            f = flows[k] = Flow()
        f.feed(t, seq, plen)
    out = []
    for k, f in sorted(flows.items(), key=lambda kv: -kv[1].bytes.get('cont', 0) - sum(kv[1].bytes.values())):
        if f.pkts < min_pkts:
            continue
        r = f.report()
        r.update({'file': path, 'src': k[0], 'sport': k[1], 'dst': k[2], 'dport': k[3]})
        out.append(r)
    return out

if __name__ == '__main__':
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    res = []
    for p in args:
        res += analyze(p)
    txt = json.dumps(res, ensure_ascii=False, indent=1)
    if '--json' in sys.argv:
        out = sys.argv[sys.argv.index('--json') + 1]
        open(out, 'w', encoding='utf-8').write(txt)
        print('written', out)
    for r in res:
        print('%-44s %-15s:%-5d -> %-13s:%-5d  %6.1f Mbps  pkts=%-7d non_cont=%5.2f%% (jump %.2f late %.2f dup %.2f)  cov=%.3f%% holes=%d' % (
            r['file'].split('/')[-1][:44], r['src'], r['sport'], r['dst'], r['dport'], r['mbps'], r['pkts'],
            r['non_cont_pct'], r['cats']['jump']['pct'], r['cats']['late_new']['pct'], r['cats']['dup']['pct'],
            r['data_coverage_pct'], r['holes']))
