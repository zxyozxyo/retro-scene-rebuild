"""Info-ZIP-family deflate (zip 2.x deflate.c + trees.c), parameterised.

The matcher is the lazy one (deflate_slow): good/lazy/nice/chain with a hash of
`hash_bits` and a `wsize` window. Blocks end when the literal buffer is full
(`lit_bufsize` - 1 symbols) or early by Info-ZIP's TRUNCATE_BLOCK test every
4096 symbols. Each block is stored / static / dynamic exactly as trees.c
chooses, with Info-ZIP's window semantics (a stored block needs its bytes still
in the window).
"""
MIN_MATCH, MAX_MATCH = 3, 258
MIN_LOOKAHEAD = MAX_MATCH + MIN_MATCH + 1
TOO_FAR = 4096
L_CODES, D_CODES, BL_CODES = 286, 30, 19
LITERALS, END_BLOCK = 256, 256
MAX_BITS, MAX_BL_BITS = 15, 7
extra_lbits = [0]*8 + [1]*4 + [2]*4 + [3]*4 + [4]*4 + [5]*4 + [0]
extra_dbits = [0, 0, 0, 0] + [i // 2 for i in range(2, 28)]
extra_blbits = [0]*16 + [2, 3, 7]
bl_order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]

# length_code / dist_code tables as trees.c builds them
base_length = [0]*29
length_code = [0]*256
_l = 0
for _c in range(28):
    base_length[_c] = _l
    for _ in range(1 << extra_lbits[_c]):
        length_code[_l] = _c; _l += 1
length_code[_l - 1] = 28
base_dist = [0]*D_CODES
dist_code = [0]*512
_d = 0
for _c in range(16):
    base_dist[_c] = _d
    for _ in range(1 << extra_dbits[_c]):
        dist_code[_d] = _c; _d += 1
_d >>= 7
for _c in range(16, D_CODES):
    base_dist[_c] = _d << 7
    for _ in range(1 << (extra_dbits[_c] - 7)):
        dist_code[256 + _d] = _c; _d += 1


def d_code(dist):
    return dist_code[dist] if dist < 256 else dist_code[256 + (dist >> 7)]


def bi_reverse(code, ln):
    r = 0
    for _ in range(ln):
        r = (r << 1) | (code & 1); code >>= 1
    return r


def gen_codes(lens, max_code):
    bl_count = [0]*(MAX_BITS + 1)
    for n in range(max_code + 1):
        bl_count[lens[n]] += 1
    next_code = [0]*(MAX_BITS + 1)
    code = 0
    for bits in range(1, MAX_BITS + 1):
        code = (code + bl_count[bits - 1]) << 1
        next_code[bits] = code
    codes = [0]*len(lens)
    for n in range(max_code + 1):
        ln = lens[n]
        if ln:
            codes[n] = bi_reverse(next_code[ln], ln); next_code[ln] += 1
    return codes


# static trees
static_ltree_len = [8]*144 + [9]*112 + [7]*24 + [8]*8
static_ltree_code = gen_codes(static_ltree_len, 287)
static_dtree_len = [5]*D_CODES
static_dtree_code = [bi_reverse(n, 5) for n in range(D_CODES)]


class Bits:
    def __init__(self):
        self.out = bytearray(); self.buf = 0; self.n = 0

    def send(self, value, length):
        self.buf |= value << self.n; self.n += length
        while self.n >= 8:
            self.out.append(self.buf & 0xFF); self.buf >>= 8; self.n -= 8

    def windup(self):
        if self.n > 0:
            self.out.append(self.buf & 0xFF)
        self.buf = 0; self.n = 0

    def finish(self):
        self.windup(); return bytes(self.out)


def build_tree(freq, elems, max_length, stree_len=None, extra=None, extra_base=0):
    """trees.c build_tree + gen_bitlen. Returns (lens, max_code, opt_len_add, static_len_add)."""
    n_nodes = 2*elems + 1
    f = list(freq) + [0]*(n_nodes - len(freq))
    dad = [0]*n_nodes
    depth = [0]*n_nodes
    lens = [0]*n_nodes
    heap = [0]*(2*L_CODES + 2)
    heap_len = 0
    heap_max = 2*L_CODES + 1
    max_code = -1
    for n in range(elems):
        if f[n]:
            heap_len += 1; heap[heap_len] = n; max_code = n; depth[n] = 0
        else:
            lens[n] = 0
    opt_len = 0
    static_len = 0
    while heap_len < 2:
        if max_code < 2:
            max_code += 1; new = max_code
        else:
            new = 0
        heap_len += 1; heap[heap_len] = new
        f[new] = 1; depth[new] = 0; opt_len -= 1
        if stree_len is not None:
            static_len -= stree_len[new]

    def smaller(a, b):
        return f[a] < f[b] or (f[a] == f[b] and depth[a] <= depth[b])

    def pqdownheap(k):
        v = heap[k]
        j = k << 1
        while j <= heap_len:
            if j < heap_len and smaller(heap[j + 1], heap[j]):
                j += 1
            if smaller(v, heap[j]):
                break
            heap[k] = heap[j]; k = j; j <<= 1
        heap[k] = v

    for n in range(heap_len // 2, 0, -1):
        pqdownheap(n)
    node = elems
    while True:
        n = heap[1]; heap[1] = heap[heap_len]; heap_len -= 1; pqdownheap(1)
        m = heap[1]
        heap_max -= 1; heap[heap_max] = n
        heap_max -= 1; heap[heap_max] = m
        f[node] = f[n] + f[m]
        depth[node] = max(depth[n], depth[m]) + 1
        dad[n] = dad[m] = node
        heap[1] = node; node += 1
        pqdownheap(1)
        if heap_len < 2:
            break
    heap_max -= 1; heap[heap_max] = heap[1]

    # gen_bitlen
    bl_count = [0]*(MAX_BITS + 1)
    lens[heap[heap_max]] = 0
    overflow = 0
    h = heap_max + 1
    while h < 2*L_CODES + 1:          # HEAP_SIZE
        n = heap[h]
        bits = lens[dad[n]] + 1
        if bits > max_length:
            bits = max_length; overflow += 1
        lens[n] = bits
        if n > max_code:
            h += 1; continue
        bl_count[bits] += 1
        xbits = extra[n - extra_base] if (extra is not None and n >= extra_base) else 0
        fr = f[n]
        opt_len += fr*(bits + xbits)
        if stree_len is not None:
            static_len += fr*(stree_len[n] + xbits)
        h += 1
    if overflow:
        while True:
            bits = max_length - 1
            while bl_count[bits] == 0:
                bits -= 1
            bl_count[bits] -= 1
            bl_count[bits + 1] += 2
            bl_count[max_length] -= 1
            overflow -= 2
            if overflow <= 0:
                break
        h = 2*L_CODES + 1                 # HEAP_SIZE
        for bits in range(max_length, 0, -1):
            n = bl_count[bits]
            while n != 0:
                h -= 1
                m = heap[h]
                if m > max_code:
                    continue
                if lens[m] != bits:
                    opt_len += (bits - lens[m])*f[m]
                    lens[m] = bits
                n -= 1
    return lens[:elems], max_code, opt_len, static_len


def scan_tree(lens, max_code, bl_freq):
    prevlen = -1
    nextlen = lens[0]
    count = 0
    max_count, min_count = (7, 4) if nextlen else (138, 3)
    ext = lens[:max_code + 1] + [0xFFFF]
    for n in range(max_code + 1):
        curlen = nextlen; nextlen = ext[n + 1]
        count += 1
        if count < max_count and curlen == nextlen:
            continue
        elif count < min_count:
            bl_freq[curlen] += count
        elif curlen != 0:
            if curlen != prevlen:
                bl_freq[curlen] += 1
            bl_freq[16] += 1
        elif count <= 10:
            bl_freq[17] += 1
        else:
            bl_freq[18] += 1
        count = 0; prevlen = curlen
        if nextlen == 0:
            max_count, min_count = 138, 3
        elif curlen == nextlen:
            max_count, min_count = 6, 3
        else:
            max_count, min_count = 7, 4


def send_tree(bw, lens, max_code, bl_len, bl_code):
    prevlen = -1
    nextlen = lens[0]
    count = 0
    max_count, min_count = (7, 4) if nextlen else (138, 3)
    ext = lens[:max_code + 1] + [0xFFFF]

    def sc(c):
        bw.send(bl_code[c], bl_len[c])
    for n in range(max_code + 1):
        curlen = nextlen; nextlen = ext[n + 1]
        count += 1
        if count < max_count and curlen == nextlen:
            continue
        elif count < min_count:
            for _ in range(count):
                sc(curlen)
        elif curlen != 0:
            if curlen != prevlen:
                sc(curlen); count -= 1
            sc(16); bw.send(count - 3, 2)
        elif count <= 10:
            sc(17); bw.send(count - 3, 3)
        else:
            sc(18); bw.send(count - 11, 7)
        count = 0; prevlen = curlen
        if nextlen == 0:
            max_count, min_count = 138, 3
        elif curlen == nextlen:
            max_count, min_count = 6, 3
        else:
            max_count, min_count = 7, 4


def flush_block(bw, data, toks, buf_ok, block_start, stored_len, eof, lfreq, dfreq):
    llens, lmax, l_opt, l_stat = build_tree(lfreq, L_CODES, MAX_BITS, static_ltree_len, extra_lbits, LITERALS + 1)
    dlens, dmax, d_opt, d_stat = build_tree(dfreq, D_CODES, MAX_BITS, static_dtree_len, extra_dbits, 0)
    opt_len = l_opt + d_opt
    static_len = l_stat + d_stat
    # build_bl_tree
    blf = [0]*BL_CODES
    scan_tree(llens + [0], lmax, blf)
    scan_tree(dlens + [0], dmax, blf)
    bllens, _blmax, bl_opt, _ = build_tree(blf, BL_CODES, MAX_BL_BITS, None, extra_blbits, 0)
    opt_len += bl_opt
    max_blindex = BL_CODES - 1
    while max_blindex >= 3 and bllens[bl_order[max_blindex]] == 0:
        max_blindex -= 1
    opt_len += 3*(max_blindex + 1) + 5 + 5 + 4
    opt_lenb = (opt_len + 3 + 7) >> 3
    static_lenb = (static_len + 3 + 7) >> 3
    if static_lenb <= opt_lenb:
        opt_lenb = static_lenb
    if stored_len + 4 <= opt_lenb and buf_ok:
        bw.send((0 << 1) + eof, 3)
        bw.windup()
        bw.send(stored_len & 0xFFFF, 16); bw.send((~stored_len) & 0xFFFF, 16)
        bw.out += data[block_start:block_start + stored_len]
        return "S"
    if static_lenb == opt_lenb:
        bw.send((1 << 1) + eof, 3)
        compress(bw, toks, static_ltree_len, static_ltree_code, static_dtree_len, static_dtree_code)
        return "F"
    bw.send((2 << 1) + eof, 3)
    lcodes, dcodes, blcodes = lmax + 1, dmax + 1, max_blindex + 1
    bw.send(lcodes - 257, 5); bw.send(dcodes - 1, 5); bw.send(blcodes - 4, 4)
    for r in range(blcodes):
        bw.send(bllens[bl_order[r]], 3)
    blcode = gen_codes(bllens, BL_CODES - 1)
    send_tree(bw, llens + [0], lcodes - 1, bllens, blcode)
    send_tree(bw, dlens + [0], dcodes - 1, bllens, blcode)
    compress(bw, toks, llens, gen_codes(llens, lmax), dlens, gen_codes(dlens, dmax))
    return "D"


def compress(bw, toks, llen, lcode, dlen, dcode):
    for t in toks:
        if t[0] == 0:                       # literal
            c = t[1]; bw.send(lcode[c], llen[c])
        else:
            dist, lc = t[0], t[1]
            code = length_code[lc]
            bw.send(lcode[code + LITERALS + 1], llen[code + LITERALS + 1])
            eb = extra_lbits[code]
            if eb:
                bw.send(lc - base_length[code], eb)
            dist -= 1
            code = d_code(dist)
            bw.send(dcode[code], dlen[code])
            eb = extra_dbits[code]
            if eb:
                bw.send(dist - base_dist[code], eb)
    bw.send(lcode[END_BLOCK], llen[END_BLOCK])


def deflate(data, good, lazy, nice, chain, hash_bits=15, wsize=32768, lit_bufsize=0x8000,
            dist_bufsize=None, level=6, truncate=True, too_far=True, init_read_full=True, trace=None):
    data = bytes(data)
    n = len(data)
    dist_bufsize = dist_bufsize or lit_bufsize
    hmask = (1 << hash_bits) - 1
    hshift = (hash_bits + MIN_MATCH - 1) // MIN_MATCH
    max_dist = wsize - MIN_LOOKAHEAD
    head = {}
    prev = {}
    bw = Bits()
    # window emulation: base = absolute offset of window[0]
    base = 0
    filled = min(n, 2*wsize if init_read_full else wsize)
    eof = filled == n and False

    def fill(s):
        nonlocal base, filled, eof
        while filled - s < MIN_LOOKAHEAD and not eof:
            if s - base >= wsize + max_dist:
                base += wsize
            nf = min(n, base + 2*wsize)
            if nf == filled:
                eof = True
            else:
                filled = nf

    fill(0)
    # block state
    toks = []
    lfreq = [0]*(L_CODES + 2); lfreq[END_BLOCK] = 1
    dfreq = [0]*D_CODES
    last_dist = 0
    block_start = 0
    kinds = []

    def tally(dist, lc, s):
        nonlocal last_dist
        if dist == 0:
            toks.append((0, lc)); lfreq[lc] += 1
        else:
            toks.append((dist, lc))
            lfreq[length_code[lc] + LITERALS + 1] += 1
            dfreq[d_code(dist - 1)] += 1
            last_dist += 1
        last_lit = len(toks)
        if truncate and level > 2 and (last_lit & 0xFFF) == 0:
            out_length = last_lit*8
            in_length = s - block_start
            for dc in range(D_CODES):
                out_length += dfreq[dc]*(5 + extra_dbits[dc])
            out_length >>= 3
            if last_dist < last_lit // 2 and out_length < in_length // 2:
                return True
        return last_lit == lit_bufsize - 1 or last_dist == dist_bufsize

    def do_flush(s, final):
        nonlocal toks, lfreq, dfreq, last_dist, block_start
        k = flush_block(bw, data, toks, block_start >= base, block_start, s - block_start, final, lfreq, dfreq)
        kinds.append(f"{k}{len(toks)}")
        toks = []; lfreq = [0]*(L_CODES + 2); lfreq[END_BLOCK] = 1; dfreq = [0]*D_CODES; last_dist = 0
        block_start = s

    h = 0
    if n >= 2:
        h = ((data[0] << hshift) ^ data[1]) & hmask

    def insert(s):
        nonlocal h
        c = data[s + 2] if s + 2 < n else 0
        h = ((h << hshift) ^ c) & hmask
        hh = head.get(h, 0)
        prev[s & (wsize - 1)] = hh
        head[h] = s
        return hh

    def longest(s, cur, prev_len):
        ch = chain
        best = prev_len
        best_start = -1
        lim = s - max_dist if s > max_dist else 0
        nm = nice
        if prev_len >= good:
            ch >>= 2
        look = n - s
        maxl = min(MAX_MATCH, look)
        while True:
            if best < maxl and data[cur + best] == data[s + best] and data[cur] == data[s]:
                l = 0
                while l < maxl and data[cur + l] == data[s + l]:
                    l += 1
                if l > best:
                    best = l; best_start = cur
                    if l >= nm:
                        break
            nxt = prev.get(cur & (wsize - 1), 0)
            ch -= 1
            if nxt <= lim or ch == 0 or nxt >= cur:
                break
            cur = nxt
        return best, best_start

    s = 0
    match_len = MIN_MATCH - 1
    match_start = 0
    avail = False
    while s < n:
        hh = insert(s)
        prev_len, prev_match = match_len, match_start
        match_len = MIN_MATCH - 1
        if hh != 0 and prev_len < lazy and s - hh <= max_dist:
            ml, ms = longest(s, hh, prev_len)
            if ms >= 0:
                match_len, match_start = ml, ms
            else:
                match_len = prev_len if prev_len >= MIN_MATCH else MIN_MATCH - 1
                match_start = prev_match
            if match_len > n - s:
                match_len = n - s
            if too_far and match_len == MIN_MATCH and s - match_start > TOO_FAR:
                match_len = MIN_MATCH - 1
        if prev_len >= MIN_MATCH and match_len <= prev_len:
            flush = tally(s - 1 - prev_match, prev_len - MIN_MATCH, s)
            for _ in range(prev_len - 2):
                s += 1
                if s < n:
                    insert(s)
            avail = False
            match_len = MIN_MATCH - 1
            s += 1
            if flush:
                do_flush(s, 0)
        elif avail:
            if tally(0, data[s - 1], s):
                do_flush(s, 0)
            s += 1
        else:
            avail = True
            s += 1
        fill(s)
    if avail:
        tally(0, data[s - 1], s)
    do_flush(s, 1)
    if trace is not None:
        trace.extend(kinds)
    return bw.finish()


# ── fitting: which Info-ZIP-family settings made a given stream ────────────
#
# The 1996-2000 PC 0day zips hold members no PKZIP and no zlib setting makes:
# group installers, ACE/RAR DLLs, crack archives. Their streams are Info-ZIP
# deflate.c / trees.c -- the 32767/16383/8191-symbol blocks, TRUNCATE_BLOCK's
# 4096-multiple early cuts, position 0 never matched (NIL = 0) -- but with
# matcher tables and buffer sizes that no zip.exe on hand reproduces (16-bit
# builds with a 16 KB window, a "level 5" with a long nice length, a level 9
# with a 16 KB literal buffer). Measured 2026-12-06: the encoder above is
# byte-identical to Info-ZIP Zip 2.0 itself at -5/-6/-9, and with fitted
# settings it reproduces the MYTH/DYNASTY/PDM installer streams exactly.
#
# A fit reads the original's token stream (literal / length+distance) and
# replays the matcher with each candidate setting, stopping at the first token
# that differs -- a wrong setting fails within a few hundred tokens, so the
# search is cheap -- then only the survivors are encoded in full and compared
# byte for byte.

_LB = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
       131, 163, 195, 227, 258]
_DB = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
       2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577]


def _decode_table(lengths):
    """{(len, code): symbol} for canonical Huffman code lengths."""
    bl = [0]*16
    for ln in lengths:
        if ln:
            bl[ln] += 1
    nxt = [0]*16
    code = 0
    for b in range(1, 16):
        code = (code + bl[b - 1]) << 1
        nxt[b] = code
    tab = {}
    for sym, ln in enumerate(lengths):
        if ln:
            tab[(ln, nxt[ln])] = sym
            nxt[ln] += 1
    return tab


def read_tokens(raw, max_tokens=None):
    """The token stream of a raw deflate stream: ('L',) for a literal,
    ('M', length, distance) for a match, ('E',) at each block end and
    ('S', n) for a stored block of n bytes. Stops after max_tokens symbols
    (a fit only needs the first blocks to rule a setting out)."""
    pos = [0]
    nbits = len(raw)*8

    def bits(n):
        p = pos[0]
        if p + n > nbits:
            raise ValueError("truncated deflate stream")
        v = 0
        for i in range(n):
            v |= ((raw[(p + i) >> 3] >> ((p + i) & 7)) & 1) << i
        pos[0] = p + n
        return v

    def dec(tab):
        c = ln = 0
        while True:
            c = (c << 1) | bits(1)
            ln += 1
            s = tab.get((ln, c))
            if s is not None:
                return s
            if ln > 15:
                raise ValueError("bad Huffman code")
    out = []
    count = 0
    order = bl_order
    fixed_l = _decode_table(static_ltree_len)
    fixed_d = _decode_table([5]*30)
    while True:
        fin = bits(1)
        t = bits(2)
        if t == 0:
            pos[0] = (pos[0] + 7) & ~7
            n = bits(16)
            bits(16)
            pos[0] += 8*n
            out.append(('S', n))
        elif t == 3:
            raise ValueError("reserved block type")
        else:
            if t == 1:
                lt, dt = fixed_l, fixed_d
            else:
                hl = bits(5) + 257
                hd = bits(5) + 1
                hc = bits(4) + 4
                cl = [0]*19
                for i in range(hc):
                    cl[order[i]] = bits(3)
                ct = _decode_table(cl)
                lens = []
                while len(lens) < hl + hd:
                    s = dec(ct)
                    if s < 16:
                        lens.append(s)
                    elif s == 16:
                        lens += [lens[-1]]*(3 + bits(2))
                    elif s == 17:
                        lens += [0]*(3 + bits(3))
                    else:
                        lens += [0]*(11 + bits(7))
                lt = _decode_table(lens[:hl])
                dt = _decode_table(lens[hl:])
            while True:
                s = dec(lt)
                if s < 256:
                    out.append(('L',))
                elif s == 256:
                    out.append(('E',))
                    break
                else:
                    ln = _LB[s - 257] + bits(extra_lbits[s - 257])
                    d = dec(dt)
                    out.append(('M', ln, _DB[d] + bits(extra_dbits[d])))
                count += 1
                if max_tokens and count >= max_tokens:
                    return out
        if fin:
            return out


def tokens_agree(data, ref, good, lazy, nice, chain, hash_bits=15, wsize=32768):
    """How many tokens the lazy matcher with these settings shares with `ref`
    before the first difference (a stored block's tokens are unknown, so only
    its byte span is checked). Returns (agreed, complete)."""
    n = len(data)
    hmask = (1 << hash_bits) - 1
    hshift = (hash_bits + MIN_MATCH - 1) // MIN_MATCH
    max_dist = wsize - MIN_LOOKAHEAD
    head = {}
    prev = {}
    st = {"ri": 0, "skip": None, "n": 0}

    def emit(t):
        ri = st["ri"]
        while ri < len(ref) and ref[ri][0] == 'E':
            ri += 1
        if ri >= len(ref):
            st["ri"] = ri
            return False
        r = ref[ri]
        if r[0] == 'S':
            if st["skip"] is None:
                st["skip"] = r[1]
            st["skip"] -= 1 if t[0] == 'L' else t[1]
            if st["skip"] < 0:
                return False
            if st["skip"] == 0:
                st["skip"] = None
                ri += 1
        elif r != t:
            st["ri"] = ri
            return False
        else:
            ri += 1
        st["ri"] = ri
        st["n"] += 1
        return True
    h = ((data[0] << hshift) ^ data[1]) & hmask if n >= 2 else 0

    def insert(s):
        nonlocal h
        h = ((h << hshift) ^ (data[s + 2] if s + 2 < n else 0)) & hmask
        hh = head.get(h, 0)
        prev[s & (wsize - 1)] = hh
        head[h] = s
        return hh

    def longest(s, cur, prev_len):
        ch = chain
        best = prev_len
        best_start = -1
        lim = s - max_dist if s > max_dist else 0
        if prev_len >= good:
            ch >>= 2
        maxl = min(MAX_MATCH, n - s)
        while True:
            if best < maxl and data[cur + best] == data[s + best] and data[cur] == data[s]:
                ln = 0
                while ln < maxl and data[cur + ln] == data[s + ln]:
                    ln += 1
                if ln > best:
                    best = ln
                    best_start = cur
                    if ln >= nice:
                        break
            nxt = prev.get(cur & (wsize - 1), 0)
            ch -= 1
            if nxt <= lim or ch == 0 or nxt >= cur:
                break
            cur = nxt
        return best, best_start

    s = 0
    match_len = MIN_MATCH - 1
    match_start = 0
    avail = False
    while s < n:
        hh = insert(s)
        prev_len, prev_match = match_len, match_start
        match_len = MIN_MATCH - 1
        if hh != 0 and prev_len < lazy and s - hh <= max_dist:
            ml, ms = longest(s, hh, prev_len)
            if ms >= 0:
                match_len, match_start = ml, ms
                if match_len > n - s:
                    match_len = n - s
                if match_len == MIN_MATCH and s - match_start > TOO_FAR:
                    match_len = MIN_MATCH - 1
        if prev_len >= MIN_MATCH and match_len <= prev_len:
            if not emit(('M', prev_len, s - 1 - prev_match)):
                return st["n"], False
            for _ in range(prev_len - 2):
                s += 1
                if s < n:
                    insert(s)
            avail = False
            match_len = MIN_MATCH - 1
            s += 1
        elif avail:
            if not emit(('L',)):
                return st["n"], False
            s += 1
        else:
            avail = True
            s += 1
        if st["ri"] >= len(ref):
            return st["n"], True            # ref was cut short (max_tokens)
    if avail and not emit(('L',)):
        return st["n"], False
    return st["n"], True


# Settings seen in the PC 0day corpus first, then Info-ZIP's own table.
PROFILE_MATCHERS = [(8, 16, 128, 32), (8, 32, 128, 64), (32, 258, 258, 4096), (8, 16, 128, 128),
                    (4, 4, 16, 16), (8, 16, 32, 32), (8, 32, 128, 256), (32, 128, 258, 1024)]
GEOMETRIES = [(15, 32768), (14, 16384), (13, 16384), (14, 32768), (13, 8192)]
LIT_BUFSIZES = [0x8000, 0x4000, 0x2000, 0x1000]


def label_of(p):
    return ("izdeflate g{good} l{lazy} n{nice} c{chain} h{hash_bits} w{wsize} b{lit_bufsize}"
            .format(**p) + ("" if p.get("init_read_full", True) else " r0"))


def params_of_label(label):
    """Inverse of label_of (recipes learned in the index store only the label)."""
    ks = {"g": "good", "l": "lazy", "n": "nice", "c": "chain", "h": "hash_bits",
          "w": "wsize", "b": "lit_bufsize", "r": "init_read_full"}
    p = {"init_read_full": True}
    for tok in label.split()[1:]:
        k = ks.get(tok[0])
        if k:
            p[k] = int(tok[1:]) if k != "init_read_full" else tok[1:] != "0"
    return p


def recipe(p):
    return {"impl": "izdeflate", "label": label_of(p), "params": dict(p)}


def encode(data, p):
    q = dict(p)
    return deflate(data, q.pop("good"), q.pop("lazy"), q.pop("nice"), q.pop("chain"), **q)


def fit(data, raw, wide=True, max_tokens=70000, deadline=None, stop=None):
    """Settings that reproduce `raw` from `data` exactly, as a recipe, or None."""
    import itertools, time
    if len(data) < 3:
        return None
    try:
        ref = read_tokens(raw, max_tokens)
    except (ValueError, IndexError):
        return None
    cands = [PROFILE_MATCHERS]
    if wide:
        cands.append([m for m in itertools.product(
            [4, 8, 16, 32], [4, 8, 16, 32, 64, 128, 258], [16, 32, 64, 128, 258],
            [4, 8, 16, 32, 64, 128, 256, 1024, 4096]) if m not in PROFILE_MATCHERS])
    for group in cands:
        any_fit = False
        for (hb, ws), m in itertools.product(GEOMETRIES, group):
            if (stop and stop()) or (deadline and time.monotonic() > deadline):
                return None
            _n, ok = tokens_agree(data, ref, *m, hash_bits=hb, wsize=ws)
            if not ok:
                continue
            # Encode at once: an all-stored stream (an ACE/RAR volume) agrees
            # with every matcher, so testing them all first costs a full
            # replay each for nothing.
            any_fit = True
            for lit in LIT_BUFSIZES:
                for full in (True, False):
                    p = {"good": m[0], "lazy": m[1], "nice": m[2], "chain": m[3],
                         "hash_bits": hb, "wsize": ws, "lit_bufsize": lit,
                         "init_read_full": full}
                    if encode(data, p) == raw:
                        return recipe(p)
        if any_fit:
            return None
    return None
