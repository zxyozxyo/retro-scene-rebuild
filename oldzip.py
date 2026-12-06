"""Decoders for the PKZIP 1.x methods: Shrink (1) and Implode (6).

Only to READ such members -- the website export judges whether a carried
member is plain text (an nfo / diz) by what it unpacks to, and the 1990s
zips keep those in Shrink or Implode. Nothing here can make these streams.

Implode's flags (dictionary size, literal tree present) live in the local
header, which the manifest does not keep, so explode() tries the four
combinations and keeps the one whose output has the member's size and CRC.
"""
import zlib


class _Bits:
    def __init__(self, b):
        self.b = b
        self.p = 0
        self.n = len(b) * 8

    def get(self, k):
        v = 0
        p = self.p
        for i in range(k):
            q = p + i
            if q < self.n:
                v |= ((self.b[q >> 3] >> (q & 7)) & 1) << i
        self.p = p + k
        return v


def unshrink(data: bytes, size: int) -> bytes:
    """PKZIP Shrink: LZW, 9..13-bit codes, code 256 = control (1: wider codes,
    2: partial clear -- free every code that is no other code's prefix)."""
    br = _Bits(data)
    MAXC = 8192
    prefix = [-1] * MAXC
    suffix = [0] * MAXC
    used = [False] * MAXC
    for i in range(256):
        suffix[i] = i
        used[i] = True
    used[256] = True
    codesize = 9
    out = bytearray()
    old = br.get(codesize)
    if br.p > br.n:
        return bytes(out)
    out.append(old & 0xFF)
    fin = old
    free = 257
    while len(out) < size and br.p < br.n:
        code = br.get(codesize)
        if code == 256:
            sub = br.get(codesize)
            if sub == 1:
                codesize += 1
            elif sub == 2:
                # partial clear
                isprefix = [False] * MAXC
                for c in range(257, MAXC):
                    if used[c] and prefix[c] >= 257:
                        isprefix[prefix[c]] = True
                for c in range(257, MAXC):
                    if not isprefix[c]:
                        used[c] = False
                        prefix[c] = -1
                free = 257
                while free < MAXC and used[free]:
                    free += 1
            continue
        incode = code
        stack = bytearray()
        if not used[code]:
            # KwKwK: the code being defined right now
            stack.append(fin)
            code = old
        while code >= 257:
            stack.append(suffix[code])
            code = prefix[code]
        fin = code
        stack.append(code)
        stack.reverse()
        out += stack
        if free < MAXC:
            prefix[free] = old
            suffix[free] = fin
            used[free] = True
            free += 1
            while free < MAXC and used[free]:
                free += 1
        old = incode
    return bytes(out[:size])


def _read_sf_tree(br, nsym):
    """Implode's Shannon-Fano tree: a byte count, then (count-1, bitlen-1)
    nibble pairs. Returns {(len, code): symbol}; _sf_dec reads the code
    one bit at a time, complemented."""
    nbytes = br.get(8) + 1
    lens = []
    for _ in range(nbytes):
        b = br.get(8)
        lens += [(b & 0x0F) + 1] * ((b >> 4) + 1)
    lens = (lens + [0] * nsym)[:nsym]
    # Info-ZIP explode.c hands these lengths to huft_build -- the same
    # canonical code inflate uses -- and reads the input bits complemented.
    bl = [0] * 17
    for ln in lens:
        if ln:
            bl[ln] += 1
    nxt = [0] * 17
    code = 0
    for k in range(1, 17):
        code = (code + bl[k - 1]) << 1
        nxt[k] = code
    tab = {}
    for sym, ln in enumerate(lens):
        if ln:
            tab[(ln, nxt[ln])] = sym
            nxt[ln] += 1
    return tab


def _sf_dec(br, tab):
    c = 0
    for ln in range(1, 17):
        c = (c << 1) | (br.get(1) ^ 1)
        s = tab.get((ln, c))
        if s is not None:
            return s
    raise ValueError("bad Shannon-Fano code")


def _explode(data, size, big_dict, lit_tree):
    br = _Bits(data)
    lt = _read_sf_tree(br, 256) if lit_tree else None
    ln_t = _read_sf_tree(br, 64)
    ds_t = _read_sf_tree(br, 64)
    low = 7 if big_dict else 6
    minlen = 3 if lit_tree else 2
    out = bytearray()
    while len(out) < size:
        if br.p >= br.n + 64:
            raise ValueError("ran off the stream")
        if br.get(1):
            out.append(_sf_dec(br, lt) if lt else br.get(8))
        else:
            d = br.get(low)
            d |= _sf_dec(br, ds_t) << low
            d += 1
            n = _sf_dec(br, ln_t)
            if n == 63:
                n += br.get(8)
            n += minlen
            for _ in range(n):
                j = len(out) - d
                out.append(out[j] if j >= 0 else 0)
    return bytes(out[:size])


def explode(data: bytes, size: int, crc: int | None = None, flags: int | None = None) -> bytes:
    combos = ([(bool(flags & 2), bool(flags & 4))] if flags is not None
              else [(True, True), (True, False), (False, True), (False, False)])
    last = None
    for big, lit in combos:
        try:
            out = _explode(data, size, big, lit)
        except (ValueError, IndexError, KeyError) as e:
            last = e
            continue
        if crc is None or (zlib.crc32(out) & 0xFFFFFFFF) == crc:
            return out
    raise ValueError(f"cannot explode this member ({last or 'CRC mismatch'})")


def decompress(method: int, data: bytes, size: int, crc: int | None = None) -> bytes:
    if method == 0:
        return data
    if method == 8:
        return zlib.decompress(data, -15)
    if method == 1:
        out = unshrink(data, size)
        if crc is not None and (zlib.crc32(out) & 0xFFFFFFFF) != crc:
            raise ValueError("unshrink CRC mismatch")
        return out
    if method == 6:
        return explode(data, size, crc)
    raise ValueError(f"zip method {method} not supported")
