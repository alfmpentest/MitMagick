# ── mitmagick/disassemble.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# WebAssembly disassembler — a .wasm binary → WAT (WebAssembly text) listing,
# the way `wasm2wat` does, so a captured .wasm response can be read statically.
# Pure (no execution, no third-party tools): it decodes the module's sections and
# every function body's opcodes, and lifts the data section + any ASCII runs so a
# hidden string (e.g. a flag check in picoCTF's "Some Assembly Required") is
# right there. Nothing here runs the module; it only reads the bytes.
# ─────────────────────────────────────────────
import struct as _struct

WASM_MAGIC = b'\x00asm'


class WasmError(ValueError):
    """Raised when the bytes are not a well-formed WebAssembly module."""


def is_wasm(data) -> bool:
    """True when `data` starts with the WebAssembly magic (`\\0asm`)."""
    return bool(data) and bytes(data[:4]) == WASM_MAGIC


# ── value / block types ──────────────────────────────────────────────
_VALTYPES = {0x7F: 'i32', 0x7E: 'i64', 0x7D: 'f32', 0x7C: 'f64',
             0x7B: 'v128', 0x70: 'funcref', 0x6F: 'externref'}
_SECTION_NAMES = {0: 'custom', 1: 'type', 2: 'import', 3: 'function',
                  4: 'table', 5: 'memory', 6: 'global', 7: 'export',
                  8: 'start', 9: 'element', 10: 'code', 11: 'data',
                  12: 'datacount'}
_EXTERN_KINDS = {0: 'func', 1: 'table', 2: 'memory', 3: 'global'}

# ── opcode tables ────────────────────────────────────────────────────
# Simple opcodes with no immediate operands (numeric / comparison / conversion /
# reference / parametric), byte → mnemonic.
_SIMPLE = {
    0x00: 'unreachable', 0x01: 'nop', 0x0F: 'return',
    0x1A: 'drop', 0x1B: 'select',
    0x45: 'i32.eqz', 0x46: 'i32.eq', 0x47: 'i32.ne', 0x48: 'i32.lt_s',
    0x49: 'i32.lt_u', 0x4A: 'i32.gt_s', 0x4B: 'i32.gt_u', 0x4C: 'i32.le_s',
    0x4D: 'i32.le_u', 0x4E: 'i32.ge_s', 0x4F: 'i32.ge_u',
    0x50: 'i64.eqz', 0x51: 'i64.eq', 0x52: 'i64.ne', 0x53: 'i64.lt_s',
    0x54: 'i64.lt_u', 0x55: 'i64.gt_s', 0x56: 'i64.gt_u', 0x57: 'i64.le_s',
    0x58: 'i64.le_u', 0x59: 'i64.ge_s', 0x5A: 'i64.ge_u',
    0x5B: 'f32.eq', 0x5C: 'f32.ne', 0x5D: 'f32.lt', 0x5E: 'f32.gt',
    0x5F: 'f32.le', 0x60: 'f32.ge',
    0x61: 'f64.eq', 0x62: 'f64.ne', 0x63: 'f64.lt', 0x64: 'f64.gt',
    0x65: 'f64.le', 0x66: 'f64.ge',
    0x67: 'i32.clz', 0x68: 'i32.ctz', 0x69: 'i32.popcnt', 0x6A: 'i32.add',
    0x6B: 'i32.sub', 0x6C: 'i32.mul', 0x6D: 'i32.div_s', 0x6E: 'i32.div_u',
    0x6F: 'i32.rem_s', 0x70: 'i32.rem_u', 0x71: 'i32.and', 0x72: 'i32.or',
    0x73: 'i32.xor', 0x74: 'i32.shl', 0x75: 'i32.shr_s', 0x76: 'i32.shr_u',
    0x77: 'i32.rotl', 0x78: 'i32.rotr',
    0x79: 'i64.clz', 0x7A: 'i64.ctz', 0x7B: 'i64.popcnt', 0x7C: 'i64.add',
    0x7D: 'i64.sub', 0x7E: 'i64.mul', 0x7F: 'i64.div_s', 0x80: 'i64.div_u',
    0x81: 'i64.rem_s', 0x82: 'i64.rem_u', 0x83: 'i64.and', 0x84: 'i64.or',
    0x85: 'i64.xor', 0x86: 'i64.shl', 0x87: 'i64.shr_s', 0x88: 'i64.shr_u',
    0x89: 'i64.rotl', 0x8A: 'i64.rotr',
    0x8B: 'f32.abs', 0x8C: 'f32.neg', 0x8D: 'f32.ceil', 0x8E: 'f32.floor',
    0x8F: 'f32.trunc', 0x90: 'f32.nearest', 0x91: 'f32.sqrt', 0x92: 'f32.add',
    0x93: 'f32.sub', 0x94: 'f32.mul', 0x95: 'f32.div', 0x96: 'f32.min',
    0x97: 'f32.max', 0x98: 'f32.copysign',
    0x99: 'f64.abs', 0x9A: 'f64.neg', 0x9B: 'f64.ceil', 0x9C: 'f64.floor',
    0x9D: 'f64.trunc', 0x9E: 'f64.nearest', 0x9F: 'f64.sqrt', 0xA0: 'f64.add',
    0xA1: 'f64.sub', 0xA2: 'f64.mul', 0xA3: 'f64.div', 0xA4: 'f64.min',
    0xA5: 'f64.max', 0xA6: 'f64.copysign',
    0xA7: 'i32.wrap_i64', 0xA8: 'i32.trunc_f32_s', 0xA9: 'i32.trunc_f32_u',
    0xAA: 'i32.trunc_f64_s', 0xAB: 'i32.trunc_f64_u', 0xAC: 'i64.extend_i32_s',
    0xAD: 'i64.extend_i32_u', 0xAE: 'i64.trunc_f32_s', 0xAF: 'i64.trunc_f32_u',
    0xB0: 'i64.trunc_f64_s', 0xB1: 'i64.trunc_f64_u', 0xB2: 'f32.convert_i32_s',
    0xB3: 'f32.convert_i32_u', 0xB4: 'f32.convert_i64_s',
    0xB5: 'f32.convert_i64_u', 0xB6: 'f32.demote_f64', 0xB7: 'f64.convert_i32_s',
    0xB8: 'f64.convert_i32_u', 0xB9: 'f64.convert_i64_s',
    0xBA: 'f64.convert_i64_u', 0xBB: 'f64.promote_f32',
    0xBC: 'i32.reinterpret_f32', 0xBD: 'i64.reinterpret_f64',
    0xBE: 'f32.reinterpret_i32', 0xBF: 'f64.reinterpret_i64',
    0xC0: 'i32.extend8_s', 0xC1: 'i32.extend16_s', 0xC2: 'i64.extend8_s',
    0xC3: 'i64.extend16_s', 0xC4: 'i64.extend32_s',
    0xD1: 'ref.is_null',
}
# Memory load/store opcodes (each takes a memarg: align + offset), byte → name.
_MEMOP = {
    0x28: 'i32.load', 0x29: 'i64.load', 0x2A: 'f32.load', 0x2B: 'f64.load',
    0x2C: 'i32.load8_s', 0x2D: 'i32.load8_u', 0x2E: 'i32.load16_s',
    0x2F: 'i32.load16_u', 0x30: 'i64.load8_s', 0x31: 'i64.load8_u',
    0x32: 'i64.load16_s', 0x33: 'i64.load16_u', 0x34: 'i64.load32_s',
    0x35: 'i64.load32_u', 0x36: 'i32.store', 0x37: 'i64.store',
    0x38: 'f32.store', 0x39: 'f64.store', 0x3A: 'i32.store8',
    0x3B: 'i32.store16', 0x3C: 'i64.store8', 0x3D: 'i64.store16',
    0x3E: 'i64.store32',
}
# Local / global / table variable accessors, byte → name (each takes one u32 idx).
_VAROP = {0x20: 'local.get', 0x21: 'local.set', 0x22: 'local.tee',
          0x23: 'global.get', 0x24: 'global.set',
          0x25: 'table.get', 0x26: 'table.set'}
# 0xFC-prefixed opcodes (saturating truncation + bulk memory/table), subop → name.
_FC = {0: 'i32.trunc_sat_f32_s', 1: 'i32.trunc_sat_f32_u',
       2: 'i32.trunc_sat_f64_s', 3: 'i32.trunc_sat_f64_u',
       4: 'i64.trunc_sat_f32_s', 5: 'i64.trunc_sat_f32_u',
       6: 'i64.trunc_sat_f64_s', 7: 'i64.trunc_sat_f64_u',
       8: 'memory.init', 9: 'data.drop', 10: 'memory.copy',
       11: 'memory.fill', 12: 'table.init', 13: 'elem.drop',
       14: 'table.copy', 15: 'table.grow', 16: 'table.size',
       17: 'table.fill'}


class _Reader:
    """A cursor over the module bytes with the LEB128 / IEEE-754 decoders the
    binary format uses. Every read is bounds-checked (raises WasmError)."""

    def __init__(self, data):
        self.d = memoryview(bytes(data))
        self.p = 0

    def eof(self):
        return self.p >= len(self.d)

    def byte(self):
        if self.p >= len(self.d):
            raise WasmError('unexpected end of module')
        b = self.d[self.p]
        self.p += 1
        return b

    def bytes(self, n):
        if self.p + n > len(self.d):
            raise WasmError('unexpected end of module')
        out = self.d[self.p:self.p + n]
        self.p += n
        return bytes(out)

    def u(self):
        """Unsigned LEB128."""
        result = shift = 0
        while True:
            b = self.byte()
            result |= (b & 0x7F) << shift
            if not (b & 0x80):
                return result
            shift += 7
            if shift > 63:
                raise WasmError('LEB128 integer too long')

    def s(self, bits=64):
        """Signed LEB128."""
        result = shift = 0
        while True:
            b = self.byte()
            result |= (b & 0x7F) << shift
            shift += 7
            if not (b & 0x80):
                if shift < bits and (b & 0x40):
                    result |= (-1) << shift
                return result
            if shift > bits + 7:
                raise WasmError('LEB128 integer too long')

    def f32(self):
        return _struct.unpack('<f', self.bytes(4))[0]

    def f64(self):
        return _struct.unpack('<d', self.bytes(8))[0]

    def name(self):
        return self.bytes(self.u()).decode('utf-8', 'replace')


def _valtype(code):
    return _VALTYPES.get(code, '0x%02x' % code)


def _functype(r):
    """Read a func type: `(func (param …) (result …))`."""
    form = r.byte()           # 0x60
    params = [_valtype(r.byte()) for _ in range(r.u())]
    results = [_valtype(r.byte()) for _ in range(r.u())]
    s = '(func'
    if params:
        s += ' (param %s)' % ' '.join(params)
    if results:
        s += ' (result %s)' % ' '.join(results)
    return s + ')', params, results


def _limits(r):
    flags = r.u()
    lo = r.u()
    if flags & 0x01:
        return '%d %d' % (lo, r.u())
    return '%d' % lo


def _blocktype(r):
    """if/block/loop signature: empty, a single value type, or a type index."""
    b = r.byte()
    if b == 0x40:
        return ''
    if b in _VALTYPES:
        return ' (result %s)' % _VALTYPES[b]
    # Negative-free: it was a (signed LEB) type index; back up and read it.
    r.p -= 1
    return ' (type %d)' % r.s(33)


def _escape_data(bs):
    """A data-segment byte string as WAT: printable ASCII kept, the rest \\hh."""
    out = []
    for c in bs:
        if c == 0x22:
            out.append('\\"')
        elif c == 0x5C:
            out.append('\\\\')
        elif 0x20 <= c < 0x7F:
            out.append(chr(c))
        else:
            out.append('\\%02x' % c)
    return '"%s"' % ''.join(out)


def _disasm_expr(r, out, indent):
    """Disassemble an instruction sequence up to its own terminating `end` (0x0B),
    appending `'  '*depth + text` lines to `out`. A nested block/loop/if opens a
    deeper scope closed by its own `end`; the terminating `end` just returns."""
    depth = indent
    while not r.eof():
        op = r.byte()
        if op == 0x0B:                       # end
            if depth > indent:               # closes a nested block/loop/if
                depth -= 1
                out.append('  ' * depth + 'end')
                continue
            return                           # the expression's own end: done
        line = _one_instr(r, op, depth)
        if op in (0x02, 0x03, 0x04):         # block / loop / if open a scope
            out.append('  ' * depth + line)
            depth += 1
        elif op == 0x05:                     # else — aligns with its if
            out.append('  ' * (depth - 1 if depth > indent else indent) + line)
        else:
            out.append('  ' * depth + line)


def _one_instr(r, op, depth):
    """Text for one opcode (operands read from `r`), without indentation."""
    if op in _SIMPLE:
        return _SIMPLE[op]
    if op in _VAROP:
        return '%s %d' % (_VAROP[op], r.u())
    if op in _MEMOP:
        align = r.u()
        offset = r.u()
        extra = []
        if offset:
            extra.append('offset=%d' % offset)
        extra.append('align=%d' % (1 << align))
        return '%s %s' % (_MEMOP[op], ' '.join(extra))
    if op == 0x02:
        return 'block%s' % _blocktype(r)
    if op == 0x03:
        return 'loop%s' % _blocktype(r)
    if op == 0x04:
        return 'if%s' % _blocktype(r)
    if op == 0x05:
        return 'else'
    if op == 0x0C:
        return 'br %d' % r.u()
    if op == 0x0D:
        return 'br_if %d' % r.u()
    if op == 0x0E:
        targets = [str(r.u()) for _ in range(r.u())]
        return 'br_table %s %d' % (' '.join(targets), r.u())
    if op == 0x10:
        return 'call %d' % r.u()
    if op == 0x11:
        type_idx = r.u()
        table_idx = r.u()
        return 'call_indirect (type %d)%s' % (
            type_idx, '' if table_idx == 0 else ' %d' % table_idx)
    if op == 0x1C:                           # select t
        n = r.u()
        return 'select%s' % ''.join(' %s' % _valtype(r.byte()) for _ in range(n))
    if op == 0x3F:
        r.byte()
        return 'memory.size'
    if op == 0x40:
        r.byte()
        return 'memory.grow'
    if op == 0x41:
        return 'i32.const %d' % r.s(32)
    if op == 0x42:
        return 'i64.const %d' % r.s(64)
    if op == 0x43:
        return 'f32.const %r' % r.f32()
    if op == 0x44:
        return 'f64.const %r' % r.f64()
    if op == 0xD0:
        return 'ref.null %s' % _valtype(r.byte())
    if op == 0xD2:
        return 'ref.func %d' % r.u()
    if op == 0xFC:
        sub = r.u()
        name = _FC.get(sub, 'fc.%d' % sub)
        if sub in (8,):                      # memory.init: dataidx + memidx(0)
            d = r.u(); r.byte(); return '%s %d' % (name, d)
        if sub == 9:                         # data.drop
            return '%s %d' % (name, r.u())
        if sub == 10:                        # memory.copy
            r.byte(); r.byte(); return name
        if sub == 11:                        # memory.fill
            r.byte(); return name
        if sub in (12, 14):                  # table.init / table.copy: two idxs
            return '%s %d %d' % (name, r.u(), r.u())
        if sub in (13, 15, 16, 17):          # elem.drop / table.grow/size/fill
            return '%s %d' % (name, r.u())
        return name
    if op == 0xFD:                           # SIMD (0xFD prefix): name by subop
        sub = r.u()
        return 'v128.op:%d' % sub
    return 'unknown:0x%02x' % op


def disassemble_wasm(data) -> str:
    """Disassemble a `.wasm` binary to a WAT listing (text). Raises `WasmError`
    when the bytes are not a WebAssembly module; a truncated/odd section is noted
    inline (`;; …`) rather than aborting the whole listing."""
    if not is_wasm(data):
        raise WasmError('not a WebAssembly module (missing \\0asm magic)')
    r = _Reader(data)
    r.bytes(4)                                # magic
    version = _struct.unpack('<I', r.bytes(4))[0]
    dbg_info('disassembling wasm module', cat='wasm', bytes=len(data),
             version=version)

    types = []           # list of (text, params, results)
    imports = []         # (module, field, kind, detail)
    func_types = []      # type index per defined function
    num_imported_funcs = 0
    exports = []         # (name, kind, index)
    out = [';; WebAssembly module — disassembled by MitMagick',
           ';; version %d, %d bytes' % (version, len(data)),
           '(module']

    def emit(line=''):
        out.append('  ' + line if line else '')

    while not r.eof():
        sec_id = r.byte()
        size = r.u()
        body_end = r.p + size
        sec = _SECTION_NAMES.get(sec_id, 'id%d' % sec_id)
        dbg('wasm section', cat='wasm', id=sec_id, name=sec, size=size)
        try:
            if sec_id == 1:                   # type
                for i in range(r.u()):
                    text, params, results = _functype(r)
                    types.append((text, params, results))
                    emit('(type (;%d;) %s)' % (i, text))
            elif sec_id == 2:                 # import
                for _ in range(r.u()):
                    mod = r.name(); field = r.name(); kind = r.byte()
                    if kind == 0:
                        ti = r.u()
                        imports.append(('func', ti))
                        emit('(import "%s" "%s" (func (;%d;) (type %d)))'
                             % (mod, field, num_imported_funcs, ti))
                        num_imported_funcs += 1
                    elif kind == 1:
                        rt = _valtype(r.byte()); lim = _limits(r)
                        emit('(import "%s" "%s" (table %s %s))'
                             % (mod, field, lim, rt))
                    elif kind == 2:
                        lim = _limits(r)
                        emit('(import "%s" "%s" (memory %s))' % (mod, field, lim))
                    elif kind == 3:
                        vt = _valtype(r.byte()); mut = r.byte()
                        g = '(mut %s)' % vt if mut else vt
                        emit('(import "%s" "%s" (global %s))' % (mod, field, g))
                    else:
                        emit(';; unknown import kind %d' % kind)
                        break
            elif sec_id == 3:                 # function
                for _ in range(r.u()):
                    func_types.append(r.u())
            elif sec_id == 4:                 # table
                for i in range(r.u()):
                    rt = _valtype(r.byte()); lim = _limits(r)
                    emit('(table (;%d;) %s %s)' % (i, lim, rt))
            elif sec_id == 5:                 # memory
                for i in range(r.u()):
                    emit('(memory (;%d;) %s)' % (i, _limits(r)))
            elif sec_id == 6:                 # global
                for i in range(r.u()):
                    vt = _valtype(r.byte()); mut = r.byte()
                    expr = []
                    _disasm_expr(r, expr, 0)
                    init = ' '.join(x.strip() for x in expr if x.strip() != 'end')
                    g = '(mut %s)' % vt if mut else vt
                    emit('(global (;%d;) %s (%s))' % (i, g, init))
            elif sec_id == 7:                 # export
                for _ in range(r.u()):
                    nm = r.name(); kind = r.byte(); idx = r.u()
                    exports.append((nm, _EXTERN_KINDS.get(kind, '?'), idx))
                    emit('(export "%s" (%s %d))'
                         % (nm, _EXTERN_KINDS.get(kind, '?'), idx))
            elif sec_id == 8:                 # start
                emit('(start %d)' % r.u())
            elif sec_id == 10:                # code
                count = r.u()
                for i in range(count):
                    body_size = r.u()
                    fn_end = r.p + body_size
                    fidx = num_imported_funcs + i
                    tyi = func_types[i] if i < len(func_types) else -1
                    locals_decl = []
                    for _ in range(r.u()):
                        n = r.u(); vt = _valtype(r.byte())
                        locals_decl += [vt] * n
                    head = '(func (;%d;) (type %d)' % (fidx, tyi)
                    if 0 <= tyi < len(types):
                        _t, params, results = types[tyi]
                        if params:
                            head += ' (param %s)' % ' '.join(params)
                        if results:
                            head += ' (result %s)' % ' '.join(results)
                    emit(head)
                    if locals_decl:
                        emit('  (local %s)' % ' '.join(locals_decl))
                    body = []
                    _disasm_expr(r, body, 0)
                    for ln in body:
                        emit('  ' + ln)
                    emit(')')
                    r.p = fn_end              # resync to the declared body end
            elif sec_id == 11:                # data
                for i in range(r.u()):
                    mode = r.u()
                    if mode == 0:
                        off = []
                        _disasm_expr(r, off, 0)
                        offtext = ' '.join(x.strip() for x in off
                                           if x.strip() != 'end')
                        seg = r.bytes(r.u())
                        emit('(data (;%d;) (%s) %s)'
                             % (i, offtext, _escape_data(seg)))
                    elif mode == 1:
                        seg = r.bytes(r.u())
                        emit('(data (;%d;) %s)' % (i, _escape_data(seg)))
                    else:
                        r.u()                 # memidx
                        off = []
                        _disasm_expr(r, off, 0)
                        seg = r.bytes(r.u())
                        emit('(data (;%d;) %s)' % (i, _escape_data(seg)))
            elif sec_id == 0:                 # custom
                name = r.name()
                emit(';; custom section "%s" (%d bytes)'
                     % (name, body_end - r.p))
            # (table/datacount/element sections pass through below)
        except WasmError as e:
            dbg_warn('wasm section parse error; noted inline', cat='wasm',
                     section=sec, err=e)
            emit(';; %s section: %s' % (sec, e))
        r.p = body_end                        # always resync to the section end

    out.append(')')
    unknown = sum(1 for ln in out if 'unknown:0x' in ln)
    if unknown:
        dbg_warn('unsupported opcodes in listing', cat='wasm', count=unknown)
    strings = wasm_ascii_strings(data)
    if strings:
        out.append('')
        out.append(';; ── ASCII strings in the binary ─────────────')
        for s in strings:
            out.append(';;   %s' % s)
    dbg_ok('wasm disassembled to WAT', cat='wasm', bytes=len(data),
           lines=len(out), strings=len(strings))
    return '\n'.join(out)


# ── views the Disassembler dialog offers (its "kind" dropdown, like the
#    Deobfuscator's), key → label ──
DISASM_KINDS = (
    ('wat', 'WebAssembly text (WAT)'),
    ('strings', 'ASCII strings'),
    ('summary', 'Section summary'),
)
_DISASM_LABELS = dict(DISASM_KINDS)


class _DisasmResult:
    """The shape the dialog's `_show` expects (same as the Deobfuscator's Result):
    `text` (the output), `found` (True when it really was a WASM module) and
    `notes` (lines shown in the notes box)."""
    __slots__ = ('text', 'found', 'notes')

    def __init__(self, text, found, notes):
        self.text, self.found, self.notes = text, found, notes


def wasm_section_summary(data):
    """A one-line-per-section summary of the module (id, name, byte size) plus a
    header — for the Disassembler's "Section summary" view and Identify."""
    r = _Reader(data)
    r.bytes(4)
    version = _struct.unpack('<I', r.bytes(4))[0]
    lines = ['WebAssembly module — version %d, %d bytes' % (version, len(data))]
    while not r.eof():
        sec_id = r.byte()
        size = r.u()
        body_end = r.p + size
        name = _SECTION_NAMES.get(sec_id, 'id%d' % sec_id)
        detail = ''
        try:
            if sec_id in (1, 2, 3, 4, 5, 6, 7, 9, 10, 11):
                n = r.u()
                detail = ' — %d item%s' % (n, '' if n == 1 else 's')
            elif sec_id == 0:                 # custom
                detail = ' "%s"' % r.name()
        except WasmError:
            dbg_warn('wasm section summary: unreadable item count', cat='wasm',
                     section=name)
        lines.append('  %-9s (id %d, %d bytes)%s' % (name, sec_id, size, detail))
        r.p = min(len(data), body_end)        # resync to the section's end
    return '\n'.join(lines)


def disassemble(data, kind='wat'):
    """Produce the Disassembler's output for `data` as `kind` (a DISASM_KINDS key).
    Mirrors `deobfuscate`: returns a result with `text` / `found` / `notes`. Never
    runs the module — it only reads the bytes."""
    data = bytes(data or b'')
    ok = is_wasm(data)
    dbg_info('disassemble dispatch', cat='wasm', kind=kind, bytes=len(data), is_wasm=ok)
    if kind == 'strings':
        strings = wasm_ascii_strings(data)
        text = '\n'.join(strings)
        dbg_ok('disassemble strings view', cat='wasm', strings=len(strings))
        return _DisasmResult(text, bool(strings),
                             ['%d ASCII string%s (min 4 chars)'
                              % (len(strings), '' if len(strings) == 1 else 's')])
    if kind == 'summary':
        if not ok:
            dbg_warn('disassemble summary: not a wasm module', cat='wasm')
            return _DisasmResult('', False, ['Not a WebAssembly module.'])
        text = wasm_section_summary(data)
        return _DisasmResult(text, True,
                             ['%d section line%s' % (text.count('\n'),
                                                     '' if text.count('\n') == 1
                                                     else 's')])
    # default: full WAT disassembly
    text = disassemble_wasm(data)             # raises WasmError if not a module
    strings = wasm_ascii_strings(data)
    notes = ['Disassembled %d bytes to WAT' % len(data)]
    if strings:
        notes.append('%d ASCII string%s embedded (see the end of the listing)'
                     % (len(strings), '' if len(strings) == 1 else 's'))
    return _DisasmResult(text, True, notes)


def disasm_identify(data):
    """Identify the input for the dialog's Identify button: a short format summary
    (magic ok?, version, section count, size) — or raise/flag when it isn't WASM."""
    data = bytes(data or b'')
    if not is_wasm(data):
        dbg('disasm identify: not a wasm module', cat='wasm', bytes=len(data))
        return False, 'Not a WebAssembly module (no \\0asm magic).'
    try:
        summary = wasm_section_summary(data)
        first = summary.splitlines()[0]
        n = summary.count('\n')
        return True, '%s — %d section%s' % (first, n, '' if n == 1 else 's')
    except WasmError as e:
        dbg_warn('disasm identify: module not fully parsable', cat='wasm', err=e)
        return True, 'WebAssembly module, but could not be fully parsed: %s' % e


def wasm_ascii_strings(data, minlen=4):
    """Printable-ASCII runs of at least `minlen` chars anywhere in the binary —
    the quick way to spot an embedded flag / message. De-duplicated, in order."""
    data = bytes(data)
    runs = []
    seen = set()
    cur = bytearray()
    for b in data:
        if 0x20 <= b < 0x7F:
            cur.append(b)
            continue
        if len(cur) >= minlen:
            s = cur.decode('ascii')
            if s not in seen:
                seen.add(s)
                runs.append(s)
        cur.clear()
    if len(cur) >= minlen:
        s = cur.decode('ascii')
        if s not in seen:
            runs.append(s)
    return runs
