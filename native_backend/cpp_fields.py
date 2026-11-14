"""Bounded C++ field-access candidates from SSA and resident Core bytes.

RTTI identifies a class or subobject candidate, never its ordinary data-member
layout.  This module names an access by offset and keeps code evidence separate
from bytes observed in candidate instances.  Neither proves that a method ran.
"""

from functools import lru_cache
import shutil
import subprocess

from memory_input.errors import MemoryReadError

from .elf_metadata import file_offset


_PTR_MASK = (1 << 64) - 1


def _signed(value):
    value &= _PTR_MASK
    return value - (1 << 64) if value & (1 << 63) else value


@lru_cache(maxsize=256)
def _demangle(symbol):
    tool = shutil.which('c++filt')
    if tool is None or len(symbol) > 512:
        return None
    try:
        result = subprocess.run([tool, symbol], capture_output=True, text=True,
                                timeout=0.5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    text = result.stdout.strip()
    return text if text and text != symbol else None


def _type_name(mangled):
    if not mangled:
        return None
    result = _demangle('_ZTI' + mangled)
    if result and result.startswith('typeinfo for '):
        return result[len('typeinfo for '):]
    # Useful fallback for simple Itanium ABI names such as 8Endpoint.
    count = 0
    while count < len(mangled) and mangled[count].isdigit():
        count += 1
    if count:
        length = int(mangled[:count])
        if count + length == len(mangled):
            return mangled[count:]
    return mangled


def _method_owner(name):
    if not name or not name.startswith('_Z'):
        return None
    display = _demangle(name)
    if display is None or '::' not in display:
        return None
    return display.split('(', 1)[0].rsplit('::', 1)[0]


def _vtable_contains(memory, address_point, entry, *, max_slots=64):
    """Match an exact method entry, never an arbitrary nearby code pointer."""
    for index in range(max_slots):
        address = address_point + 8 * index
        if not memory.is_captured(address, 8):
            break
        try:
            value = int.from_bytes(memory.read_va(address, 8), 'little')
        except (OSError, ValueError, MemoryReadError):
            break
        if value == entry:
            return index
    return None


def _same_owner(owner, class_name):
    return (owner is not None and class_name is not None and
            (owner == class_name or owner.endswith('::' + class_name)))


def _known_classes(memory, state, function):
    """Associate a function with candidate classes, retaining how it matched."""
    owner = _method_owner(function.get('name'))
    entry = int(function['entry'], 16)
    matches = []
    for record in state.get('cpp_vptr_candidates', []):
        class_name = _type_name(record.get('type_name_mangled'))
        point = int(record['vtable_address_point'], 16)
        slot = _vtable_contains(memory, point, entry)
        via_name = _same_owner(owner, class_name)
        if slot is None and not via_name:
            continue
        matches.append((record, class_name, 'exact_vtable_entry' if slot is not None
                        else 'demangled_method_owner', slot))
    return matches


def _relative(value_id, values, *, max_depth=32):
    """Reduce an SSA address to entry-RDI plus a constant byte displacement.

    Loads, clobbers, mixed phi inputs and unmodeled arithmetic stop traversal.
    This deliberately avoids guessing alias relations across calls.
    """
    active = set()

    def walk(ident, depth):
        if depth >= max_depth or ident in active:
            return None
        row = values.get(ident)
        if row is None:
            return None
        active.add(ident)
        try:
            kind = row.get('kind')
            args = row.get('operands', ())
            if kind == 'entry':
                return (0 if (row.get('detail') or {}).get('machine_register') == 'rdi'
                        and row.get('width') == 64 else None)
            if kind in ('definition', 'phi') and args:
                offsets = [walk(child, depth + 1) for child in args]
                if all(offset is not None and offset == offsets[0] for offset in offsets):
                    return offsets[0]
                return None
            if kind in ('add', 'sub') and len(args) == 2:
                lhs, rhs = args
                left, right = walk(lhs, depth + 1), walk(rhs, depth + 1)
                lconst = values.get(lhs, {}).get('constant')
                rconst = values.get(rhs, {}).get('constant')
                if left is not None and rconst is not None:
                    return _signed(left + (_signed(rconst) if kind == 'add'
                                           else -_signed(rconst)))
                if kind == 'add' and right is not None and lconst is not None:
                    return _signed(right + _signed(lconst))
            return None
        finally:
            active.remove(ident)

    return walk(value_id, 0) if value_id is not None else None


def _observed_instances(memory, matches, offset, width_bits, *, max_instances=16):
    """Read bytes at a candidate object's subobject-relative field position.

    The address/value is observed.  Association with this static method and
    interpretation as a particular source field remain candidates.
    """
    results = []
    byte_width = width_bits // 8 if width_bits in (8, 16, 32, 64, 128) else 8
    for record, class_name, class_basis, virtual_slot in matches[:max_instances]:
        subobject = int(record['slot_va'], 16)
        field_va = subobject + offset
        if field_va < 0 or not memory.is_captured(field_va, byte_width):
            continue
        try:
            raw = memory.read_va(field_va, byte_width)
        except (OSError, ValueError, MemoryReadError):
            continue
        pointer_target = None
        if byte_width == 8:
            # This is an observed pointer-and-bytes relationship, not a claim
            # that the word is a std::string or that the target was dereferenced.
            pointer = int.from_bytes(raw, 'little')
            if memory.is_captured(pointer, 1):
                data = bytearray()
                for index in range(256):
                    if not memory.is_captured(pointer + index, 1):
                        break
                    try:
                        byte = memory.read_va(pointer + index, 1)[0]
                    except (OSError, ValueError, MemoryReadError):
                        break
                    if byte == 0:
                        if len(data) >= 4:
                            pointer_target = dict(pointer_va=hex(pointer),
                                text=data.decode('ascii'),
                                core_offset=file_offset(memory, pointer),
                                byte_status='observed',
                                interpretation_status='printable_string_candidate')
                        break
                    if byte < 32 or byte > 126:
                        break
                    data.append(byte)
        results.append(dict(class_candidate=class_name,
                            class_basis=class_basis,
                            virtual_slot=virtual_slot,
                            rtti_consistency=record.get('rtti_consistency'),
                            subobject_vptr_slot=record['slot_va'],
                            complete_object_base_candidate=record.get(
                                'complete_object_base_candidate'),
                            offset_to_top=record.get('offset_to_top'),
                            field_va=hex(field_va), field_core_offset=file_offset(memory, field_va),
                            raw_hex=raw.hex(), observed_bytes=byte_width,
                            pointer_target=pointer_target,
                            byte_status='observed',
                            association_status='candidate'))
    return results


def recover_cpp_fields(memory, state, function, ir, report,
                       *, max_accesses=512, max_abs_offset=4096):
    """Return address-taken/read/write offset candidates for a C++ method.

    Each result is JSON-ready.  Without a class match, entry RDI could be an
    ordinary C parameter, so no C++ field assertion is emitted.
    """
    matches = _known_classes(memory, state, function)
    if not matches:
        return []
    instructions = {int(row['pc'], 16): row for row in function['instructions']}
    findings = []
    seen = set()
    for (pc, ordinal), binding in sorted(report.effect_bindings.items()):
        kind = binding['kind']
        if kind in ('read_memory', 'write_memory'):
            ident = binding.get('address')
            operation = 'read' if kind == 'read_memory' else 'write'
            width = binding.get('width') or 0
        elif kind == 'set_register':
            # LEA returns an address inside an object without reading bytes.
            row = instructions.get(pc)
            if row is None or row['mnemonic'] != 'lea':
                continue
            ident = binding.get('expression')
            operation = 'address_taken'
            width = 0
        else:
            continue
        offset = _relative(ident, report.values)
        if offset is None or offset == 0 or abs(offset) > max_abs_offset:
            continue
        key = (pc, operation, offset, width)
        if key in seen:
            continue
        seen.add(key)
        row = instructions.get(pc)
        if row is None:
            continue
        instances = _observed_instances(memory, matches, offset, width)
        findings.append(dict(kind='cpp_field_access_candidate',
                             pc=hex(pc), core_offset=row['core_offset'],
                             operation=operation, base='entry_rdi_this_candidate',
                             byte_offset=offset,
                             field_label=(f'field_0x{offset:x}' if offset >= 0
                                          else f'field_neg_0x{-offset:x}'),
                             width_bits=width or None,
                             class_candidates=sorted({name for _, name, _, _ in matches
                                                      if name is not None}),
                             instances=instances,
                             status='candidate',
                             reason='offset from candidate this pointer; RTTI does not name ordinary fields; static access does not prove execution'))
        if len(findings) >= max_accesses:
            break
    return findings
