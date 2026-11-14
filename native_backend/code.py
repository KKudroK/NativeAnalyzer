"""Recover machine code, CFG and call sites from resident executable bytes.

This is deliberately not a source decompiler. An FDE start or dynamic symbol
anchors a candidate function; only a nonzero symbol size is an exact declared
extent. All other extents are bounded windows, never asserted function ends.
"""

from .elf_metadata import executable, file_offset
from .source_view import recover_source_view
from memory_input.errors import MemoryReadError


def _capstone():
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
        from capstone import CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET
    except ImportError as exc:
        raise RuntimeError('capstone>=5 is required for native code recovery') from exc
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    return engine, (X86_OP_IMM, X86_OP_MEM, X86_REG_RIP,
                    CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET)


def _index(functions):
    return {int(f['address'], 16): f for f in functions}


def _module_imports(metadata):
    imports = {}
    for module in metadata['modules']:
        for item in module['imports']:
            # GLOB_DAT also relocates objects such as stdout. Never present an
            # imported data pointer as the destination of a code CALL.
            if item.get('symbol_kind') != 'data':
                imports[int(item['got'], 16)] = item['name']
    return imports


def _plt_name(memory, target, imports, engine, constants):
    """Resolve a direct call to a PLT stub via its RIP-relative GOT jump."""
    if not executable(memory, target) or not memory.is_captured(target, 16):
        return None
    try:
        raw = memory.read_va(target, 16)
    except (OSError, ValueError, MemoryReadError):
        return None
    _, memop, rip, _, _, _ = constants
    instructions = list(engine.disasm(raw, target, count=3))
    # CET-enabled PLT stubs start with ENDBR64 before their GOT jump.
    for insn in instructions:
        if insn.mnemonic == 'endbr64':
            continue
        if not insn.mnemonic.endswith('jmp'):
            break
        for operand in insn.operands:
            if operand.type == memop and operand.mem.base == rip:
                return imports.get(insn.address + insn.size + operand.mem.disp)
    return None


def _destination(insn, constants):
    immediate, memop, rip, _, _, _ = constants
    for operand in insn.operands:
        if operand.type == immediate:
            return operand.imm, None
        if operand.type == memop and operand.mem.base == rip:
            return None, insn.address + insn.size + operand.mem.disp
    return None, None


def _coverage(memory, start, end):
    """Read only one continuous captured executable span."""
    mapping = memory.find_mapping(start)
    if mapping is None or not mapping.executable:
        return b'', 'not_executable'
    end = min(end, mapping.end)
    for run in memory.captured_ranges:
        if run.start <= start < run.end:
            end = min(end, run.end)
            try:
                return memory.read_va(start, end - start), 'captured'
            except (OSError, ValueError, MemoryReadError):
                return b'', 'read_error'
    return b'', 'not_captured'


def _blocks(instructions, start, end):
    pcs = {row['pc'] for row in instructions}
    boundaries = {start}
    for row in instructions:
        if row['control'] in ('jump', 'conditional_jump', 'return'):
            next_pc = row['pc'] + row['size']
            if next_pc in pcs:
                boundaries.add(next_pc)
        if row['control'] in ('jump', 'conditional_jump') and row['target'] in pcs:
            boundaries.add(row['target'])
    starts = sorted(boundaries)
    blocks, edges = [], []
    for i, block_start in enumerate(starts):
        limit = starts[i + 1] if i + 1 < len(starts) else end
        members = [row for row in instructions if block_start <= row['pc'] < limit]
        if not members:
            continue
        last = members[-1]
        blocks.append(dict(start=hex(block_start), end=hex(last['pc'] + last['size']),
                           instruction_pcs=[hex(row['pc']) for row in members],
                           terminator=last['control']))
        if last['control'] in ('jump', 'conditional_jump'):
            edges.append(dict(source=hex(block_start), target=hex(last['target'])
                              if last['target'] is not None else None,
                              kind='branch', status='observed' if last['target'] in pcs else 'candidate'))
        next_pc = last['pc'] + last['size']
        if last['control'] not in ('return', 'jump') and next_pc in pcs:
            edges.append(dict(source=hex(block_start), target=hex(next_pc),
                              kind='fallthrough', status='observed'))
    return blocks, edges


def recover_code(memory, metadata, state, max_functions=1200, max_bytes=24 << 20,
                 max_function_bytes=8192):
    engine, constants = _capstone()
    _, _, _, call_group, jump_group, ret_group = constants
    anchors = metadata['functions']
    by_address = _index(anchors)
    imports = _module_imports(metadata)
    main = metadata['main_image']
    observed = {int(frame['function_address'], 16) for thread in state['threads']
                for frame in thread['frames'] if frame['function_address']}
    order = sorted(anchors, key=lambda item: (int(item['address'], 16) not in observed,
                item['module'] != main, int(item['address'], 16)))
    address_list = sorted(by_address)
    next_anchor = {a: address_list[i + 1] if i + 1 < len(address_list) else None
                   for i, a in enumerate(address_list)}
    functions, calls, issues = [], [], []
    total = 0
    for row in order[:max_functions]:
        start = int(row['address'], 16)
        next_start = next_anchor[start]
        declared = row['size'] > 0
        upper = start + min(row['size'], max_function_bytes) if declared else start + max_function_bytes
        if next_start is not None:
            upper = min(upper, next_start)
        upper = min(upper, start + max(0, max_bytes - total))
        if upper <= start:
            break
        raw, coverage = _coverage(memory, start, upper)
        if coverage != 'captured' and f'code {coverage}' not in issues:
            issues.append(f'code {coverage}')
        mapping = memory.find_mapping(start)
        # Reaching the end of an executable mapping is a natural bound, not a
        # failed Core read. A captured range ending *inside* that mapping is
        # incomplete input and must make the run partial.
        if (coverage == 'captured' and len(raw) < upper - start
                and mapping is not None and start + len(raw) < mapping.end
                and 'code range incomplete' not in issues):
            issues.append('code range incomplete')
        total += len(raw)
        decoded = []
        for insn in engine.disasm(raw, start):
            direct, got = _destination(insn, constants)
            control = ('call' if insn.group(call_group) else
                       'return' if insn.group(ret_group) else
                       'conditional_jump' if insn.group(jump_group)
                       and not insn.mnemonic.endswith('jmp') else
                       'jump' if insn.group(jump_group) else 'other')
            target_name = by_address.get(direct, {}).get('name') if direct is not None else None
            if control == 'call' and not target_name and direct is not None:
                target_name = _plt_name(memory, direct, imports, engine, constants)
            if control in ('call', 'jump') and got in imports:
                target_name = imports[got]
            item = dict(pc=insn.address, size=insn.size, bytes_hex=insn.bytes.hex(),
                        mnemonic=insn.mnemonic, operands=insn.op_str, control=control,
                        target=direct, target_name=target_name,
                        core_offset=file_offset(memory, insn.address))
            decoded.append(item)
            if control == 'call':
                calls.append(dict(caller=hex(start), pc=hex(insn.address),
                                  target=hex(direct) if direct is not None else None,
                                  target_name=target_name,
                                  status='observed_target' if target_name else
                                         'candidate' if direct is not None else 'unresolved_indirect',
                                  execution_proven=False,
                                  evidence=dict(va=hex(insn.address),
                                                core_offset=item['core_offset'],
                                                bytes_hex=insn.bytes.hex())))
        blocks, edges = _blocks(decoded, start, start + len(raw))
        for item in decoded:
            item['pc'] = hex(item['pc'])
            if item['target'] is not None:
                item['target'] = hex(item['target'])
        functions.append(dict(id='fn_' + format(start, 'x'), name=row['name'],
            module=row['module'], entry=hex(start),
            boundary='declared_symbol_size' if declared else 'anchor_upper_bound',
            source_anchors=row['sources'], code_status='observed' if decoded else coverage,
            bytes_decoded=sum(i['size'] for i in decoded), instructions=decoded,
            blocks=blocks, edges=edges,
            pseudocode=dict(mode='machine_fallback',
                text='\n'.join(f"{i['pc']}: {i['mnemonic']} {i['operands']}"
                               for i in decoded[:256]),
                original_source=False, source_variables=False),
            source_line=None))
        if total >= max_bytes:
            issues.append('code read budget reached')
            break
    if len(anchors) > max_functions:
        issues.append('function count budget reached')
    semantic_count = 0
    for function in functions:
        if function['module'] != main or not function['instructions']:
            continue
        if semantic_count >= 128:
            issues.append('native semantic presentation budget reached')
            break
        semantic_count += 1
        try:
            view = recover_source_view(memory, metadata, function, calls, state)
        except Exception as exc:
            view = dict(status='unavailable', mode='c_like_ir',
                        reason=f'{type(exc).__name__}: {exc}', original_source=False)
            if 'native semantic view unavailable' not in issues:
                issues.append('native semantic view unavailable')
        function['source_view'] = view
        if view['status'] != 'unavailable':
            function['pseudocode'] = dict(mode=view['mode'], text=view['text'],
                                          original_source=False, source_variables=False)
    return dict(status='partial' if issues else 'complete', indexed_functions=len(anchors),
                restored_functions=sum(bool(f['instructions']) for f in functions),
                semantic_functions=semantic_count, functions=functions, calls=calls, issues=issues,
                limitations=['machine fallback is not recovered C/C++ source',
                             'indirect calls require live target or extra analysis',
                             'functions without symbol sizes have uncertain end boundaries'])
