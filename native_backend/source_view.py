"""C/C++ presentation over the integrated analyzer's machine IR and SSA core.

The imported IR and data-flow solver operate on code bytes only. Captured data
values are attached afterwards as snapshot observations, never used as timeless
constants or proof that a static call executed.
"""

from dataclasses import dataclass
from functools import lru_cache
import shutil
import subprocess
from types import SimpleNamespace

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from memory_input.errors import MemoryReadError

from .elf_metadata import file_offset
from .semantic.analysis import EngineBudget, EvidenceStore
from .semantic.data_flow.solver import analyze_function
from .semantic.instruction_ir.amd64 import lift_instruction
from .semantic.instruction_ir.models import IRFunction
from .pseudocode import render as render_pseudocode
from .cpp_fields import recover_cpp_fields


# These are presentation prototypes, not claims about the target's source.
# An unknown prototype is deliberately left without guessed parameters.
PROTOTYPES = {
    '_Znwm': ('size',),
    '_ZdlPvm': ('pointer', 'size'),
    'calloc': ('count', 'size'),
    'socket': ('domain', 'type', 'protocol'),
    'bind': ('sockfd', 'addr', 'addrlen'),
    'listen': ('sockfd', 'backlog'),
    'connect': ('sockfd', 'addr', 'addrlen'),
    'accept': ('sockfd', 'addr', 'addrlen'),
    'fopen': ('path', 'mode'),
    'fclose': ('stream',),
    'puts': ('text',),
    'system': ('command',),
    'popen': ('command', 'mode'),
    'open': ('path', 'flags'),
    'memcpy': ('dst', 'src', 'size'),
    'memset': ('dst', 'value', 'size'),
    'strcpy': ('dst', 'src'),
    'strlen': ('text',),
    'sleep': ('seconds',),
}
INTEGER_ARGS = ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')


@lru_cache(maxsize=512)
def _display_name(name):
    if not name.startswith('_Z') or len(name) > 512:
        return name
    tool = shutil.which('c++filt')
    if tool is None:
        return name
    try:
        result = subprocess.run([tool, name], capture_output=True, text=True,
                                timeout=0.5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return name
    if result.returncode != 0 or not result.stdout.strip():
        return name
    display = result.stdout.strip().split('(', 1)[0]
    return display.replace(
        'std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >',
        'std::string')


@dataclass(frozen=True)
class _Limits:
    max_ir_nodes: int = 150000
    max_worklist_steps: int = 12000
    max_block_updates: int = 48
    max_value_candidates: int = 8


class _Budget:
    def __init__(self):
        self.limits = _Limits()
        self.used = {'ir_nodes': 0, 'worklist_steps': 0}

    def consume(self, kind, amount):
        limit = getattr(self.limits, 'max_' + kind)
        if amount > limit - self.used[kind]:
            return False
        self.used[kind] += amount
        return True


def _instruction(row, engine):
    pc = int(row['pc'], 16)
    raw = bytes.fromhex(row['bytes_hex'])
    insn = next(engine.disasm(raw, pc, count=1), None)
    if insn is None or insn.size != len(raw):
        return None
    operands = []
    for op in insn.operands:
        item = dict(size=op.size, read=bool(op.access & CS_AC_READ),
                    write=bool(op.access & CS_AC_WRITE))
        if op.type == X86_OP_REG:
            item.update(kind='register', register=insn.reg_name(op.reg))
        elif op.type == X86_OP_IMM:
            item.update(kind='immediate', immediate=op.imm)
        elif op.type == X86_OP_MEM:
            mem = op.mem
            item.update(kind='memory', memory=dict(
                segment=insn.reg_name(mem.segment), base=insn.reg_name(mem.base),
                index=insn.reg_name(mem.index), scale=mem.scale,
                displacement=mem.disp))
        else:
            item.update(kind='unknown')
        operands.append(item)
    control = {'conditional_jump': 'conditional', 'jump': 'jump',
               'call': 'call', 'return': 'return'}.get(row['control'], 'sequential')
    target = int(row['target'], 16) if row.get('target') else None
    return SimpleNamespace(address=pc, size=insn.size, end=pc + insn.size,
                           bytes_hex=row['bytes_hex'], mnemonic=insn.mnemonic,
                           operands=operands, control=control, target=target,
                           provenance=[dict(kind='core_bytes', va=hex(pc),
                                            core_offset=row['core_offset'],
                                            size=insn.size)])


def _read_string(memory, address, max_length=256):
    mapping = memory.find_mapping(address)
    if mapping is None or not mapping.readable:
        return None
    data = bytearray()
    for step in range(min(max_length, mapping.end - address)):
        if not memory.is_captured(address + step, 1):
            return None
        try:
            value = memory.read_va(address + step, 1)[0]
        except (OSError, ValueError, MemoryReadError):
            return None
        if value == 0:
            if not data or any(c < 32 or c > 126 for c in data):
                return None
            return dict(text=data.decode('ascii'), va=hex(address),
                        core_offset=file_offset(memory, address),
                        status='snapshot_observed',
                        file_backed=mapping.is_file_backed,
                        writable=mapping.writable)
        data.append(value)
    return None


def _argument(memory, report, register, call, *, include_string):
    ident = call['incoming_registers'].get(register)
    value = report.values.get(ident, {})
    constant = value.get('constant')
    if constant is None:
        return dict(register=register, expression='unknown', status='unresolved')
    argument = dict(register=register, expression=str(constant) if constant < 4096
                    else hex(constant), status='static_constant_candidate',
                    value=hex(constant))
    if include_string:
        observed = _read_string(memory, constant)
        if observed is not None:
            argument['snapshot_string'] = observed
            if not observed['writable']:
                argument['expression'] = repr(observed['text'])
    return argument


def _presentation_constant(api, role, argument):
    if argument['status'] != 'static_constant_candidate':
        return argument
    value = int(argument['value'], 16)
    symbols = {('socket', 'domain', 2): 'AF_INET',
               ('socket', 'type', 1): 'SOCK_STREAM'}
    if (api, role, value) in symbols:
        argument['expression'] = symbols[api, role, value]
        argument['presentation_constant'] = 'linux_x86_64_header'
    return argument


def _name(row):
    name = row.get('target_name')
    if not name:
        return 'indirect_call' if row.get('target') is None else 'sub_' + row['target'][2:]
    return name.split('@')[0]


def _calls(memory, function, report, code_calls):
    observed = {row['pc']: row for row in report.calls}
    rows = []
    for call in code_calls:
        if call['caller'] != function['entry']:
            continue
        pc = int(call['pc'], 16)
        name = _name(call)
        signature = PROTOTYPES.get(name)
        state = observed.get(pc)
        arguments = []
        if signature is not None and state is not None:
            for index, role in enumerate(signature):
                if index >= len(INTEGER_ARGS):
                    break
                arg = _argument(memory, report, INTEGER_ARGS[index], state,
                                include_string=role in ('path', 'mode', 'text', 'command', 'src'))
                arg['role'] = role
                _presentation_constant(name, role, arg)
                arguments.append(arg)
        display = _display_name(name)
        expression = (display + '(' + ', '.join(arg['expression'] for arg in arguments) + ')'
                      if signature is not None and state is not None else
                      display + '(/* arguments unresolved */)')
        rows.append(dict(pc=call['pc'], core_offset=call['evidence']['core_offset'],
                         target=name, display_target=display, expression=expression,
                         arguments=arguments,
                         status='static_call_only' if state is not None else
                                'unresolved_cfg_path', execution_proven=False))
    return rows


def recover_source_view(memory, metadata, function, code_calls, state=None):
    """Lift one admitted function and retain a readable, evidence-linked view."""
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    token = object()
    identity = ('native', int(function['entry'], 16))
    evidence = EvidenceStore(token)
    budget = EngineBudget(_Budget())
    instruction_rows = {int(row['pc'], 16): row for row in function['instructions']}
    instructions = {pc: _instruction(row, engine) for pc, row in instruction_rows.items()}
    blocks = []
    for block in function['blocks']:
        pcs = [int(pc, 16) for pc in block['instruction_pcs']]
        blocks.append(dict(start=int(block['start'], 16), instructions=pcs))
    block_starts = {block['start'] for block in blocks}
    edges = []
    for edge in function['edges']:
        source = int(edge['source'], 16)
        destination = int(edge['target'], 16) if edge['target'] else None
        source_block = next((block for block in blocks if block['start'] == source), None)
        if source_block is None or not source_block['instructions']:
            continue
        terminator = instruction_rows[source_block['instructions'][-1]]['control']
        kind = ('taken' if edge['kind'] == 'branch' and terminator == 'conditional_jump'
                else 'jump' if edge['kind'] == 'branch' else 'fallthrough')
        edges.append(dict(source_block=source, instruction=source_block['instructions'][-1],
                          kind=kind, destination_block=destination,
                          status='resolved' if destination in block_starts else 'candidate',
                          reason=None if destination in block_starts else 'target_not_in_function'))
    ir = IRFunction(identity, dict(entry_pc=identity[1], name=function['name']), token)
    ir.blocks = blocks
    ir.edges = edges
    selected = {pc for block in blocks for pc in block['instructions']}
    for pc in sorted(selected):
        insn = instructions.get(pc)
        if insn is None:
            continue
        ir.instructions.append(lift_instruction(insn, evidence=SimpleNamespace(
            session_token=token, identity=identity, instruction=evidence.instruction),
            budget=budget, call_mode='sysv'))
    ir.status.processing = len(ir.instructions) == len(selected) and bool(selected)
    ir.status.coverage = all(row.supported for row in ir.instructions)
    if not ir.status.coverage:
        ir.status.issues.append('some_machine_forms_unmodeled')
    report = analyze_function(ir, budget=budget)
    calls = _calls(memory, function, report, code_calls)
    fields = (recover_cpp_fields(memory, state, function, ir, report)
              if state is not None else [])
    presentation = render_pseudocode(ir, report,
                                     dict(function,
                                          display_name=_display_name(function['name'])
                                          if function['name'] else None,
                                          cpp_field_accesses=fields), calls)
    presentation['presentation_status'] = presentation['status']
    if not (ir.status.complete and report.status.complete):
        presentation['status'] = 'partial'
        presentation['issues'] = list(dict.fromkeys([
            *presentation['issues'], *ir.status.issues, *report.status.issues,
            'machine_semantics_incomplete']))
    return dict(**presentation, calls=calls,
                cpp_field_accesses=fields,
                ir_status=ir.status.to_dict(),
                dataflow_status=report.status.to_dict(),
                ir_instructions=len(ir.instructions), ssa_values=len(report.values),
                boundaries=report.boundaries[:32],
                limitations=['generated statements and field labels are not original source',
                             'snapshot values and static code paths are separate facts',
                             'RTTI does not supply ordinary C++ member field layouts'])
