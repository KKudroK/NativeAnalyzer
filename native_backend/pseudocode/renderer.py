"""Render conservative C-like statements from machine IR and SSA.

The output is a *view* of captured code, not the original program source.
Every branch and memory write comes from a bound IR effect; no Core snapshot
value is fed into static SSA. Unknown calls and ambiguous aliases remain named
unknowns rather than silently fabricated high-level assignments.
"""

from collections import defaultdict
from types import SimpleNamespace

from .regions import structure


class _RegionBudget:
    """Bounded adapter for the integrated analyzer's CFG region algorithm."""

    def __init__(self, limit=100000):
        self.limit = limit
        self.used = 0

    def take(self, _kind, count=1):
        from native_backend.semantic.analysis import AdvancedLimit
        self.used += count
        if self.used > self.limit:
            raise AdvancedLimit('native_region_budget_exceeded')


class _Renderer:
    def __init__(self, ir, report, function, calls):
        self.ir = ir
        self.report = report
        self.function = function
        self.calls = {int(c['pc'], 16): c for c in calls}
        self.instructions = {i.pc: i for i in ir.instructions}
        self.rows = {int(i['pc'], 16): i for i in function['instructions']}
        self.blocks = {b['start']: b for b in ir.blocks}
        self.bindings = report.effect_bindings
        self.values = report.values
        self.fields_by_pc = defaultdict(list)
        for field in function.get('cpp_field_accesses', []):
            self.fields_by_pc[int(field['pc'], 16)].append(field)
        self.lines = []
        self.issues = []
        self._expr_steps = 0
        self._max_expr_steps = 25000
        self._max_lines = 4000
        self.live = self._live_values()
        self.return_names = {}
        self._return_names()
        self.phi_names = {ident: 'merge_' + ident[1:9]
                          for ident in self.live if self.values.get(ident, {}).get('kind') == 'phi'
                          and len(set(self.values[ident].get('operands', []))) > 1}
        self.used_phis = set()
        self._mark_displayed_phis()
        self.phi_moves = self._phi_moves()

    def _live_values(self):
        """Follow only side effects, branch conditions and displayed call inputs."""
        roots = []
        for row in self.bindings.values():
            if row['kind'] in ('write_memory', 'branch', 'return'):
                roots.extend(x for x in (row.get('expression'), row.get('address')) if x)
        for pc, call in self.calls.items():
            state = next((c for c in self.report.calls if c['pc'] == pc), None)
            if state is None:
                continue
            for argument in call.get('arguments', []):
                ident = state['incoming_registers'].get(argument.get('register'))
                if ident:
                    roots.append(ident)
        seen = set()
        pending = list(roots)
        while pending and len(seen) < 50000:
            ident = pending.pop()
            if ident in seen or ident not in self.values:
                continue
            seen.add(ident)
            pending.extend(self.values[ident].get('operands', []))
        return seen

    def _return_names(self):
        for call in self.report.calls:
            pc = call['pc']
            outgoing = (call.get('outgoing_state') or {}).get('registers', {})
            ident = outgoing.get('rax')
            if ident in self.live and pc in self.calls:
                self.return_names[ident] = 'ret_' + format(pc, 'x')

    def _phi_moves(self):
        result = defaultdict(list)
        for ident, name in self.phi_names.items():
            if ident not in self.used_phis:
                continue
            for row in self.report.phi_inputs.get(ident, []):
                edge = row.get('edge')
                if row.get('kind') != 'edge' or edge is None:
                    continue
                key = (edge['source_block'], edge['destination_block'])
                result[key].append((name, row['value']))
        return result

    def _mark_displayed_phis(self):
        """Materialize only PHIs that occur in the final visible expressions.

        SSA also joins flags, stack bookkeeping and unrelated registers. Emitting
        every live transitive PHI made valid C++ code unreadable and could imply
        source variables that never existed. The dry pass follows *rendered*
        assignments, returns and predicates, then their needed edge sources.
        """
        for block in self.ir.blocks:
            for pc in block['instructions']:
                ins = self.instructions.get(pc)
                if ins is None:
                    continue
                for ordinal, effect in enumerate(ins.effects):
                    binding = self.bindings.get((pc, ordinal))
                    if effect.kind == 'write_memory' and ins.mnemonic not in ('push', 'pop') and binding:
                        self._address(binding.get('address'), deref=True)
                        self._expr(binding.get('expression'))
                    elif effect.kind == 'return':
                        ret = next((item for item in self.report.returns if item['pc'] == pc), None)
                        if ret:
                            self._expr(ret['raw_register_candidates'].get('rax'))
            if block['instructions'] and any(e['kind'] == 'taken' and e['source_block'] == block['start']
                                             for e in self.ir.edges):
                self._predicate(block)
        processed = set()
        while self.used_phis - processed and len(processed) < 300:
            ident = next(iter(self.used_phis - processed))
            processed.add(ident)
            for row in self.report.phi_inputs.get(ident, []):
                if row.get('kind') == 'edge':
                    self._expr(row.get('value'))
        self._expr_steps = 0

    def _line(self, text, *, pc=None, indent=0, status='generated', extra=None):
        if len(self.lines) >= self._max_lines:
            if 'presentation_line_limit' not in self.issues:
                self.issues.append('presentation_line_limit')
            return
        row = dict(text='    '*indent + text, pcs=[] if pc is None else [hex(pc)],
                   status=status)
        if pc is not None and pc in self.rows:
            row['core_offset'] = self.rows[pc].get('core_offset')
        if extra:
            row.update(extra)
        self.lines.append(row)

    def _const(self, value, width=64):
        if value is None:
            return '?'
        if value < 4096:
            return str(value)
        return hex(value & ((1 << max(width, 1)) - 1))

    def _integer_view(self, ident, *, signed):
        width = self.values.get(ident, {}).get('width', 64)
        if width not in (8, 16, 32, 64):
            return self._expr(ident)
        kind = 'int' if signed else 'uint'
        value = self.values.get(ident, {})
        operands = value.get('operands', [])
        if (value.get('kind') == 'extract' and (value.get('detail') or {}).get('parameter') == 0
                and len(operands) == 1):
            expression = self._expr(operands[0])
        else:
            expression = self._expr(ident)
        return '(' + kind + str(width) + '_t)(' + expression + ')'

    def _field_ref(self, pc, operation):
        """Use only an access that the separate RTTI/SSA field pass admitted."""
        for field in self.fields_by_pc.get(pc, []):
            if field['operation'] == operation:
                return 'this_candidate->' + field['field_label']
        return None

    def _expr(self, ident, *, active=None, depth=0):
        """Render an SSA value, preserving an unknown when a proof is absent."""
        self._expr_steps += 1
        if self._expr_steps > self._max_expr_steps or depth >= 18:
            return 'unknown_expr'
        if ident is None:
            return 'unknown'
        if ident in self.return_names:
            return self.return_names[ident]
        if ident in self.phi_names:
            self.used_phis.add(ident)
            return self.phi_names[ident]
        active = set() if active is None else active
        if ident in active:
            return 'recursive_' + ident[1:7]
        row = self.values.get(ident)
        if row is None:
            return 'unknown_' + str(ident)[1:7]
        constant = row.get('constant')
        if constant is not None:
            return self._const(constant, row.get('width') or 64)
        op = row.get('kind')
        args = row.get('operands', [])
        active.add(ident)
        try:
            child = lambda i: self._expr(args[i], active=active, depth=depth+1)
            if op == 'entry':
                name = (row.get('detail') or {}).get('machine_register')
                return 'in_' + name if name else 'input_' + ident[1:7]
            if op in ('definition', 'call_input', 'call_output') and args:
                return child(0)
            if op == 'phi':
                if len(set(args)) == 1 and args:
                    return child(0)
                return 'merge_' + ident[1:9]
            if op == 'load':
                address = (row.get('detail') or {}).get('address_value')
                return self._address(address, active=active, depth=depth+1,
                                     deref=True, pc=row.get('pc'), operation='read')
            if op == 'const':
                return self._const(row.get('constant'), row.get('width') or 64)
            if op in ('zext', 'sext', 'trunc', 'extract') and args:
                # A cast marks machine width; it is not a recovered source type.
                width = row.get('width')
                return ('(int' if op == 'sext' else '(uint') + str(width) + '_t)' + child(0)
            if op == 'insert' and len(args) == 2:
                return 'insert_bits(' + child(0) + ', ' + child(1) + ')'
            if op in ('add', 'sub', 'and', 'or', 'xor', 'shl', 'shr', 'sar') and len(args) == 2:
                if op == 'add' and row.get('pc') is not None:
                    field = self._field_ref(row['pc'], 'address_taken')
                    if field is not None:
                        return '&' + field
                left, right = child(0), child(1)
                rhs = self.values.get(args[1], {}).get('constant')
                if op in ('add', 'sub') and rhs is not None:
                    width = row.get('width') or 64
                    magnitude = rhs - (1 << width) if rhs & (1 << (width - 1)) else rhs
                    magnitude = magnitude if op == 'add' else -magnitude
                    if magnitude == 0:
                        return left
                    mark = '+' if magnitude > 0 else '-'
                    return '(' + left + ' ' + mark + ' ' + self._const(abs(magnitude), width) + ')'
                if op == 'xor' and row.get('width') == 1 and self.values.get(args[1], {}).get('constant') == 1:
                    return '(!' + left + ')'
                operators = {'add': '+', 'sub': '-', 'and': '&', 'or': '|',
                             'xor': '^', 'shl': '<<', 'shr': '>>', 'sar': '>>'}
                return '(' + left + ' ' + operators[op] + ' ' + right + ')'
            if op in ('eq', 'ult', 'slt') and len(args) == 2:
                if op == 'eq':
                    folded = self._equality(args[0], args[1], active, depth)
                    if folded:
                        return folded
                mark = {'eq': '==', 'ult': '<', 'slt': '<'}[op]
                return '(' + child(0) + ' ' + mark + ' ' + child(1) + ')'
            if op == 'not' and args:
                return '(~' + child(0) + ')'
            if op == 'ite' and len(args) == 3:
                return '(' + child(0) + ' ? ' + child(1) + ' : ' + child(2) + ')'
            return 'unknown_' + ident[1:7]
        finally:
            active.remove(ident)

    def _equality(self, left, right, active, depth):
        zero = self.values.get(right, {}).get('constant') == 0
        node = self.values.get(left, {})
        if not zero or node.get('kind') not in ('sub', 'and') or len(node.get('operands', [])) != 2:
            return None
        a, b = node['operands']
        if node['kind'] == 'and' and a == b:
            return '(' + self._expr(a, active=active, depth=depth+1) + ' == 0)'
        if node['kind'] == 'sub':
            return ('(' + self._expr(a, active=active, depth=depth+1) + ' == '
                    + self._expr(b, active=active, depth=depth+1) + ')')
        return None

    def _address(self, ident, *, active=None, depth=0, deref=False,
                 pc=None, operation=None):
        field = self._field_ref(pc, operation) if pc is not None else None
        if field is not None:
            return field if deref else '&' + field
        row = self.values.get(ident, {})
        fact = row.get('address') or {}
        base, offset = fact.get('base'), fact.get('offset')
        if base == 'entry_sp' and offset is not None:
            name = 'stack_' + ('m' if offset < 0 else 'p') + format(abs(offset), 'x')
            return name if deref else '&' + name
        if base == 'absolute' and offset is not None:
            name = 'global_' + format(offset, 'x')
            return name if deref else '&' + name
        expression = self._expr(ident, active=active, depth=depth+1)
        return '*(' + expression + ')' if deref else expression

    def _predicate(self, block):
        pcs = block['instructions']
        if not pcs:
            return 'unknown_condition', False
        branch_pc = pcs[-1]
        branch = self.instructions.get(branch_pc)
        if branch is None:
            return 'unknown_condition', False
        mnemonic = branch.mnemonic.lower()
        # Prefer the source CMP/TEST operands only when they are the last flag
        # producer in this block. A call/barrier between them invalidates it.
        producer = None
        for pc in reversed(pcs[:-1]):
            ins = self.instructions.get(pc)
            if ins is None:
                break
            kinds = {e.kind for e in ins.effects}
            if 'barrier' in kinds or 'call_resume' in kinds:
                break
            if 'set_flag' in kinds:
                producer = ins
                break
        if producer and producer.mnemonic in ('cmp', 'test'):
            zf = next(((ordinal, effect) for ordinal, effect in enumerate(producer.effects)
                       if effect.kind == 'set_flag' and effect.target == 'zf'), None)
            if zf:
                binding = self.bindings.get((producer.pc, zf[0]))
                expr = self.values.get(binding['expression'], {}) if binding else {}
                # Effect bindings point to the evaluated expression itself.
                # Only unwrap a definition wrapper when one is present.
                if expr.get('kind') == 'definition' and expr.get('operands'):
                    expr = self.values.get(expr['operands'][0], {})
                # zf = (a - b == 0), or zf = ((a & b) == 0).
                if expr.get('kind') == 'eq' and len(expr.get('operands', [])) == 2:
                    left_id, zero_id = expr['operands']
                    calc = self.values.get(left_id, {})
                    if self.values.get(zero_id, {}).get('constant') == 0 and len(calc.get('operands', [])) == 2:
                        a, b = calc['operands']
                        if calc['kind'] == 'sub' and producer.mnemonic == 'cmp':
                            op = {'je': '==', 'jz': '==', 'jne': '!=', 'jnz': '!=',
                                  'jl': '<', 'jle': '<=', 'jg': '>', 'jge': '>=',
                                  'jb': '<', 'jc': '<', 'jbe': '<=', 'ja': '>', 'jae': '>='}.get(mnemonic)
                            if op:
                                signed = mnemonic in ('jl', 'jle', 'jg', 'jge')
                                ordered = mnemonic in ('jl', 'jle', 'jg', 'jge',
                                                       'jb', 'jc', 'jbe', 'ja', 'jae')
                                lhs = self._integer_view(a, signed=signed) if ordered else self._expr(a)
                                rhs = self._integer_view(b, signed=signed) if ordered else self._expr(b)
                                return '(' + lhs + ' ' + op + ' ' + rhs + ')', True
                        if calc['kind'] == 'and' and producer.mnemonic == 'test':
                            lhs = self._expr(a)
                            rhs = self._expr(b)
                            expr_text = lhs if a == b else '(' + lhs + ' & ' + rhs + ')'
                            op = {'je': '==', 'jz': '==', 'jne': '!=', 'jnz': '!=',
                                  'js': '<', 'jns': '>='}.get(mnemonic)
                            if op:
                                # JS/JNS after TEST(x,x) encode the sign bit.
                                if mnemonic in ('js', 'jns') and a != b:
                                    op = None
                                if op:
                                    if mnemonic in ('js', 'jns'):
                                        expr_text = self._integer_view(a, signed=True)
                                    return '(' + expr_text + ' ' + op + ' 0)', True
        binding = next((self.bindings.get((branch_pc, ordinal))
                        for ordinal, effect in enumerate(branch.effects)
                        if effect.kind == 'branch'), None)
        if binding and binding.get('expression'):
            expression = self._expr(binding['expression'])
            if not expression.startswith('unknown') and len(expression) < 180:
                return expression, True
        return '(cond_' + format(branch_pc, 'x') + ')', False

    def _block_statements(self, block, indent):
        for pc in block['instructions']:
            ins = self.instructions.get(pc)
            if ins is None:
                continue
            call = self.calls.get(pc)
            if call is not None:
                returned = next((name for ident, name in self.return_names.items()
                                 if self.values.get(ident, {}).get('pc') == pc), None)
                body = call['expression']
                self._line((returned + ' = ' if returned else '') + body + ';',
                           pc=pc, indent=indent, status='static_call_only')
            for ordinal, effect in enumerate(ins.effects):
                if effect.kind == 'write_memory' and ins.mnemonic not in ('push', 'pop'):
                    row = self.bindings.get((pc, ordinal))
                    if row is None:
                        continue
                    target = self._address(row.get('address'), deref=True,
                                           pc=pc, operation='write')
                    value = self._expr(row.get('expression'))
                    annotation = ''
                    constant = self.values.get(row.get('expression'), {}).get('constant')
                    if constant is not None and 32 <= effect.width <= 64 and effect.width % 8 == 0:
                        raw = constant.to_bytes(effect.width // 8, 'little')
                        printable = raw.rstrip(b'\x00')
                        if len(printable) >= 4 and all(32 <= byte <= 126 for byte in printable):
                            annotation = ' /* bytes: ' + repr(printable.decode('ascii')) + ' */'
                    self._line(target + ' = ' + value + ';' + annotation,
                               pc=pc, indent=indent, status='static_memory_write')
                elif effect.kind == 'return':
                    ret = next((item for item in self.report.returns if item['pc'] == pc), None)
                    # Itanium destructor variants are void at source level.
                    # Their machine RAX may hold a scratch/passthrough value.
                    if '::~' in (self.function.get('display_name') or ''):
                        body = 'return;'
                    elif ret:
                        value = ret['raw_register_candidates'].get('rax')
                        value_text = self._expr(value)
                        body = 'return;' if value_text.startswith(('unknown', 'in_')) else 'return ' + value_text + ';'
                    else:
                        body = 'return;'
                    self._line(body, pc=pc, indent=indent, status='static_return')

    def _edge(self, edge, indent):
        key = (edge['source_block'], edge['destination_block'])
        for name, source in self.phi_moves.get(key, []):
            expression = self._expr(source)
            if expression != name:
                self._line(name + ' = ' + expression + ';',
                           pc=edge['instruction'], indent=indent, status='ssa_edge_copy')

    def _region_body(self, body, logical, indent=1):
        for node in body:
            kind = node['kind']
            if kind == 'block':
                block = self.blocks[node['block']]
                self._block_statements(block, indent)
            elif kind == 'edge':
                self._edge(logical[node['source_edge']], indent)
            elif kind == 'if':
                block = self.blocks[node['block']]
                predicate, exact = self._predicate(block)
                self._line('if ' + predicate + ' {', pc=block['instructions'][-1],
                           indent=indent, status='derived_condition' if exact else 'candidate_condition')
                self._region_body(node['then'], logical, indent+1)
                self._line('} else {', indent=indent)
                self._region_body(node['otherwise'], logical, indent+1)
                self._line('}', indent=indent)
            elif kind == 'loop':
                self._line('while (true) {', indent=indent, status='derived_cfg_loop')
                self._region_body(node['body'], logical, indent+1)
                self._line('}', indent=indent)
            elif kind in ('continue', 'break'):
                self._line(kind + ';', indent=indent, status='derived_cfg_transfer')

    def _labels(self):
        """Exact branch targets with explicit edge-local SSA copies on fallback."""
        for block in self.ir.blocks:
            start = block['start']
            self._line('L_' + format(start, 'x') + ':', pc=start, status='cfg_label')
            self._block_statements(block, 1)
            edges = [e for e in self.ir.edges if e['source_block'] == start]
            taken = next((e for e in edges if e['kind'] == 'taken'), None)
            fall = next((e for e in edges if e['kind'] == 'fallthrough'), None)
            if taken and fall:
                pred, exact = self._predicate(block)
                self._line('if ' + pred + ' {', pc=taken['instruction'], indent=1,
                           status='derived_condition' if exact else 'candidate_condition')
                self._edge(taken, 2)
                self._goto(taken, 2)
                self._line('} else {', indent=1)
                self._edge(fall, 2)
                self._goto(fall, 2)
                self._line('}', indent=1)
            else:
                for edge in edges:
                    self._edge(edge, 1)
                    self._goto(edge, 1)

    def _goto(self, edge, indent):
        target = edge['destination_block']
        if target in self.blocks and edge['status'] == 'resolved':
            self._line('goto L_' + format(target, 'x') + ';',
                       pc=edge['instruction'], indent=indent, status='cfg_transfer')
        else:
            self._line('/* unresolved transfer */', pc=edge['instruction'],
                       indent=indent, status='unresolved_cfg')

    def render(self):
        name = (self.function.get('display_name') or self.function.get('name')
                or 'sub_' + self.function['entry'][2:])
        self._line('/* generated C-like view of captured machine code; not original source */',
                   status='generated_notice')
        signature = (name if '::~' in name else '/* return type unknown */ ' + name)
        self._line(signature + '(/* parameters unknown */) {',
                   status='generated_signature')
        if self.fields_by_pc:
            classes = sorted({name for fields in self.fields_by_pc.values()
                              for field in fields for name in field['class_candidates']})
            self._line('/* candidate this: ' + ', '.join(classes)
                       + '; field names are generated offset labels */',
                       status='candidate_cpp_type')
        logical = [dict(edge, source_edge=index) for index, edge in enumerate(self.ir.edges)]
        frame = SimpleNamespace(mode='c_like_ir', entry_pc=self.ir.function['entry_pc'],
                                presentation_cfg=dict(blocks=self.ir.blocks, logical_edges=logical),
                                nodes=[SimpleNamespace(kind=effect.kind, data=dict(block=block['start']))
                                       for block in self.ir.blocks for pc in block['instructions']
                                       for effect in self.instructions.get(pc, SimpleNamespace(effects=[])).effects],
                                regions={}, transformations=[],
                                status=SimpleNamespace(coverage=True, issues=[]))
        try:
            structure(frame, budget=_RegionBudget())
        except Exception as exc:
            frame.regions = dict(kind='labels', reason='region_exception:' + type(exc).__name__)
        structured = frame.regions.get('kind') == 'structured'
        if structured:
            self._region_body(frame.regions['body'], logical)
        else:
            self.issues.append(frame.regions.get('reason', 'unstructured_cfg'))
            self._labels()
        self._line('}', status='generated_syntax')
        if self._expr_steps >= self._max_expr_steps:
            self.issues.append('expression_presentation_limit')
        return dict(mode='c_like_ir_structured' if structured else 'c_like_ir_labels',
                    text='\n'.join(line['text'] for line in self.lines), lines=self.lines,
                    status='partial' if self.issues else 'complete',
                    issues=list(dict.fromkeys(self.issues)), original_source=False,
                    source_variables=False, execution_history=False,
                    structured_cfg=structured)


def render(ir, report, function, calls, memory=None):
    """Create bounded source-like presentation from final ordered IR/SSA facts.

    ``memory`` is accepted to keep the adapter interface stable, but is never
    read here: snapshot observations belong in a separate evidence overlay.
    """
    del memory
    return _Renderer(ir, report, function, calls).render()
