"""A normal-return SysV call keeps a symbolic, never concrete, RAX value."""

import unittest
from types import SimpleNamespace

from native_backend.semantic.instruction_ir.models import Expr, Effect, IRFunction, IRInstruction
from native_backend.semantic.data_flow.solver import analyze_function


class Budget:
    def __init__(self):
        self.limits = SimpleNamespace(max_block_updates=8)
        self.stops = []

    def take(self, kind, count=1):
        pass


class SysVReturnTests(unittest.TestCase):
    def test_post_call_rax_flows_to_comparison_without_a_concrete_value(self):
        token = object()
        target = Expr('const', 64, value=0x2000)
        stack = Expr('reg', 64, name='rsp')
        rax = Expr('reg', 64, name='rax')
        zero = Expr('const', 64, value=0)
        ir = IRFunction(('native', 0x1000), dict(entry_pc=0x1000), token)
        ir.blocks = [dict(start=0x1000, instructions=[0x1000, 0x1005])]
        ir.instructions = [
            IRInstruction(0x1000, 5, 'call', [
                Effect('call', expr=target, extra=dict(
                    callee_sp=stack, return_pc=0x1005, return_slot=stack)),
                Effect('call_resume', extra=dict(mode='sysv'))], 'ev_call'),
            IRInstruction(0x1005, 2, 'test', [
                Effect('set_flag', target='zf', expr=Expr('eq', 1, (rax, zero)), width=1)],
                'ev_test')]
        ir.status.processing = ir.status.coverage = True
        report = analyze_function(ir, budget=Budget())

        self.assertTrue(report.status.convergence)
        results = [value for value in report.values.values()
                   if value['kind'] == 'call_result']
        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertIsNone(result['constant'])
        self.assertEqual(result['detail']['call_pc'], 0x1000)
        self.assertFalse(result['detail']['execution_proven'])
        self.assertFalse(result['detail']['return_type_verified'])

        # The post-call comparison must depend on that definition, not on the
        # pre-call RAX value and not on an invented integer result.
        zf = report.block_outputs[0x1000]['registers']['zf']
        pending, seen = [zf], set()
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            pending.extend(report.values[current]['dependencies'])
        self.assertIn(result['id'], seen)
        self.assertIsNone(report.values[zf]['constant'])

        call = report.calls[0]
        rb_out = call['outgoing_state']['registers']['rbx']
        rb_in = call['incoming_registers']['rbx']
        self.assertIn(rb_in, report.values[rb_out]['dependencies'])
        xmm_out = call['outgoing_state']['registers']['xmm0']
        self.assertIsNone(report.values[xmm_out]['constant'])


if __name__ == '__main__':
    unittest.main()
