"""A field offset must be supported by code and byte evidence separately."""

import unittest
from types import SimpleNamespace

from native_backend.cpp_fields import recover_cpp_fields


class Memory:
    def __init__(self):
        self.blocks = {
            0x1000: (0x5000).to_bytes(8, 'little'),
            0x2000: (0x1000).to_bytes(8, 'little')
                    + (0x3000).to_bytes(8, 'little'),
            0x3000: b'https://example.test/upload\0',
        }
        self.captured_ranges = [SimpleNamespace(start=a, end=a + len(data),
            file_offset=a, flags=4) for a, data in self.blocks.items()]

    def is_captured(self, address, size=1):
        return any(start <= address and address + size <= start + len(data)
                   for start, data in self.blocks.items())

    def read_va(self, address, size):
        for start, data in self.blocks.items():
            if start <= address and address + size <= start + len(data):
                return data[address - start:address - start + size]
        raise ValueError(address)


class CPPFieldTest(unittest.TestCase):
    def _fixture(self, offset=8):
        state = dict(cpp_vptr_candidates=[dict(slot_va='0x2000',
            vtable_address_point='0x1000', type_name_mangled='8Endpoint',
            rtti_consistency='observed', offset_to_top=0,
            complete_object_base_candidate='0x2000')])
        function = dict(name=None, entry='0x5000',
                        instructions=[dict(pc='0x5003', mnemonic='lea', core_offset=0x503)])
        report = SimpleNamespace(values={
            'entry': dict(kind='entry', width=64,
                          detail=dict(machine_register='rdi')),
            'offset': dict(kind='const', width=64, constant=offset),
            'address': dict(kind='add', width=64, operands=['entry', 'offset']),
        }, effect_bindings={(0x5003, 0): dict(kind='set_register',
                                             expression='address', width=64)})
        return state, function, report

    def test_stripped_method_field_and_snapshot_pointer_are_separate(self):
        state, function, report = self._fixture()
        fields = recover_cpp_fields(Memory(), state, function, None, report)
        self.assertEqual(len(fields), 1)
        self.assertEqual(fields[0]['field_label'], 'field_0x8')
        self.assertEqual(fields[0]['operation'], 'address_taken')
        self.assertEqual(fields[0]['status'], 'candidate')
        self.assertEqual(fields[0]['instances'][0]['byte_status'], 'observed')
        self.assertEqual(fields[0]['instances'][0]['pointer_target']['text'],
                         'https://example.test/upload')

    def test_unknown_instance_address_does_not_invent_value(self):
        state, function, report = self._fixture(offset=0x20)
        fields = recover_cpp_fields(Memory(), state, function, None, report)
        self.assertEqual(len(fields), 1)
        self.assertEqual(fields[0]['instances'], [])


if __name__ == '__main__':
    unittest.main()
