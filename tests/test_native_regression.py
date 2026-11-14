"""Small resident-memory fixtures for failures seen in real PodDump Cores."""

import struct
import unittest
from types import SimpleNamespace

from native_backend.code import _capstone, _plt_name, recover_code
from native_backend.elf_metadata import DT_RELA, DT_RELAENT, DT_RELASZ, _imports
from native_backend.state import _frames, _global_roots, _vptrs


class Memory:
    def __init__(self, blocks, mappings):
        self.blocks = blocks
        self.mappings = mappings
        self.captured_ranges = [SimpleNamespace(start=a, end=a + len(raw),
            file_offset=a, flags=next((m.flags for m in mappings
                                      if m.start <= a < m.end), 4))
            for a, raw in blocks]
        self.max_read_size = 1 << 20

    def is_captured(self, address, size=1):
        return any(a <= address and address + size <= a + len(raw)
                   for a, raw in self.blocks)

    def read_va(self, address, size):
        for a, raw in self.blocks:
            if a <= address and address + size <= a + len(raw):
                return raw[address - a:address - a + size]
        raise ValueError('uncaptured fixture address')

    def find_mapping(self, address):
        return next((m for m in self.mappings if m.start <= address < m.end), None)


def mapping(start, end, flags):
    return SimpleNamespace(start=start, end=end, flags=flags,
                           writable=bool(flags & 2), executable=bool(flags & 1))


def image(phdr_va, phnum=1):
    return SimpleNamespace(image_id='app', phdr_va=phdr_va, phnum=phnum,
                           phent=56, load_bias=0x400000)


def header(kind, flags, vaddr, memsz):
    return struct.pack('<IIQQQQQQ', kind, flags, 0, vaddr, 0, memsz, memsz, 0x1000)


class NativeRegression(unittest.TestCase):
    def test_fno_plt_function_import_is_not_confused_with_data(self):
        relocations = (struct.pack('<QQq', 0x2000, (1 << 32) | 6, 0)
                       + struct.pack('<QQq', 0x2008, (2 << 32) | 6, 0))
        # call qword ptr [rip+0xffa] -> GOT at 0x402000
        code = bytes.fromhex('ff15fa0f0000') + b'\x90' * 10
        mem = Memory([(0x400600, relocations), (0x401000, code),
                      (0x402000, b'\0' * 16)],
                     [mapping(0x400000, 0x401000, 4),
                      mapping(0x401000, 0x401010, 5),
                      mapping(0x402000, 0x402010, 6)])
        symbols = {1: dict(name='socket', kind=2, defined=False),
                   2: dict(name='stdout', kind=1, defined=False)}
        imports = _imports(mem, image(0),
                           {DT_RELA: 0x600, DT_RELASZ: 48, DT_RELAENT: 24}, symbols)
        self.assertEqual([(x['name'], x['symbol_kind']) for x in imports],
                         [('socket', 'function'), ('stdout', 'data')])
        metadata = dict(main_image='app', modules=[dict(imports=[
            dict(got=hex(x['got']), name=x['name'], symbol_kind=x['symbol_kind'])
            for x in imports])], functions=[dict(address=hex(0x401000), name='probe',
            size=6, module='app', sources=['dynsym'])])
        result = recover_code(mem, metadata, dict(threads=[]))
        self.assertEqual(result['status'], 'complete')
        self.assertEqual(result['calls'][0]['target_name'], 'socket')
        view = result['functions'][0]['source_view']
        self.assertEqual(view['mode'], 'c_like_ir_structured')
        self.assertGreater(view['ir_instructions'], 0)
        self.assertGreater(view['ssa_values'], 0)
        self.assertEqual(view['calls'][0]['target'], 'socket')

    def test_cet_bnd_jmp_plt_import(self):
        # endbr64; bnd jmp qword ptr [rip+0xff5] -> GOT at 0x402000
        code = bytes.fromhex('f30f1efaf2ff25f50f0000') + b'\x90' * 5
        mem = Memory([(0x401000, code)], [mapping(0x401000, 0x401010, 5)])
        engine, constants = _capstone()
        self.assertEqual(_plt_name(mem, 0x401000, {0x402000: 'socket'},
                                   engine, constants), 'socket')

    def test_sysv_return_flows_into_a_rendered_branch(self):
        # mov edi,2; mov esi,1; xor edx,edx; call [socket@GOT];
        # test eax,eax; js failure; ret; failure: ret.
        code = bytes.fromhex('bf02000000be0100000031d2ff15ee0f000085c07801c3c3')
        mem = Memory([(0x401000, code), (0x402000, b'\0' * 8)],
                     [mapping(0x401000, 0x401000 + len(code), 5),
                      mapping(0x402000, 0x402008, 6)])
        metadata = dict(main_image='app', modules=[dict(imports=[
            dict(got='0x402000', name='socket', symbol_kind='function')])],
            functions=[dict(address='0x401000', name='probe',
                            size=len(code), module='app', sources=['dynsym'])])
        result = recover_code(mem, metadata, dict(threads=[]))
        view = result['functions'][0]['source_view']
        self.assertIn('socket(AF_INET, SOCK_STREAM, 0)', view['text'])
        self.assertIn('ret_40100c', view['text'])
        self.assertIn('if ', view['text'])
        self.assertNotIn('machine condition', view['text'])

    def test_stripped_cpp_rtti_finds_vptr_without_app_dynsym(self):
        main = bytearray(0x400)
        main[0x10:0x10 + 56] = header(1, 4, 0, len(main))
        main[0x80:0x8a] = b'8Endpoint\0'
        struct.pack_into('<QQ', main, 0x100, 0x500010, 0x400080)
        struct.pack_into('<qQQ', main, 0x178, 0, 0x400100, 0x401000)
        mem = Memory([(0x400000, bytes(main)), (0x401000, b'\xc3'),
                      (0x600000, struct.pack('<Q', 0x400188))],
                     [mapping(0x400000, 0x400400, 4),
                      mapping(0x401000, 0x401001, 5),
                      mapping(0x600000, 0x600008, 6)])
        imgs = SimpleNamespace(images=[image(0x400010)], main_image_id='app')
        modules = [dict(id='app', cpp_vtables=[], cpp_typeinfo={}, cpp_type_names={}),
                   dict(id='libstdc++', cpp_vtables=[dict(
                       name='_ZTVN10__cxxabiv117__class_type_infoE',
                       address=0x500000)], cpp_typeinfo={}, cpp_type_names={})]
        records, issues = _vptrs(mem, imgs, modules)
        self.assertEqual(issues, [])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]['type_name_mangled'], '8Endpoint')
        self.assertEqual(records[0]['vtable_origin'], 'rtti_inverse_scan')

    def test_relro_is_not_a_global_root(self):
        main = bytearray(0x200)
        main[0x10:0x10 + 56] = header(1, 6, 0, len(main))
        main[0x48:0x48 + 56] = header(0x6474e552, 4, 0x80, 0x80)
        struct.pack_into('<Q', main, 0x90, 0x600000)   # relocated, immutable
        struct.pack_into('<Q', main, 0x100, 0x600000)  # writable global
        mem = Memory([(0x400000, bytes(main)), (0x600000, b'X')],
                     [mapping(0x400000, 0x400200, 6),
                      mapping(0x600000, 0x600001, 6)])
        imgs = SimpleNamespace(images=[image(0x400010, 2)], main_image_id='app')
        roots, issues = _global_roots(mem, imgs)
        self.assertEqual(issues, [])
        self.assertIn('0x400100', [r['slot_va'] for r in roots])
        self.assertNotIn('0x400090', [r['slot_va'] for r in roots])

    def test_frame_pointer_must_share_stack_mapping_with_rsp(self):
        mem = Memory([(0x700000, b'\0' * 32), (0x600000, b'\0' * 32)],
                     [mapping(0x700000, 0x700020, 6),
                      mapping(0x600000, 0x600020, 6)])
        thread = SimpleNamespace(registers=dict(rip=0x401000,
                                                 rsp=0x700000, rbp=0x600000))
        frames = _frames(mem, thread, [], [])
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0]['frame_status'], 'observed')


if __name__ == '__main__':
    unittest.main()
