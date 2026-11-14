"""Bounded, positioned native evidence. Pattern matches are candidates only."""

import ipaddress
import re
from bisect import bisect_right

from memory_input.errors import MemoryReadError

from .elf_metadata import file_offset

ASCII = re.compile(rb'[\x20-\x7e]{4,4096}')
URL = re.compile(r'(?i)\b(?:https?|ftp|sftp)://[^\s\x00<>"\']+')
DOMAIN = re.compile(r'(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$')
API = {
    'command': {'execve', 'execv', 'execl', 'execvp', 'posix_spawn', 'system', 'popen'},
    'network': {'connect', 'send', 'sendto', 'sendmsg', 'recv', 'recvfrom',
                'recvmsg', 'getaddrinfo', 'socket'},
    'file': {'open', 'open64', 'openat', 'fopen', 'fwrite', 'read', 'write',
             'unlink', 'rename'},
    'crypto': {'EVP_DecryptInit_ex', 'EVP_DecryptUpdate', 'AES_decrypt'},
}


def _api_kind(name):
    if not name:
        return None
    base = name.split('@')[0]
    for kind, names in API.items():
        if base in names:
            return kind
    return None


def _classify(text):
    match = URL.search(text)
    if match:
        return 'url_candidate', match.group(0)
    if text.startswith('-----BEGIN ') and 'KEY-----' in text:
        return 'pem_header_candidate', text[:128]
    if DOMAIN.fullmatch(text):
        return 'domain_candidate', text
    try:
        ipaddress.ip_address(text)
        return 'ip_candidate', text
    except ValueError:
        return None, None


class _Store:
    def __init__(self, memory, max_artifacts=3000, max_evidence=10000):
        self.memory = memory
        self.max_artifacts = max_artifacts
        self.max_evidence = max_evidence
        self.artifacts = []
        self.relations = []
        self.evidence = {}
        self.issues = []

    def byte_evidence(self, address, size):
        if len(self.evidence) >= self.max_evidence:
            if 'evidence limit reached' not in self.issues:
                self.issues.append('evidence limit reached')
            return None
        eid = 'ev_' + str(len(self.evidence))
        self.evidence[eid] = dict(kind='core_bytes', va=hex(address),
                                  core_offset=file_offset(self.memory, address),
                                  size=size)
        return eid

    def add(self, kind, value, *, address=None, size=None, status='candidate',
            source_object=None, reason=None, evidence=None, **other):
        if len(self.artifacts) >= self.max_artifacts:
            if 'artifact limit reached' not in self.issues:
                self.issues.append('artifact limit reached')
            return None
        evidence_ids = []
        if address is not None:
            eid = self.byte_evidence(address, size)
            if eid:
                evidence_ids.append(eid)
        elif evidence and len(self.evidence) < self.max_evidence:
            eid = 'ev_' + str(len(self.evidence))
            self.evidence[eid] = evidence
            evidence_ids.append(eid)
        artifact = dict(id='artifact_' + str(len(self.artifacts)), kind=kind,
                        value=value, status=status, source_object=source_object,
                        evidence_ids=evidence_ids, reason=reason,
                        execution_proven=False, **other)
        self.artifacts.append(artifact)
        return artifact

    def link(self, source, target, relation, *, status='candidate', evidence_ids=()):
        self.relations.append(dict(id='relation_' + str(len(self.relations)),
            source=source, target=target, relation=relation, status=status,
            evidence_ids=list(evidence_ids), execution_proven=False))


def _carve(memory, store, max_bytes=64 << 20, chunk_size=1 << 20):
    scanned, seen = 0, set()
    for run in memory.captured_ranges:
        if scanned >= max_bytes or len(store.artifacts) >= store.max_artifacts:
            break
        # Code is scanned by the code layer; strings here are retained data.
        if not (run.flags & 4) or (run.flags & 1):
            continue
        cursor = run.start
        carry = b''
        while cursor < run.end and scanned < max_bytes:
            size = min(chunk_size, run.end - cursor, max_bytes - scanned)
            try:
                raw = memory.read_va(cursor, size)
            except (OSError, ValueError, MemoryReadError):
                store.issues.append('candidate scan encountered unreadable captured range')
                break
            combined = carry + raw
            base = cursor - len(carry)
            for match in ASCII.finditer(combined):
                if match.end() == len(combined) and cursor + size < run.end:
                    continue  # Hold a split string for the next chunk.
                va = base + match.start()
                if va in seen:
                    continue
                text = match.group().decode('ascii')
                kind, value = _classify(text)
                if kind:
                    seen.add(va)
                    evidence_va = va + text.find(value)
                    mapping = memory.find_mapping(evidence_va)
                    store.add(kind, dict(text=value, preview=text[:256]),
                              address=evidence_va, size=len(value),
                              source_mapping=(dict(path=mapping.path,
                                  start=hex(mapping.start), end=hex(mapping.end),
                                  file_backed=mapping.is_file_backed,
                                  shared=mapping.is_shared) if mapping else None),
                              reason='byte pattern; no typed ownership or execution proof')
            carry = combined[-4096:]
            cursor += size
            scanned += size
    if scanned >= max_bytes:
        store.issues.append('data scan byte budget reached')
    return scanned


def recover_artifacts(memory, metadata, state, code):
    store = _Store(memory)
    scanned = _carve(memory, store)
    # Static API references prove that this instruction exists in captured code,
    # not that it ran. Keep app call sites; a libc call inside libc alone does
    # not establish that the target application used that API. Duplicate
    # calls are retained by call-site address.
    main_calls = {item['entry'] for item in code['functions']
                  if item['module'] == metadata['main_image']}
    api_by_call = {}
    for call in code['calls']:
        if call['caller'] not in main_calls:
            continue
        category = _api_kind(call['target_name'])
        if category is None:
            continue
        artifact = store.add('api_reference',
            dict(category=category, api=call['target_name']), status='candidate',
            reason='static call capability; execution and outcome unproven',
            evidence=call['evidence'],
            code_reference=dict(function=call['caller'], call_pc=call['pc']))
        if artifact:
            api_by_call[call['pc']] = artifact
            store.link('fn_' + call['caller'][2:], artifact['id'], 'static_call',
                       evidence_ids=artifact['evidence_ids'])
    # A static, ABI-derived argument address may point to bytes in this Core.
    # Keep those captured bytes separate from the claim that the call executed.
    for function in code['functions']:
        view = function.get('source_view') or {}
        for call in view.get('calls', []):
            parent = api_by_call.get(call['pc'])
            if parent is None:
                continue
            for index, argument in enumerate(call['arguments']):
                observed = argument.get('snapshot_string')
                if observed is None or argument['role'] not in ('path', 'command', 'src'):
                    continue
                child = store.add('api_argument_snapshot',
                    dict(api=call['target'], role=argument['role'],
                         index=index, text=observed['text'], call_pc=call['pc']),
                    address=int(observed['va'], 16), size=len(observed['text']),
                    status='candidate',
                    reason='Core string at ABI-derived argument address; call execution unproven')
                if child:
                    store.link(parent['id'], child['id'], 'argument_snapshot_candidate',
                               status='candidate',
                               evidence_ids=parent['evidence_ids'] + child['evidence_ids'])
    vptr_artifacts = {}
    for item in state['cpp_vptr_candidates']:
        artifact = store.add('cpp_vptr_candidate',
                  dict(vtable_symbol=item['vtable_symbol'],
                       vtable_address_point=item['vtable_address_point'],
                       vptr_slot=item['slot_va']), address=int(item['slot_va'], 16), size=8,
                  reason=item['reason'])
        if artifact:
            vptr_artifacts[int(item['slot_va'], 16)] = artifact
    # A method's static field access and a captured object's bytes are distinct
    # observations. The relation between them stays a candidate: no trace
    # establishes that this particular object was the method's receiver.
    field_bytes = {}
    pointed_bytes = {}
    vptr_field_links = set()
    field_pointer_links = set()
    for function in code['functions']:
        view = function.get('source_view') or {}
        instructions = {row['pc']: row for row in function['instructions']}
        for access in view.get('cpp_field_accesses', []):
            insn = instructions.get(access['pc'])
            if insn is None:
                continue
            instruction_evidence = dict(kind='core_bytes', va=access['pc'],
                core_offset=insn['core_offset'], size=insn['size'])
            use = store.add('cpp_field_access_candidate',
                dict(function=function['entry'], pc=access['pc'],
                     class_candidates=access['class_candidates'],
                     field_label=access['field_label'],
                     byte_offset=access['byte_offset'],
                     operation=access['operation']),
                evidence=instruction_evidence,
                reason='static access relative to candidate this pointer; execution unproven')
            if use is None:
                continue
            for instance in access['instances']:
                address = int(instance['field_va'], 16)
                size = instance['observed_bytes']
                key = (address, size)
                observed = field_bytes.get(key)
                if observed is None:
                    observed = store.add('cpp_field_bytes',
                        dict(raw_hex=instance['raw_hex'],
                             class_candidate=instance['class_candidate'],
                             field_label=access['field_label'],
                             byte_status='observed',
                             interpretation_status='candidate'),
                        address=address, size=size, status='candidate',
                        reason='bytes observed in Core; class and field meaning are candidates')
                    if observed is not None:
                        field_bytes[key] = observed
                if observed is None:
                    continue
                store.link(use['id'], observed['id'], 'possible_instance_field',
                    evidence_ids=use['evidence_ids'] + observed['evidence_ids'])
                vptr = vptr_artifacts.get(int(instance['subobject_vptr_slot'], 16))
                pair = (vptr['id'], observed['id']) if vptr is not None else None
                if pair is not None and pair not in vptr_field_links:
                    store.link(vptr['id'], observed['id'], 'subobject_offset_bytes',
                        evidence_ids=vptr['evidence_ids'] + observed['evidence_ids'])
                    vptr_field_links.add(pair)
                pointed = instance.get('pointer_target')
                if pointed is not None:
                    pointer_key = (pointed['pointer_va'], pointed['text'])
                    value = pointed_bytes.get(pointer_key)
                    if value is None:
                        value = store.add('cpp_field_pointer_string_candidate',
                            dict(text=pointed['text'],
                                 interpretation_status=pointed['interpretation_status']),
                            address=int(pointed['pointer_va'], 16),
                            size=len(pointed['text']),
                            reason='captured pointer target is printable; field type unproven')
                        if value is not None:
                            pointed_bytes[pointer_key] = value
                    if value is not None:
                        pointer_pair = (observed['id'], value['id'])
                        if pointer_pair not in field_pointer_links:
                            store.link(observed['id'], value['id'],
                                'points_to_printable_bytes',
                                evidence_ids=observed['evidence_ids']
                                             + value['evidence_ids'])
                            field_pointer_links.add(pointer_pair)
    for mapping in memory.mappings:
        if mapping.is_shared:
            store.add('shared_mapping', dict(start=hex(mapping.start),
                end=hex(mapping.end), path=mapping.path, selected=mapping.selected),
                status='candidate', reason='mapping exists; peer and access history unknown')
    # Only a pointer directly landing inside the retained string is linked.
    positioned = []
    for artifact in store.artifacts:
        if artifact['kind'] not in ('url_candidate', 'domain_candidate',
                                    'ip_candidate', 'pem_header_candidate'):
            continue
        first = store.evidence.get(artifact['evidence_ids'][0]) if artifact['evidence_ids'] else None
        if first and first['kind'] == 'core_bytes':
            positioned.append((int(first['va'], 16), first['size'], artifact))
    positioned.sort(key=lambda item: item[0])
    positions = [item[0] for item in positioned]

    def string_at(target):
        index = bisect_right(positions, target) - 1
        if index >= 0:
            start, length, artifact = positioned[index]
            if start <= target < start + length:
                return artifact
        return None

    for root in state['roots']:
        target = int(root['target_va'], 16)
        source = root['kind'] + ':' + root['slot_va']
        target_string = string_at(target)
        target_vptr = vptr_artifacts.get(target)
        if not target_string and not target_vptr:
            continue
        root_evidence = store.byte_evidence(int(root['slot_va'], 16), 8)
        if target_string:
            store.link(source, target_string['id'], 'pointer_into_candidate',
                       status='candidate', evidence_ids=([root_evidence] if root_evidence else [])
                       + target_string['evidence_ids'])
        if target_vptr:
            store.link(source, target_vptr['id'], 'pointer_to_vptr_slot',
                       status='candidate', evidence_ids=([root_evidence] if root_evidence else [])
                       + target_vptr['evidence_ids'])

    # A polymorphic object's first few words may contain pointers into data.
    # Without allocator size or a class layout this is only a proximity hint.
    for slot, vptr_artifact in vptr_artifacts.items():
        for offset in range(8, 64, 8):
            address = slot + offset
            if not memory.is_captured(address, 8):
                break
            try:
                target = int.from_bytes(memory.read_va(address, 8), 'little')
            except (OSError, ValueError, MemoryReadError):
                break
            target_string = string_at(target)
            if target_string is None:
                continue
            field_evidence = store.byte_evidence(address, 8)
            store.link(vptr_artifact['id'], target_string['id'],
                       'near_vptr_pointer_into_candidate', status='candidate',
                       evidence_ids=([field_evidence] if field_evidence else [])
                       + target_string['evidence_ids'])
    return dict(status='partial' if store.issues else 'complete',
                artifacts=store.artifacts, relations=store.relations,
                evidence=store.evidence, scanned_bytes=scanned, issues=store.issues,
                execution_history=False,
                limitations=['Core alone has no authoritative process FD table',
                             'pattern and static call matches do not prove behavior'])
