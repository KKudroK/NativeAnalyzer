"""Native five-layer session using the integrated repository's input contract."""

import json
from pathlib import Path

from memory_input import BuildInfoReport, InputLimits, ProcessMemory, RoutingDecision
from memory_input.images import discover_images
from memory_input.models import PreparedInput

from .elf_metadata import recover_metadata
from .state import recover_state
from .code import recover_code
from .artifacts import recover_artifacts


def _save(path, data):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write('\n')


def analyze_native(core, manifest, output, *, max_functions=1200,
                   hash_core=False, progress=None):
    """Analyze one PodDump C/C++ Core, never execute it or read its ELF path.

    'native' means a Linux x86-64 native ELF, not a proven C or C++ source
    language. It is an explicit backend choice; absence of Go BuildInfo alone
    must never automatically route a process here as definitely C/C++.
    """
    output = Path(output)
    output.mkdir(parents=True)  # Exclusive reservation; never overwrite an existing result.
    saved = []

    def emit(stage, status, **details):
        if progress:
            progress(stage, status, details)

    try:
        emit('memory_input', 'running')
        with ProcessMemory.open(Path(core), Path(manifest), limits=InputLimits()) as memory:
            images = discover_images(memory, InputLimits())
            if hash_core:
                memory.compute_core_hash()
            memory.verify_unchanged()
            prepared = PreparedInput(memory, images, BuildInfoReport(),
                RoutingDecision('native_selected', backend_key='native-linux-amd64',
                                image_id=images.main_image_id,
                                reasons=('explicit native backend; C/C++ language not presumed',)))
            input_report = prepared.to_dict()
            input_report['backend'] = 'native-linux-amd64'
            input_report['go_buildinfo_scan'] = 'not_run'
            emit('memory_input', 'complete', images=len(images.images))

            emit('metadata', 'running')
            metadata = recover_metadata(memory, images)
            emit('metadata', metadata['status'], functions=len(metadata['functions']))

            emit('runtime_state', 'running')
            state = recover_state(memory, images, metadata)
            emit('runtime_state', state['status'], threads=len(state['threads']))

            emit('code_reconstruction', 'running')
            code = recover_code(memory, metadata, state, max_functions=max_functions)
            emit('code_reconstruction', code['status'], functions=code['restored_functions'])

            emit('artifacts', 'running')
            artifacts = recover_artifacts(memory, metadata, state, code)
            emit('artifacts', artifacts['status'], artifacts=len(artifacts['artifacts']))
            memory.verify_unchanged()
            reports = (("memory-input.json", input_report),
                       ("metadata.json", metadata),
                       ("runtime-state.json", state),
                       ("code-reconstruction.json", code),
                       ("artifacts.json", artifacts))
            for name, report in reports:
                path = output / name
                _save(path, report)
                saved.append(path)
            memory.verify_unchanged()
            summary = dict(status='partial' if any(r.get('status') == 'partial' for _, r in reports)
                           else 'complete', backend='native-linux-amd64',
                           language_hint=metadata['language_hint'],
                           counts=dict(modules=len(metadata['modules']),
                                       indexed_functions=len(metadata['functions']),
                                       restored_functions=code['restored_functions'],
                                       semantic_functions=code['semantic_functions'],
                                       threads=len(state['threads']),
                                       cpp_vptr_candidates=len(state['cpp_vptr_candidates']),
                                       artifacts=len(artifacts['artifacts']),
                                       api_argument_snapshots=sum(
                                           item['kind'] == 'api_argument_snapshot'
                                           for item in artifacts['artifacts']),
                                       cpp_field_accesses=sum(
                                           len((item.get('source_view') or {}).get('cpp_field_accesses', []))
                                           for item in code['functions']),
                                       cpp_field_byte_artifacts=sum(
                                           item['kind'] == 'cpp_field_bytes'
                                           for item in artifacts['artifacts']),
                                       relations=len(artifacts['relations'])),
                           layers={name.replace('.json', '').replace('-', '_'):
                                   dict(status=report.get('status', 'complete'), output=str(output / name))
                                   for name, report in reports},
                           issues=list(dict.fromkeys([*metadata['issues'], *state['issues'],
                                                       *code['issues'], *artifacts['issues']])),
                           execution_history=False)
            return summary
    except BaseException:
        for path in reversed(saved):
            path.unlink(missing_ok=True)
        try:
            output.rmdir()
        except OSError:
            pass
        raise
