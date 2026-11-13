"""Explicit C/C++-candidate backend CLI. Go CLI remains unchanged."""

import argparse
import json
from pathlib import Path
import sys
import time

from .pipeline import analyze_native


def main(argv=None):
    parser = argparse.ArgumentParser(description='Analyze PodDump native ELF Core + manifest')
    parser.add_argument('--core', required=True, type=Path)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path, help='new output directory')
    parser.add_argument('--max-functions', type=int, default=1200)
    parser.add_argument('--hash-core', action='store_true')
    parser.add_argument('--format', choices=('text', 'json'), default='text')
    args = parser.parse_args(argv)
    if not 0 < args.max_functions <= 200000:
        parser.error('--max-functions must be in 1..200000')
    started = time.monotonic()

    def progress(stage, status, details):
        if args.format == 'text':
            extra = ' '.join(f'{key}={value}' for key, value in details.items())
            print(f'[{stage}] {status} {extra}'.rstrip(), file=sys.stderr)

    try:
        result = analyze_native(args.core, args.manifest, args.out,
                                max_functions=args.max_functions,
                                hash_core=args.hash_core, progress=progress)
    except Exception as exc:
        # The CLI boundary must remain machine-readable even for malformed
        # Core fields or an unexpected parser error. Preserve the exception
        # class so callers can distinguish input failures from code defects.
        print(json.dumps(dict(status='failed', error_type=type(exc).__name__,
                              error=str(exc)), ensure_ascii=False), file=sys.stderr)
        return 1
    result['elapsed_ms'] = round((time.monotonic() - started) * 1000, 2)
    if args.format == 'json':
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(f"Native analysis: {result['status']} / {result['language_hint']} / "
              f"{result['elapsed_ms']} ms")
        for key, value in result['counts'].items():
            print(f'  {key}: {value}')
        print('  Output:', args.out)
    return 0 if result['status'] == 'complete' else 2


if __name__ == '__main__':
    raise SystemExit(main())
