#!/usr/bin/env python3
"""Print one sha256 for the Cloudscape UI source, so a prebuilt UI can be
matched to the code it was built from.

    python3 scripts/ui_source_hash.py [cloudscape-ui dir]

It hashes each file of SOURCES (src/ walked whole) by its path relative to the
UI folder and its bytes, in sorted order. scripts/build-ui-asset.sh writes the
result into the release asset; scripts/install.sh uses the asset only when it
equals the hash of the local clone. Standard library only: it runs before the
venv has any packages.
"""
import hashlib
import os
import sys

# The files whose change needs a UI rebuild. Same list as
# OutputGenerator.CLOUDSCAPE_SOURCES (a test checks they match).
SOURCES = ('src', 'package.json', 'package-lock.json', 'index.html', 'vite.config.js')


def _files(ui_dir):
    for name in SOURCES:
        path = os.path.join(ui_dir, name)
        if os.path.isfile(path):
            yield name
            continue
        for dirpath, dirs, files in os.walk(path):
            dirs.sort()
            for f in files:
                yield os.path.relpath(os.path.join(dirpath, f), ui_dir).replace(os.sep, '/')


def ui_source_hash(ui_dir):
    h = hashlib.sha256()
    for rel in sorted(_files(ui_dir)):
        with open(os.path.join(ui_dir, rel), 'rb') as fh:
            data = fh.read()
        h.update(f'{rel}\0{len(data)}\0'.encode())
        h.update(data)
    return h.hexdigest()


def main(argv):
    default = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'cloudscape-ui')
    ui_dir = argv[1] if len(argv) > 1 else default
    if not os.path.isfile(os.path.join(ui_dir, 'package.json')):
        print(f'ERROR: {ui_dir} is not the cloudscape-ui folder', file=sys.stderr)
        return 1
    print(ui_source_hash(ui_dir))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
