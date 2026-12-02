#!/usr/bin/env python3
"""Check offline quick-start dependencies without installing or contacting anything."""
import shutil
import sys

COMMANDS = ('make', 'sh', 'bash', 'awk', 'cat', 'chmod', 'dirname', 'mkdir', 'sha256sum', 'tshark')


def check(which=shutil.which, version=None):
    version = sys.version_info if version is None else version
    missing = []
    if version < (3, 11):
        missing.append('Python >=3.11 (authors tested 3.12.3)')
    missing.extend(name for name in COMMANDS if which(name) is None)
    return missing


def main():
    missing = check()
    print('Python:', sys.version.split()[0])
    for name in COMMANDS:
        print(name + ': ' + ('available' if shutil.which(name) else 'MISSING'))
    if missing:
        print('Missing quick-start requirements: ' + ', '.join(missing))
        print('Without tshark, packet-oracle tests skip; install it for the full test suite.')
        return 1
    print('PASS offline quick-start dependencies; archives must be fetched separately.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
