import os
import stat
from contextlib import ExitStack

_MAX_FILE = 2_000_000
_MAX_OUTPUT = 64_000
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def use_audit_roots(roots):
    """Set driver-approved directories before attaching audit_source to workers."""
    global _audit_roots, _root_stack
    with ExitStack() as stack:
        approved = {name: _open(stack, os.path.realpath(root, strict=True), _DIR) for name, root in roots.items()}
        _root_stack.close()
        _audit_roots = approved
        _root_stack = stack.pop_all()


_audit_roots = {}
_root_stack = ExitStack()


def _parts(path):
    if not path:
        return []
    parts = path.split('/')
    if ':' in path or '\\' in path or '\x00' in path or any(
        part.casefold() in ('', '.', '..', '.git') for part in parts
    ):
        raise ValueError('Expected a plain relative path within an approved root')
    return parts


def _open(stack, name, flags, parent=None):
    fd = os.open(name, flags, dir_fd=parent)
    stack.callback(os.close, fd)
    return fd


def _lines(parent, name):
    with ExitStack() as stack:
        fd = _open(stack, name, _FILE, parent)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > _MAX_FILE:
            raise ValueError('Not a bounded regular text file')
        with open(fd, 'rb', closefd=False) as source:
            data = source.read(_MAX_FILE + 1)
    if len(data) > _MAX_FILE or b'\x00' in data:
        raise ValueError('Not a bounded regular text file')
    return data.decode('utf-8').split('\n')


def _format(rows):
    out = []
    length = 0
    for row in rows:
        size = len(row.encode('utf-8')) + 1
        if length + size > _MAX_OUTPUT:
            out.append('[Output limit reached; use a narrower range or search]')
            break
        out.append(row)
        length += size
    return '\n'.join(out)


def _matches(parent, path, needle):
    count = 0
    for folder, dirs, files, fd in os.fwalk('.', dir_fd=parent, follow_symlinks=False):
        count += 1
        dirs[:] = sorted(name for name in dirs if name.casefold() != '.git')
        if count > 500:
            yield '[Search inspected 500 entries; select a smaller directory]'
            return
        for name in sorted(name for name in files if name.casefold() != '.git'):
            count += 1
            if count > 500:
                yield '[Search inspected 500 entries; select a smaller directory]'
                return
            try:
                lines = _lines(fd, name)
            except (OSError, ValueError):
                continue
            location = os.path.normpath(os.path.join(path, folder, name))
            for number, line in enumerate(lines, 1):
                if needle in line:
                    yield f'{location}:{number}: {line[:1000]}'


@tool
def audit_source(root: str, op: str, path: str = '', start: int = 1, end: int = 200, needle: str = '') -> str:
    """Read numbered lines, list a directory, or search literal text within an approved root.

    root is the driver's root label. path is relative (empty means the root directory).
    op is read (inclusive start and end, up to 400 lines), list, or search (nonempty needle).
    """
    if root not in _audit_roots:
        raise ValueError('Unknown approved root')
    parts = _parts(path)
    with ExitStack() as stack:
        parent = _audit_roots[root]
        for part in parts[:-1] if op == 'read' else parts:
            parent = _open(stack, part, _DIR, parent)
        if op == 'read' and parts and 1 <= start <= end <= start + 399:
            lines = _lines(parent, parts[-1])
            return _format(f'{n}: {lines[n - 1]}' for n in range(start, min(len(lines), end) + 1))
        if op == 'list':
            with os.scandir(parent) as entries:
                return _format(entry.name for entry in entries if entry.name.casefold() != '.git')
        if op == 'search' and 0 < len(needle) <= 200:
            return _format(_matches(parent, path, needle))
    raise ValueError('Expected list, read with a bounded line range, or search with a literal needle')
