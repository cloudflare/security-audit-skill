#!/usr/bin/env python3
"""Check the bench scripts against each other. No session, no network.

  selfcheck.py

Each script imports, and each name that one script reads from another
(`module.name`) exists there. Run it after an edit of a bench script: a
script that a long run started keeps its old modules, so a removed name
shows only when the next step starts.
"""
import ast
import importlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    sys.path.insert(0, str(HERE))
    names = sorted(p.stem for p in HERE.glob("*.py"))
    modules, errors = {}, []
    for name in names:
        try:
            modules[name] = importlib.import_module(name)
        except Exception as e:
            errors.append(f"{name}.py: import fails: {type(e).__name__}: {e}")
    for name in modules:
        tree = ast.parse((HERE / f"{name}.py").read_text())
        alias = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name in modules:
                        alias[a.asname or a.name] = a.name
            elif isinstance(node, ast.ImportFrom) and node.module in modules:
                for a in node.names:
                    if not hasattr(modules[node.module], a.name):
                        errors.append(f"{name}.py:{node.lineno}: {node.module} has no `{a.name}`")
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in alias:
                target = alias[node.value.id]
                if not hasattr(modules[target], node.attr):
                    errors.append(f"{name}.py:{node.lineno}: {target} has no `{node.attr}`")
    for line in errors:
        print(line)
    print(f"{len(modules)} of {len(names)} scripts import, {len(errors)} errors")
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
