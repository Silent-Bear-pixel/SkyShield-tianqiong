"""Per-worker HTTP defaults, loaded through the worker's private PYTHONPATH.

Libraries are patched only when the script imports them. Explicit request or
session headers retain precedence. Nothing is installed in the host Python.
"""
import importlib.abc
import importlib.machinery
import os
import sys

_agent = os.environ.get("SKYSHIELD_HTTP_USER_AGENT", "")
_targets = {"requests.sessions", "httpx._client", "urllib.request"}


def _apply(name, module):
    if name == "httpx._client":
        # HTTPX's headers setter consults this module default when constructing
        # each Client/AsyncClient, then overlays explicitly supplied headers.
        module.USER_AGENT = _agent
    elif name == "requests.sessions":
        original = module.Session.__init__

        def initialize(session, *args, **kwargs):
            original(session, *args, **kwargs)
            current = session.headers.get("User-Agent", "")
            if not current or current.lower().startswith("python-requests/"):
                session.headers["User-Agent"] = _agent

        module.Session.__init__ = initialize
    elif name == "urllib.request":
        original = module.OpenerDirector.__init__

        def initialize(opener, *args, **kwargs):
            original(opener, *args, **kwargs)
            opener.addheaders = [
                (key, _agent if key.lower() == "user-agent" and value.startswith("Python-urllib/") else value)
                for key, value in opener.addheaders
            ]

        module.OpenerDirector.__init__ = initialize


class _DefaultsLoader(importlib.abc.Loader):
    def __init__(self, original, name):
        self.original, self.name = original, name

    def create_module(self, spec):
        create = getattr(self.original, "create_module", None)
        return create(spec) if create else None

    def exec_module(self, module):
        self.original.exec_module(module)
        _apply(self.name, module)

    def __getattr__(self, name):
        return getattr(self.original, name)


class _DefaultsFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname not in _targets:
            return None
        spec = importlib.machinery.PathFinder.find_spec(fullname, path, target)
        if spec is not None and spec.loader is not None:
            spec.loader = _DefaultsLoader(spec.loader, fullname)
        return spec


if _agent.startswith("Mozilla/5.0") and "\r" not in _agent and "\n" not in _agent:
    for _name in _targets:
        if _name in sys.modules:
            _apply(_name, sys.modules[_name])
    sys.meta_path.insert(0, _DefaultsFinder())
