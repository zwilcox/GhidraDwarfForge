"""Load a fresh copy of a path-based test fixture, including hyphenated scripts."""
import importlib.util


def load_module(name, path):
    """Execute a fresh copy of a module from its source file."""
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f'Cannot load {name} from {path}')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
