"""Loads service configuration, with support for an !include tag (synthetic demo code)."""

import os

import yaml


class IncludeLoader(yaml.Loader):
    """YAML loader that understands `!include other.yaml`."""


def _include(loader: IncludeLoader, node: yaml.Node):
    base = os.path.dirname(loader.name)
    return load_config(os.path.join(base, loader.construct_scalar(node)))


IncludeLoader.add_constructor("!include", _include)


def load_config(path: str) -> dict:
    with open(path) as f:
        return yaml.load(f, Loader=IncludeLoader)
