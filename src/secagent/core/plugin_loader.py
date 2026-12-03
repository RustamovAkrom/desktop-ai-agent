"""Discovery and loading of trusted local optional plugins."""

import hashlib
import importlib.util
import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

from secagent.core.plugin_contract import BasePlugin
from secagent.core.plugin_registry import PluginRegistry

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class PluginLoadStatus:
    name: str
    loaded: bool
    message: str


class PluginLoader:
    """Load plugins from configured directories without making them mandatory."""

    def __init__(self, plugin_dirs: list[Path]) -> None:
        self.plugin_dirs = plugin_dirs

    def load_all(self, registry: PluginRegistry) -> tuple[PluginLoadStatus, ...]:
        statuses: list[PluginLoadStatus] = []
        seen_directories: set[Path] = set()

        for plugin_root in self.plugin_dirs:
            root = plugin_root.expanduser().resolve()
            if root in seen_directories or not root.is_dir():
                continue
            seen_directories.add(root)

            for plugin_dir in sorted(root.iterdir()):
                if not plugin_dir.is_dir() or plugin_dir.name.startswith("_"):
                    continue
                plugin_file = plugin_dir / "plugin.py"
                if not plugin_file.is_file():
                    continue

                try:
                    plugin = self._instantiate(plugin_file)
                    plugin.initialize(registry)
                    registry.register(plugin)
                    statuses.append(
                        PluginLoadStatus(
                            name=plugin.metadata.name,
                            loaded=True,
                            message="loaded",
                        )
                    )
                except Exception as exc:  # A broken optional plugin must not stop the app.
                    logger.exception("Optional plugin %s failed to load", plugin_dir.name)
                    statuses.append(
                        PluginLoadStatus(
                            name=plugin_dir.name,
                            loaded=False,
                            message=f"{type(exc).__name__}: {exc}",
                        )
                    )

        return tuple(statuses)

    @staticmethod
    def _instantiate(plugin_file: Path) -> BasePlugin:
        resolved_file = plugin_file.resolve()
        digest = hashlib.sha256(str(resolved_file).encode("utf-8")).hexdigest()[:12]
        module_name = f"secagent_local_plugin_{plugin_file.parent.name}_{digest}"
        spec = importlib.util.spec_from_file_location(module_name, resolved_file)
        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot create an import spec for {resolved_file}")

        module: ModuleType = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        try:
            spec.loader.exec_module(module)
            factory = getattr(module, "create_plugin", None)
            if not callable(factory):
                raise TypeError("plugin.py must expose create_plugin()")

            plugin = factory()
            if not isinstance(plugin, BasePlugin):
                raise TypeError("create_plugin() must return a BasePlugin instance")
            return plugin
        except Exception:
            sys.modules.pop(module_name, None)
            raise
