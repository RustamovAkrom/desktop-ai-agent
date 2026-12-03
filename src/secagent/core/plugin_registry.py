"""In-memory registry for optional plugins."""

from dataclasses import dataclass

from secagent.core.plugin_contract import BasePlugin, PluginMetadata


@dataclass(frozen=True, slots=True)
class RegisteredPlugin:
    metadata: PluginMetadata
    instance: BasePlugin


class PluginRegistry:
    def __init__(self) -> None:
        self._plugins: dict[str, RegisteredPlugin] = {}

    def register(self, plugin: BasePlugin) -> None:
        metadata = plugin.metadata
        normalized_name = metadata.name.strip().lower().replace("_", "-")
        valid_characters = all(
            char in "abcdefghijklmnopqrstuvwxyz0123456789-" for char in normalized_name
        )
        if not normalized_name or not valid_characters:
            raise ValueError(f"Invalid plugin name: {metadata.name!r}")
        if not metadata.version.strip():
            raise ValueError(f"Plugin {normalized_name!r} has an empty version")
        if normalized_name in self._plugins:
            raise ValueError(f"Plugin {normalized_name!r} is already registered")

        self._plugins[normalized_name] = RegisteredPlugin(
            metadata=PluginMetadata(
                name=normalized_name,
                version=metadata.version.strip(),
                description=metadata.description.strip(),
            ),
            instance=plugin,
        )

    def all(self) -> tuple[RegisteredPlugin, ...]:
        return tuple(self._plugins[name] for name in sorted(self._plugins))

    def get(self, name: str) -> RegisteredPlugin | None:
        return self._plugins.get(name.strip().lower().replace("_", "-"))
