"""Stable contract implemented by optional plugins."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from secagent.core.plugin_registry import PluginRegistry


@dataclass(frozen=True, slots=True)
class PluginMetadata:
    name: str
    version: str
    description: str


class BasePlugin(ABC):
    """Base class for trusted, locally installed plugins."""

    @property
    @abstractmethod
    def metadata(self) -> PluginMetadata:
        """Return immutable plugin metadata."""

    def initialize(self, registry: "PluginRegistry") -> None:
        """Initialize the plugin and optionally register capabilities."""
        return None

    def shutdown(self) -> None:
        """Release plugin resources before application shutdown."""
        return None
