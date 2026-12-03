from pathlib import Path

from secagent.core.plugin_loader import PluginLoader
from secagent.core.plugin_registry import PluginRegistry


PLUGIN_SOURCE = '''
from secagent.core.plugin_contract import BasePlugin, PluginMetadata

class ExamplePlugin(BasePlugin):
    @property
    def metadata(self):
        return PluginMetadata("example", "0.1.0", "Test plugin")

def create_plugin():
    return ExamplePlugin()
'''


def test_missing_plugin_directory_is_ignored(tmp_path: Path) -> None:
    registry = PluginRegistry()
    statuses = PluginLoader([tmp_path / "does-not-exist"]).load_all(registry)
    assert statuses == ()
    assert registry.all() == ()


def test_valid_plugin_is_loaded(tmp_path: Path) -> None:
    plugin_dir = tmp_path / "example"
    plugin_dir.mkdir()
    (plugin_dir / "plugin.py").write_text(PLUGIN_SOURCE, encoding="utf-8")

    registry = PluginRegistry()
    statuses = PluginLoader([tmp_path]).load_all(registry)

    assert len(statuses) == 1
    assert statuses[0].loaded is True
    assert registry.get("example") is not None


def test_broken_plugin_does_not_stop_discovery(tmp_path: Path) -> None:
    broken = tmp_path / "broken"
    valid = tmp_path / "valid"
    broken.mkdir()
    valid.mkdir()
    (broken / "plugin.py").write_text("raise RuntimeError('broken')", encoding="utf-8")
    (valid / "plugin.py").write_text(PLUGIN_SOURCE, encoding="utf-8")

    registry = PluginRegistry()
    statuses = PluginLoader([tmp_path]).load_all(registry)

    assert len(statuses) == 2
    assert statuses[0].loaded is False
    assert statuses[1].loaded is True
