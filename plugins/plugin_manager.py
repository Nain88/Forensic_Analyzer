"""
Plugin System – Load external Python analysis modules dynamically
"""

import os
import importlib.util
import sys


class PluginBase:
    """Base class all ForensicAnalyzer plugins must inherit from."""
    NAME = "Unnamed Plugin"
    VERSION = "1.0"
    DESCRIPTION = "No description"
    AUTHOR = "Unknown"
    MODULE_TYPE = "analysis"   # analysis | report | import | export

    def run(self, data: dict) -> dict:
        """
        Execute the plugin.
        :param data: dict with keys: case, evidence_path, db, logger
        :return: dict with keys: success, results, message
        """
        raise NotImplementedError


class PluginManager:
    """Discovers and manages ForensicAnalyzer plugins."""

    def __init__(self, plugins_dir: str = None):
        self.plugins_dir = plugins_dir or os.path.join(
            os.path.dirname(__file__), "..", "plugins"
        )
        self._plugins: dict = {}

    def discover(self) -> list:
        """Scan plugins directory and load all valid plugins."""
        self._plugins.clear()
        if not os.path.isdir(self.plugins_dir):
            return []

        for fname in os.listdir(self.plugins_dir):
            if not fname.endswith(".py") or fname.startswith("_"):
                continue
            path = os.path.join(self.plugins_dir, fname)
            try:
                plugin = self._load_plugin(path)
                if plugin:
                    key = fname[:-3]
                    self._plugins[key] = plugin
            except Exception as e:
                print(f"[PluginManager] Failed to load {fname}: {e}")

        return list(self._plugins.values())

    def _load_plugin(self, path: str):
        """Load a single plugin file and return its class instance."""
        spec = importlib.util.spec_from_file_location("plugin", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # Find subclass of PluginBase
        for attr_name in dir(mod):
            obj = getattr(mod, attr_name)
            if (isinstance(obj, type) and
                    issubclass(obj, PluginBase) and
                    obj is not PluginBase):
                return obj()
        return None

    def get_plugins(self, module_type: str = None) -> list:
        """Return plugins, optionally filtered by type."""
        plugins = list(self._plugins.values())
        if module_type:
            plugins = [p for p in plugins if p.MODULE_TYPE == module_type]
        return plugins

    def run_plugin(self, name: str, data: dict) -> dict:
        """Run a specific plugin by key name."""
        plugin = self._plugins.get(name)
        if not plugin:
            return {"success": False, "message": f"Plugin '{name}' not found"}
        try:
            return plugin.run(data)
        except Exception as e:
            return {"success": False, "message": str(e), "results": []}
