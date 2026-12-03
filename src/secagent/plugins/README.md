# Optional plugins

Each plugin lives in its own directory and provides a `plugin.py` module with a `create_plugin()` factory.

The factory must return an instance of `secagent.core.plugin_contract.BasePlugin`.

Plugins are trusted Python code and run with the permissions of the current user. The loader does not download, install, sandbox, or automatically update plugins. Only add code you have reviewed and trust.

A plugin directory is optional. Missing or broken plugins are reported and do not prevent the CLI from starting.
