"""
Example Plugin – demonstrates the ForensicAnalyzer plugin API
Copy this file and modify to create your own analysis plugin.
"""

from plugins.plugin_manager import PluginBase


class ExampleHashCheckPlugin(PluginBase):
    NAME = "Example Hash Checker"
    VERSION = "1.0"
    DESCRIPTION = "Example plugin: verifies hashes of evidence items"
    AUTHOR = "ForensicAnalyzer"
    MODULE_TYPE = "analysis"

    def run(self, data: dict) -> dict:
        """
        data keys:
          - case: dict of case metadata
          - evidence: list of evidence dicts
          - db: DatabaseManager instance
          - logger: AuditLogger instance
        """
        evidence = data.get("evidence", [])
        results = []

        for ev in evidence:
            results.append({
                "evidence_id": ev.get("evidence_id", ""),
                "name": ev.get("name", ""),
                "md5": ev.get("md5", "N/A"),
                "sha256": ev.get("sha256", "N/A"),
                "check": "Hash recorded" if ev.get("md5") else "No hash available",
            })

        return {
            "success": True,
            "message": f"Checked {len(results)} evidence items",
            "results": results,
        }
