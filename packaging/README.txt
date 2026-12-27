AegisMCP Desktop v1.3.2 (Windows 11 x64, English LTR)
======================================================

No Python installation, account, API key, or paid service is required.

Quick Start
-----------
1. Extract the entire ZIP to a writable folder (Unicode paths and spaces are supported).
2. Double-click AegisMCP.exe.
3. Because this local build is unsigned, Windows SmartScreen may show a prompt on first launch:
   choose "More info" -> "Run anyway" if you trust the package checksum (SHA256SUMS.txt).
4. First run requires zero internet access:
   - Click "Run Offline Demo" on Overview to run the bundled synthetic pipeline.
   - Click "Import My Logs (Private)" to analyze your own CSV or Zeek conn.log files offline.
   - Optional IoT-23 public benchmark downloads require explicit user consent.

CLI Usage
---------
- aegis-cli.exe offline      Train and evaluate using verified local cache (data/cache).
- aegis-cli.exe check        Run local readiness checks.

Storage & Privacy
-----------------
- Default data directory: %LOCALAPPDATA%\AegisMCP
- Override: set AEGIS_HOME=<path>, or place an empty portable.flag next to AegisMCP.exe.
- All remote model providers and external MCP connections are disabled by default.
- Third-party license notices: LICENSES\NOTICES.txt.
- Verify file integrity anytime using SHA256SUMS.txt.
