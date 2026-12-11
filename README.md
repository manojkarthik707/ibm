# SENTINEX — AI-Powered SOC & Security Log Analyzer

A fast, zero-dependency, browser-based **Security Log Analyzer** for inspecting large Linux `auth.log` / `secure` logs and Apache/Nginx access logs locally without uploading data to external servers.

## Features
- **Upload or Drag-and-Drop**: Supports `.log`, `.txt`, `.access`, and `.out` files with asynchronous chunked parsing so large files remain responsive.
- **Auto-Detection & Multi-Format Parsing**:
  - **Linux Auth / SSH (`auth.log`, `secure`)**: Detects `Failed password`, `Invalid user`, `PAM authentication failure`, `maximum authentication attempts exceeded`, `sudo` password failures, and `Accepted password/publickey` logins (both syslog and ISO-8601 timestamps).
  - **Apache / Nginx Access Logs**: Detects HTTP `401`/`403` auth failures, login endpoint brute-forcing (`/wp-login.php`, `/api/auth/login`, `/admin`), exploit probes (SQLi, XSS, path traversal, `.env`/`.git` probing), and scanner user-agents (`sqlmap`, `Nikto`, `Hydra`, etc.).
- **Summary KPIs**: Total lines parsed, failed logins, suspicious probes, attacker IP count, and peak attack hour.
- **Interactive Hourly Activity Chart**: Custom HiDPI canvas stacked bar chart with 24-hour and chronological timeline views, hover tooltips, and click-to-filter by hour.
- **Top Attacker IPs & Targeted Accounts/Endpoints**: Ranked attacker table with threat severity badges (`critical`, `high`, `medium`, `low`), targeted usernames/paths, and click-to-filter integration.
- **Searchable Event Inspector & Export**: Filter by category, IP, hour, target, or search text, paginate results, and export reports to **CSV** or **JSON**.

## Quick Start
1. Open [index.html](index.html) directly in any modern browser, or serve the folder locally:
   ```powershell
   # Optional local static server using PowerShell or any HTTP server
   ```
2. Drag and drop a log file (for example, `samples/sample-auth.log` or `samples/sample-apache.log`), or click **Load Sample Auth Log** / **Load Sample Apache Log**.

## Project Files
- `index.html` — Dashboard structure and layout
- `styles.css` — Responsive dark SOC theme
- `parser.js` — Asynchronous chunked `auth.log` & Apache/Nginx parser
- `charts.js` — Interactive HiDPI canvas hourly activity chart
- `app.js` — UI state, filtering, pagination, and CSV/JSON export
- `samples/` — Realistic sample `sample-auth.log` and `sample-apache.log` files
- `samples.js` — Embedded sample presets for offline `file://` usage
- `tests/test.html` — Browser-based parser unit tests
