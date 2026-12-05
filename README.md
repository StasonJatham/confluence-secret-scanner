# Confluence Secret Scanner

A read-only, standalone PowerShell scanner for Confluence Data Center. It scans page and blog post content, saved revisions, and current certificate and key attachments. It uses selected Gitleaks and Secrets Patterns DB rules plus custom checks for English and German credential labels, including `Password`, `Passwort`, `Kennwort`, and `API-Schlüssel`.

## Quick start

1. Save `Scan-Confluence.ps1` in a private working directory on a machine that can reach your Confluence server.
2. In **LOCAL SETTINGS**, set `$ConfluenceHost` to your HTTPS base URL, including any context path, and enter a Confluence personal access token in `$ConfluenceToken`. You can also leave the token blank and enter it at the prompt.
3. For a seeded crawl, set `$SeedUrlsFile` to a text file with one URL per line. See [the seed example](examples/seeds.example.txt). With an empty seed setting and a new report, the scanner starts with the content your account can list.
4. Run from Windows PowerShell 5.1 or later. No additional modules or executables are needed.

```powershell
.\Scan-Confluence.ps1
```

The scanner uses the token's Confluence permissions. It follows recognized same-origin page links. Each request is paced, and retries honor `Retry-After`.

## Scan one page

```powershell
.\Scan-Confluence.ps1 -PageUrl 'https://wiki.example.com/pages/viewpage.action?pageId=12345'
```

This scans that page, its history, and its certificate and key attachments without following links. It writes a new timestamped CSV unless you specify a new report path with `-OutputPath`.

## Findings and resume

Findings appear in red in an interactive console. The CSV contains `secret`, `rule`, `url`, `responsible_user`, and `email`. Secret values are included by default. Use `-RedactSecrets` with a new report to mask them. Treat CSVs, seed lists, configured scripts, and state journals as sensitive.

A regular crawl writes `findings.csv` and `findings.csv.state.jsonl`. Keep the two files together. Restart with the same settings to resume without rescanning completed pages. Add new seed URLs before restarting. Use a new report and state for a fresh scan. Newly completed pages record their full page URL and historical revision URLs in the journal.

Exit codes are `0` for no findings, `1` for findings, and `2` for an incomplete scan or error. Unavailable targets and skipped attachments are reported in the console summary.

For local diagnostics, run `.\Scan-Confluence.ps1 -DetailedLog`. This creates a timestamped `crawl-*.log.jsonl` beside the CSV. Use `-DetailedLog -LogPath .\debug.jsonl` to choose a new file. The log records request timing and retries, page and revision IDs, checkpoint outcomes, and run totals. A crawl ID correlates runs against the same journal. The CSV and journal remain the sources for finding values and URLs. If the optional log cannot be written, the scanner warns and continues.

## Offline report

Open [report.html](report.html) in a browser and choose your findings CSV. The report stays local and provides search, filters, and charts. Choose English or Deutsch in the header. Secret values are shown by default. Turn off Show secrets to hide the column. For a management copy, use your browser’s Print or Save as PDF. The print layout includes the charts and current results page. Turn off Show secrets before printing if you want to omit the secret column.

![Offline report with synthetic findings showing credential charts, filters, and the results table](examples/report-screenshot.png)

## Coverage and verification

Rules identify potential exposures for review. Unlabeled passwords can be missed, and examples can trigger findings. Historical attribution depends on the available revisions and account metadata. Attachment scanning checks the current version of selected certificate and key files, with a 2 MiB default size limit.

Run the offline smoke test without a token:

```powershell
powershell.exe -NoProfile -File .\Scan-Confluence.ps1 -SelfTest
```

The script passed static compatibility checks for Windows PowerShell 5.1. Mock API tests ran on PowerShell 7.4 and covered page history, seeded crawling, CSV output, attachments, and restart recovery. Test against a small set of pages on your own instance before starting a full crawl.

## Attribution

Selected rules are adapted from [Gitleaks v8.30.1](https://github.com/gitleaks/gitleaks/tree/v8.30.1) and [Secrets Patterns DB](https://github.com/mazen160/secrets-patterns-db). The Gitleaks license is included in [LICENSE.gitleaks](LICENSE.gitleaks). The script includes the Secrets Patterns DB attribution and license link.
