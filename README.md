# Confluence Secret Scanner

A read-only PowerShell scanner for Confluence Data Center. It finds potential secret exposures in pages, blog posts, saved revisions, and current certificate and key attachments. It runs in Windows PowerShell 5.1 with built-in commands and writes a CSV you can open in the offline dashboard.

![Offline dashboard with synthetic findings, credential charts, filters, and the Context column](examples/report-screenshot.png)

## Quick start

1. Save [Scan-Confluence.ps1](Scan-Confluence.ps1) in a private working directory on a machine that can reach your Confluence server.
2. In **LOCAL SETTINGS**, set `$ConfluenceHost` to your HTTPS base URL, including any context path such as `/wiki`.
3. Create a Confluence personal access token. Leave `$ConfluenceToken` blank to enter it at the prompt, or supply it through `CONFLUENCE_API_TOKEN`. The scanner uses the account permissions associated with the token.
4. To start from specific pages, set `$SeedUrlsFile` to a text file with one URL per line. With no seeds on a fresh crawl, the scanner starts with content your account can list. [Example seed file](examples/seeds.example.txt)

```powershell
.\Scan-Confluence.ps1
```

The crawler follows recognized same-origin page links, paces requests with jitter, and honors `Retry-After` during retries.

### Parallel crawling

```powershell
.\Scan-Confluence.ps1 -ParallelRequests 5
```

Set `-ParallelRequests` to a value from 1 to 5. The default is 1. Parallel mode overlaps requests across pages and shares one request limiter and backoff across workers. One writer owns the CSV, crawl journal, and optional diagnostics log. Parallel findings appear as pages finish, so their order can vary between runs. The setting can change when resuming a crawl. Single-page scans run sequentially.

## Scan a single page

```powershell
.\Scan-Confluence.ps1 -PageUrl 'https://wiki.example.com/pages/viewpage.action?pageId=12345'
```

This checks the specified page, its history, and its eligible attachments. The crawl stops at that page. It writes a new timestamped CSV by default. To choose a destination, pass an unused path to `-OutputPath`.

## Findings and resume

| Output | Contents |
| --- | --- |
| Console | Live progress and red findings in an interactive console |
| `findings.csv` | `secret`, `rule`, `url`, `responsible_user`, `email`, and `context` |
| `findings.csv.state.jsonl` | Crawl checkpoints, including full page and revision URLs for completed pages |

Keep the CSV and state journal together. Restart with the same settings to resume from the saved checkpoint. The scanner reads seed files at startup, so add new URLs before restarting. Choose new output and state paths for a fresh crawl.

New CSVs include matched values and an unredacted excerpt from the source revision by default. Attachment findings show the filename and detected type. Use `-RedactSecrets` with a new report to mask matched values and leave the context column empty. Existing crawls can resume with their original CSV format. Treat CSVs, state journals, seed lists, and scripts containing tokens as sensitive.

Exit codes are `0` for no findings, `1` for findings, and `2` for an incomplete scan or error. See the console summary for unavailable targets and skipped attachments.

### Optional diagnostics

```powershell
.\Scan-Confluence.ps1 -DetailedLog
.\Scan-Confluence.ps1 -DetailedLog -LogPath .\debug.jsonl
```

Detailed logging is off by default. When enabled without a path, it writes a timestamped `crawl-*.log.jsonl` beside the CSV. The local log records request timing and retries, page and revision IDs, checkpoint outcomes, and run totals. A crawl ID links runs that share a journal. If the optional log cannot be written, the scanner warns and continues.

## Offline dashboard

Open the dashboard in your browser and select the findings CSV. Use search, filters, and charts to review the findings. Choose **English** or **Deutsch** in the header. **Show secrets** toggles both the secret and context columns, which are visible by default. Context is searchable while shown. [Open report.html](report.html)

Use your browser’s **Print** or **Save as PDF** to export the charts and current results page. Turn off **Show secrets** first to omit secrets and context.

## Detection coverage

- **Credentials and tokens** include provider-specific API keys, connection-string passwords, Basic Auth, `curl -u`, and `.netrc` entries.
- **English and German labels** include `Password`, `Passwort`, `Kennwort`, and `API-Schlüssel`.
- **Certificates and keys** include common inline blocks and current versions of selected attachments such as `.cert`, `.crt`, and `.pem`. The default attachment size limit is 2 MiB.

Findings are candidates for review. Unlabeled passwords can be missed, and examples can trigger matches. Historical attribution depends on the revisions and account metadata available through Confluence.

Run the offline smoke test without a token. Before a full crawl, try a small seed list on your instance.

```powershell
powershell.exe -NoProfile -File .\Scan-Confluence.ps1 -SelfTest
```

## Licenses and credits

Original project material is available under the [MIT License](LICENSE). Thanks to the maintainers and contributors of the rule collections used here.

| Source | Bundled material and terms |
| --- | --- |
| [Gitleaks v8.30.1](https://github.com/gitleaks/gitleaks/tree/v8.30.1) | Selected rules adapted for PowerShell. Copyright © 2019 Zachary Rice. The MIT notice is included in the script and in [LICENSE.gitleaks](LICENSE.gitleaks). |
| [Secrets Patterns DB by Mazin Ahmed and contributors](https://github.com/mazen160/secrets-patterns-db/blob/24984df1a3f78475132ed183cebce4452b601161/db/rules-stable.yml) | 18 adapted rules with changes to .NET regex syntax, match boundaries, case handling, and entropy thresholds. These adaptations are distributed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). |

At the pinned Secrets Patterns DB revision, the README says CC BY 4.0 and identifies TruffleHog data separately as AGPL. The upstream license file says CC BY-SA 4.0. This project follows the ShareAlike terms for the marked adaptations from the stable rules database. [Upstream README](https://github.com/mazen160/secrets-patterns-db/blob/24984df1a3f78475132ed183cebce4452b601161/README.md) · [Upstream license file](https://github.com/mazen160/secrets-patterns-db/blob/24984df1a3f78475132ed183cebce4452b601161/LICENSE.md)
