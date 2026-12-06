#Requires -Version 5.1
# Fill in $ConfluenceHost and $ConfluenceToken in the LOCAL SETTINGS below.
# Set $SeedUrlsFile to a text file with one Confluence page URL per line, or pass -SeedFile.
# Run the same command again to resume. Keep the CSV and its state journal together.
[CmdletBinding()]
param(
    [uri]$Site,
    [string]$SpaceKey,
    [string]$SeedFile,
    [string]$PageUrl,
    [string]$StatePath,
    [string]$OutputPath,
    [ValidateRange(1, 5)][int]$ParallelRequests = 1,
    [switch]$DetailedLog,
    [string]$LogPath,
    [char]$Delimiter = ',',
    [ValidateRange(1, 60000)][int]$RequestIntervalMs = 500,
    [ValidateRange(0, 10000)][int]$RequestJitterMs = 250,
    [ValidateRange(1, 16777216)][int]$MaxAttachmentBytes = 2097152,
    [switch]$RedactSecrets,
    [switch]$SelfTest
)

# ---- LOCAL SETTINGS (edit these values) --------------------------------------
$ConfluenceHost = 'https://confluence.example.internal' # Include /wiki or other context path, if used.
$ConfluenceToken = ''                                 # Paste your personal access token here.
$SeedUrlsFile = ''                                    # Optional: full path to your URL list.
# -----------------------------------------------------------------------------

$ErrorActionPreference = 'Stop'
$pacing = @{ Started = $false; Halted = $false }
$historyRoute = [hashtable]::Synchronized(@{ Experimental = $false })
$requestGate = $null
$detail = @{ Writer = $null; Context = @{}; CrawlId = $null }

function Close-DetailedLog {
    if (-not $detail.Writer) { return }
    $writer = $detail.Writer
    $detail.Writer = $null
    try { $writer.Dispose() }
    catch { [Console]::Error.WriteLine('Warning: could not close the detailed log cleanly.') }
}

function Write-CrawlEvent([string]$Name, [string]$Severity, [string]$Body, [hashtable]$Fields = @{}, [string]$Timestamp = [DateTime]::UtcNow.ToString('o')) {
    if (-not $detail.Writer) { return }
    if ($null -ne $detail.Events) {
        $attributes = $detail.Context.Clone()
        foreach ($key in $Fields.Keys) { $attributes[$key] = $Fields[$key] }
        $detail.Events.Add(@{ Name = $Name; Severity = $Severity; Body = $Body; Fields = $attributes; Timestamp = $Timestamp })
        return
    }
    try {
        $attributes = @{ 'crawl.run_id' = $detail.RunId }
        if ($detail.CrawlId) { $attributes['crawl.id'] = $detail.CrawlId }
        foreach ($key in $detail.Context.Keys) { $attributes[$key] = $detail.Context[$key] }
        foreach ($key in $Fields.Keys) { $attributes[$key] = $Fields[$key] }
        $level = @{ DEBUG = 5; INFO = 9; WARN = 13; ERROR = 17 }
        $entry = [ordered]@{
            schemaVersion = 1
            timestamp = $Timestamp
            severityText = $Severity
            severityNumber = $level[$Severity]
            eventName = $Name
            body = $Body
            resource = @{
                'service.name' = 'confluence-secret-scanner'
                'process.runtime.name' = 'PowerShell'
                'process.runtime.version' = [string]$PSVersionTable.PSVersion
            }
            attributes = $attributes
        }
        $detail.Writer.WriteLine((ConvertTo-Json -InputObject $entry -Depth 5 -Compress))
    }
    catch {
        [Console]::Error.WriteLine('Warning: detailed logging stopped after a write failure. Crawl checkpointing is still active.')
        Close-DetailedLog
    }
}

function Start-DetailedLog {
    if (-not $DetailedLog) { return }
    $stream = $null
    try {
        $paths = $ExecutionContext.SessionState.Path
        $detail.RunId = [guid]::NewGuid().ToString('N')
        $path = if ($LogPath) { $paths.GetUnresolvedProviderPathFromPSPath($LogPath) }
                else {
                    $directory = [IO.Path]::GetDirectoryName($paths.GetUnresolvedProviderPathFromPSPath($OutputPath))
                    $stamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')
                    Join-Path $directory ("crawl-$stamp-" + $detail.RunId.Substring(0, 8) + '.log.jsonl')
                }
        foreach ($reserved in @($OutputPath, $StatePath, $SeedFile, $PSCommandPath)) {
            if ($reserved -and $path -eq $paths.GetUnresolvedProviderPathFromPSPath($reserved)) {
                throw 'The detailed log path must be separate from the report, state, seeds, and script.'
            }
        }
        # A fresh file prevents appending telemetry to an unrelated file.
        $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
        $detail.Writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false))
        $detail.Writer.NewLine = [string][char]10
        $detail.Writer.AutoFlush = $true
        $detail.Timer = [Diagnostics.Stopwatch]::StartNew()
        [Console]::Error.WriteLine("Detailed log: $path")
    }
    catch {
        if ($detail.Writer) { Close-DetailedLog }
        elseif ($stream) {
            try { $stream.Dispose() }
            catch { [Console]::Error.WriteLine('Warning: could not close the detailed log file handle.') }
        }
        [Console]::Error.WriteLine('Warning: detailed log could not be opened. Choose an unused path in a writable directory. Continuing without it.')
    }
}

function Write-CrawlStateOpened($State) {
    if (-not $detail.Writer) { return }
    try {
        # Correlate runs against the same journal without writing its path to telemetry.
        $created = [IO.File]::GetCreationTimeUtc($State.Journal.Name).Ticks
        $hash = [Security.Cryptography.SHA256]::Create()
        try {
            $identity = "$base|$($State.Journal.Name)|$created"
            $detail.CrawlId = [BitConverter]::ToString(
                $hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($identity))).Replace('-', '').ToLowerInvariant()
        }
        finally { $hash.Dispose() }
    }
    catch { [Console]::Error.WriteLine('Warning: detailed logging could not generate a stable crawl ID.') }
    Write-CrawlEvent 'confluence.state.opened' 'INFO' 'Crawl checkpoint opened.' @{
        'crawl.pending_count' = $State.Pending.Count
        'crawl.completed_count' = $State.Completed.Count
    }
}

function Get-RequestLogOperation([uri]$Url, [bool]$Attachment) {
    if ($Attachment) { return 'attachment.download' }
    switch -Regex ($Url.AbsolutePath) {
        '/user/current/?$' { 'auth'; break }
        '/admin/users/list/active/?$' { 'editor.admin_lookup'; break }
        '/user/?$' { 'editor.lookup'; break }
        '/content/\d+/child/attachment/?$' { 'attachment.list'; break }
        '/content/\d+/version/?$' { 'revision.list'; break }
        '/content/search/?$' { 'content.search'; break }
        '/space/[^/]+/?$' { 'space.lookup'; break }
        '/content/\d+/?$' {
            if ($Url.Query -match '(?:^\?|&)status=historical(?:&|$)') { 'revision.read' } else { 'page.read' }
            break
        }
        default { 'content.list' }
    }
}

function Get-RetryDelay($Response) {
    $values = $null
    if ($Response.Headers -is [Net.WebHeaderCollection]) {
        $values = $Response.Headers.GetValues('Retry-After')
    } elseif ($Response.Headers) {
        [void]$Response.Headers.TryGetValues('Retry-After', [ref]$values)
    }
    $value = @($values)[0]
    $seconds = 0L
    if ([long]::TryParse($value, [ref]$seconds) -and $seconds -ge 0) { return $seconds }
    $date = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($value, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$date)) {
        return [Math]::Max(0, [Math]::Ceiling(($date - [DateTimeOffset]::UtcNow).TotalSeconds))
    }
    return 0
}

function Read-AttachmentBytes([uri]$Url) {
    $request = [Net.WebRequest]::CreateHttp($Url)
    $request.AllowAutoRedirect = $false
    $request.Timeout = 30000
    $request.ReadWriteTimeout = 30000
    $request.Headers['Authorization'] = $headers.Authorization
    $response = $request.GetResponse()
    try {
        if ([int]$response.StatusCode -ne 200) { throw 'Unexpected attachment response.' }
        if ($response.ContentLength -gt $MaxAttachmentBytes) { throw 'Attachment exceeds the download size limit.' }
        if ($response.ContentType -match '(?i)^text/html\b') { throw 'Unexpected attachment response.' }
        $inputStream = $response.GetResponseStream()
        $buffer = [IO.MemoryStream]::new()
        try {
            $chunk = [byte[]]::new(8192)
            # Read at most one byte past the limit even when Content-Length is absent.
            while (($read = $inputStream.Read($chunk, 0, [int][Math]::Min(
                            $chunk.Length, $MaxAttachmentBytes + 1 - $buffer.Length))) -gt 0) {
                if ($buffer.Length + $read -gt $MaxAttachmentBytes) {
                    throw 'Attachment exceeds the download size limit.'
                }
                $buffer.Write($chunk, 0, $read)
            }
            return ,($buffer.ToArray())
        }
        finally {
            $buffer.Dispose()
            $inputStream.Dispose()
        }
    }
    finally { $response.Dispose() }
}

function Wait-CrawlRequestSlot {
    $clock = $requestGate.Clock
    while ($true) {
        [Threading.Monitor]::Enter($requestGate)
        try {
            if ($pacing.Halted) { throw 'Confluence asked the crawler to back off. Scan stopped.' }
            $now = $clock.ElapsedMilliseconds
            $wait = [Math]::Max($requestGate.Next, $requestGate.Backoff) - $now
            if ($wait -le 0) {
                $jitter = Get-Random -Minimum 0 -Maximum ($RequestJitterMs + 1)
                $requestGate.Next = $now + $RequestIntervalMs + $jitter
                return
            }
        }
        finally { [Threading.Monitor]::Exit($requestGate) }
        Start-Sleep -Milliseconds ([int][Math]::Min($wait, 250))
    }
}

function Set-CrawlBackoff([int]$Seconds) {
    [Threading.Monitor]::Enter($requestGate)
    try {
        $deadline = $requestGate.Clock.ElapsedMilliseconds + 1000L * $Seconds
        $requestGate.Backoff = [Math]::Max($requestGate.Backoff, $deadline)
    }
    finally { [Threading.Monitor]::Exit($requestGate) }
}

function Invoke-Confluence([uri]$Url, [switch]$AsAttachment) {
    $operation = if ($detail.Writer) { Get-RequestLogOperation $Url ([bool]$AsAttachment) }
    for ($attempt = 0; $attempt -lt 4; $attempt++) {
        if ($pacing.Halted) { throw 'Confluence asked the crawler to back off. Scan stopped.' }
        if ($requestGate) { Wait-CrawlRequestSlot }
        elseif ($pacing.Started) {
            $jitter = Get-Random -Minimum 0 -Maximum ($RequestJitterMs + 1)
            Start-Sleep -Milliseconds ($RequestIntervalMs + $jitter)
        }
        $pacing.Started = $true
        $requestFields = $null
        if ($detail.Writer) {
            $requestTimer = [Diagnostics.Stopwatch]::StartNew()
            $requestFields = @{
                'http.request.method' = 'GET'
                'crawl.request.operation' = $operation
                'crawl.request.attempt' = $attempt + 1
            }
        }
        try {
            if ($AsAttachment) {
                $result = Read-AttachmentBytes $Url
            } else {
                $response = Invoke-WebRequest -Uri $Url -Headers $headers -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 30
                if ([int]$response.StatusCode -ne 200) { throw "HTTP $($response.StatusCode)" }
                $reader = [IO.StreamReader]::new($response.RawContentStream, [Text.Encoding]::UTF8, $true)
                try { $result = ConvertFrom-Json -InputObject ($reader.ReadToEnd()) }
                finally { $reader.Dispose() }
            }
            if ($requestFields) {
                $requestFields['http.response.status_code'] = 200
                $requestFields['crawl.duration_ms'] = $requestTimer.ElapsedMilliseconds
                Write-CrawlEvent 'confluence.request.completed' 'DEBUG' 'Confluence request completed.' $requestFields
            }
            if ($AsAttachment) { return ,$result }
            return $result
        }
        catch {
            if ($_.Exception.Message -in 'Attachment exceeds the download size limit.', 'Unexpected attachment response.') {
                if ($requestFields) {
                    $requestFields['crawl.duration_ms'] = $requestTimer.ElapsedMilliseconds
                    Write-CrawlEvent 'confluence.request.rejected' 'WARN' $_.Exception.Message $requestFields
                }
                throw
            }
            $exception = $_.Exception
            while ($exception -and -not $exception.Response) { $exception = $exception.InnerException }
            $errorResponse = $exception.Response
            $status = [int]$errorResponse.StatusCode
            if (-not $status -and $_.Exception.Message -match '^HTTP ([1-5][0-9]{2})$') { $status = [int]$Matches[1] }
            $retryDelay = if ($status -in 429, 500, 502, 503, 504) { Get-RetryDelay $errorResponse } else { 0 }
            if ($errorResponse -is [IDisposable]) { $errorResponse.Dispose() }
            if ($requestFields) {
                $requestFields['crawl.duration_ms'] = $requestTimer.ElapsedMilliseconds
                $requestFields['error.type'] = if ($status) { [string]$status } else { $_.Exception.GetType().FullName }
                if ($status) { $requestFields['http.response.status_code'] = $status }
                if ($retryDelay) { $requestFields['crawl.retry_after_seconds'] = $retryDelay }
            }
            if ($status -in 429, 500, 502, 503, 504) {
                $delay = [Math]::Max([Math]::Pow(2, $attempt), $retryDelay)
                if ($delay -gt 300 -or ($attempt -eq 3 -and $status -in 429, 503)) {
                    $pacing.Halted = $true
                    if ($requestFields) {
                        Write-CrawlEvent 'confluence.request.halted' 'WARN' 'Confluence backoff halted the scan.' $requestFields
                    }
                    throw 'Confluence asked the crawler to back off. Scan stopped.'
                }
                if ($attempt -lt 3) {
                    if ($requestFields) {
                        $requestFields['crawl.backoff_seconds'] = $delay
                        Write-CrawlEvent 'confluence.request.retry' 'WARN' 'Retrying a Confluence request.' $requestFields
                    }
                    if ($requestGate -and ($retryDelay -or $status -in 429, 503)) { Set-CrawlBackoff ([int]$delay) }
                    else { Start-Sleep -Seconds ([int]$delay) }
                    continue
                }
            }
            if (($status -eq 0 -or $status -eq 408) -and $attempt -lt 2) {
                $delay = [int][Math]::Pow(2, $attempt)
                if ($requestFields) {
                    $requestFields['crawl.backoff_seconds'] = $delay
                    Write-CrawlEvent 'confluence.request.retry' 'WARN' 'Retrying a Confluence request.' $requestFields
                }
                Start-Sleep -Seconds $delay
                continue
            }
            if ($requestFields) {
                $level = if ($status -in 403, 404, 405) { 'DEBUG' } else { 'WARN' }
                Write-CrawlEvent 'confluence.request.failed' $level 'Confluence request failed.' $requestFields
            }
            if ($status -eq 401 -and -not $AsAttachment) { $pacing.Halted = $true }
            if ($status) { throw "HTTP $status" }
            throw 'Request failed or returned invalid JSON.'
        }
    }
}

function Get-ResultsPage([uri]$Url, [string]$ExpectedPath) {
    if ($Url.GetLeftPart([UriPartial]::Authority) -ne $origin -or $Url.UserInfo -or
        $Url.AbsolutePath.TrimEnd('/') -cne $ExpectedPath -or $Url.Fragment) {
        throw 'Unexpected pagination destination.'
    }
    $payload = Invoke-Confluence $Url
    if ($null -eq $payload -or -not $payload.PSObject.Properties['results'] -or
        $payload.results -isnot [array]) {
        throw 'Expected a paginated results response.'
    }
    $nextUri = $null
    $next = [string]$payload._links.next
    if ($next) {
        if ($next.StartsWith('/rest/')) { $next = $base + $next }
        $nextUri = [uri]::new($Url, $next)
        if ($nextUri.GetLeftPart([UriPartial]::Authority) -ne $origin -or $nextUri.UserInfo -or
            $nextUri.AbsolutePath.TrimEnd('/') -cne $ExpectedPath -or $nextUri.Fragment) {
            throw 'Unexpected pagination destination.'
        }
    }
    @{ Items = $payload.results; Next = $nextUri }
}

function Get-Results([string]$Endpoint, [string]$Query = '') {
    $expectedPath = ([uri]$Endpoint).AbsolutePath.TrimEnd('/')
    $url = [uri]($Endpoint + '?limit=25' + $Query)
    $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    while ($url) {
        if (-not $visited.Add($url.AbsoluteUri)) { throw 'Pagination repeated.' }
        $page = Get-ResultsPage $url $expectedPath
        foreach ($entry in $page.Items) { $entry }
        $url = $page.Next
    }
}

function Get-Revisions([long]$PageId) {
    $emptyListing = $false
    foreach ($experimental in @($historyRoute.Experimental, (-not $historyRoute.Experimental))) {
        $endpoint = if ($experimental) { "$base/rest/experimental/content/$PageId/version/" }
                    else { $api + "content/$PageId/version" }
        try {
            $items = @(Get-Results $endpoint)
            if (-not $items.Count) { $emptyListing = $true; continue }
            $historyRoute.Experimental = $experimental
            return $items
        }
        catch {
            if ($_.Exception.Message -notin 'HTTP 404', 'HTTP 405') { throw }
        }
    }
    if ($emptyListing) { throw 'Page version listing returned no revisions.' }
    throw 'Page version listing is unavailable.'
}

function Get-HistoricalUrl([long]$PageId, [long]$Version) {
    $api + ('content/{0}?status=historical&version={1}&expand=body.storage,version,space' -f $PageId, $Version)
}

function Get-PositiveNumber($Value) {
    $number = 0L
    if (-not [long]::TryParse([string]$Value, [ref]$number) -or $number -le 0) {
        throw 'Invalid content ID or version.'
    }
    $number
}

$rules = [ordered]@{
    aws_access_key_id = '\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'
    github_token = '\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b'
    slack_token = '\bxox[baprs]-[A-Za-z0-9-]{10,}'
    atlassian_token = '\bATATT[A-Za-z0-9_=-]{20,}'
    bearer_token = '(?i)\bBearer[ \t]+([A-Za-z0-9._~+/-]{20,})'
    credential_in_url = '(?i)\b[a-z][a-z0-9+.-]*://[^\s:/@<>]+:([^\s/@<>]+)@'
    matomo_token_auth = '(?i)(?<![\w-])token_auth[ \t"'']*[:=][ \t"'']*([a-z0-9]{32})(?![a-z0-9_-])'
}

$armoredMaterial = [regex]::new(
    '(?x)-----BEGIN[ ](?<label>(?:(?:[A-Z0-9]+[ ])*PRIVATE[ ]KEY(?:[ ]BLOCK)?|PGP[ ]PUBLIC[ ]KEY[ ]BLOCK|(?:[A-Z0-9]+[ ])*PUBLIC[ ]KEY|(?:X509[ ]|TRUSTED[ ])?CERTIFICATE|(?:NEW[ ])?CERTIFICATE[ ]REQUEST|PKCS7|PKCS12|OpenVPN[ ](?:Static[ ]key[ ]V1|tls-crypt-v2[ ](?:client|server)[ ]key)))-----(?:(?!-----BEGIN[ ]|-----END[ ])[\s\S])+?-----END[ ]\k<label>-----',
    [Text.RegularExpressions.RegexOptions]::CultureInvariant, [TimeSpan]::FromSeconds(1))
$ssh2ArmoredPublic = '---- BEGIN SSH2 PUBLIC KEY ----(?:(?!---- (?:BEGIN|END) SSH2 PUBLIC KEY ----)[\s\S])+?---- END SSH2 PUBLIC KEY ----'
$sshPublic = '(?<![\w-])(?<algorithm>(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521))(?:-cert-v01@openssh\.com)?|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)(?:-cert-v01)?@openssh\.com)[ \t]+(?<encoded>[A-Za-z0-9+/]{20,32768}={0,2})(?![\w+/=])'
$encodedTls = '(?im)^[ \t]*["'']?(?:tls\.(?:crt|key)|ca\.crt)["'']?[ \t]*:[ \t]*["'']?(?<encoded>[A-Za-z0-9+/]{64,131072}={0,2})(?![A-Za-z0-9+/=])'
$jwkObject = '\{[^{}]{0,8192}"kty"\s*:\s*"(?:RSA|EC|OKP|oct)"[^{}]{0,8192}\}'
# Provider patterns adapted from Gitleaks v8.30.1 (license below).
# Columns: rule ID, regex, capture group (-1 = auto), entropy, keywords, optional allowlist.
$providerPatterns = @(
    @('1password-secret-key', '\bA3-[A-Z0-9]{6}-(?:(?:[A-Z0-9]{11})|(?:[A-Z0-9]{6}-[A-Z0-9]{5}))-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}\b', -1, 3.8, 'a3-'),
    @('1password-service-account-token', 'ops_eyJ[a-zA-Z0-9+/]{250,}={0,3}', -1, 4, 'ops_'),
    @('airtable-personnal-access-token', '\b(pat[A-Za-z0-9]{14}\.[a-f0-9]{64})\b', -1, 0, 'pat'),
    @('algolia-api-key', '(?i)[\w.-]{0,50}?(?:algolia)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'algolia'),
    @('anthropic-admin-api-key', '\b(sk-ant-admin01-[a-zA-Z0-9_\-]{93}AA)(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'sk-ant-admin01'),
    @('anthropic-api-key', '\b(sk-ant-api03-[a-zA-Z0-9_\-]{93}AA)(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'sk-ant-api03'),
    @('artifactory-api-key', '\bAKCp[A-Za-z0-9]{69}\b', -1, 4.5, 'akcp'),
    @('artifactory-reference-token', '\bcmVmd[A-Za-z0-9]{59}\b', -1, 4.5, 'cmvmd'),
    @('atlassian-api-token', '(?i)[\w.-]{0,50}?(?:(?-i:ATLASSIAN|[Aa]tlassian)|(?-i:CONFLUENCE|[Cc]onfluence)|(?-i:JIRA|[Jj]ira))(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{20}[a-f0-9]{4})(?:[\x60''"\s;]|\\[nr]|$)|\b(ATATT3[A-Za-z0-9_\-=]{186})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3.5, 'atlassian|confluence|jira|atatt3'),
    @('aws-amazon-bedrock-api-key-long-lived', '\b(ABSK[A-Za-z0-9+/]{109,269}={0,2})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'absk'),
    @('azure-ad-client-secret', '(?:^|[\\''"\x60\s>=:(,)])([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})(?:$|[\\''"\x60\s<),])', -1, 3, 'q~'),
    @('bitbucket-client-secret', '(?i)[\w.-]{0,50}?(?:bitbucket)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9=_\-]{64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'bitbucket'),
    @('cloudflare-api-key', '(?i)[\w.-]{0,50}?(?:cloudflare)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9_-]{40})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'cloudflare'),
    @('cloudflare-global-api-key', '(?i)[\w.-]{0,50}?(?:cloudflare)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-f0-9]{37})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'cloudflare'),
    @('cloudflare-origin-ca-key', '\b(v1\.0-[a-f0-9]{24}-[a-f0-9]{146})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'cloudflare|v1.0-'),
    @('cohere-api-token', '[\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:cohere|CO_API_KEY)(?:[ \t\w.-]{0,20})[\s''"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-zA-Z0-9]{40})(?:[\x60''"\s;]|\\[nr]|$)', -1, 4, 'cohere|co_api_key'),
    @('confluent-access-token', '(?i)[\w.-]{0,50}?(?:confluent)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{16})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'confluent'),
    @('confluent-secret-key', '(?i)[\w.-]{0,50}?(?:confluent)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'confluent'),
    @('databricks-api-token', '\b(dapi[a-f0-9]{32}(?:-\d)?)(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'dapi'),
    @('datadog-access-token', '(?i)[\w.-]{0,50}?(?:datadog)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{40})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'datadog'),
    @('digitalocean-access-token', '\b(doo_v1_[a-f0-9]{64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'doo_v1_'),
    @('digitalocean-pat', '\b(dop_v1_[a-f0-9]{64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'dop_v1_'),
    @('digitalocean-refresh-token', '(?i)\b(dor_v1_[a-f0-9]{64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'dor_v1_'),
    @('discord-api-token', '(?i)[\w.-]{0,50}?(?:discord)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-f0-9]{64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'discord'),
    @('discord-client-secret', '(?i)[\w.-]{0,50}?(?:discord)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9=_\-]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'discord'),
    @('doppler-api-token', 'dp\.pt\.(?i)[a-z0-9]{43}', -1, 2, 'dp.pt.'),
    @('dropbox-long-lived-api-token', '(?i)[\w.-]{0,50}?(?:dropbox)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{11}(AAAAAAAAAA)[a-z0-9\-_=]{43})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'dropbox'),
    @('dropbox-short-lived-api-token', '(?i)[\w.-]{0,50}?(?:dropbox)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}(sl\.[a-z0-9\-=_]{135})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'dropbox'),
    @('fastly-api-token', '(?i)[\w.-]{0,50}?(?:fastly)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9=_\-]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'fastly'),
    @('gcp-api-key', '\b(AIza[\w-]{35})(?:[\x60''"\s;]|\\[nr]|$)', -1, 4, 'aiza'),
    @('gitlab-cicd-job-token', 'glcbt-[0-9a-zA-Z]{1,5}_[0-9a-zA-Z_-]{20}', -1, 3, 'glcbt-'),
    @('gitlab-deploy-token', 'gldt-[0-9a-zA-Z_\-]{20}', -1, 3, 'gldt-'),
    @('gitlab-feed-token', 'glft-[0-9a-zA-Z_\-]{20}', -1, 3, 'glft-'),
    @('gitlab-kubernetes-agent-token', 'glagent-[0-9a-zA-Z_\-]{50}', -1, 3, 'glagent-'),
    @('gitlab-oauth-app-secret', 'gloas-[0-9a-zA-Z_\-]{64}', -1, 3, 'gloas-'),
    @('gitlab-pat', 'glpat-[A-Za-z0-9_-]{20}(?![A-Za-z0-9_-]|\.[0-9a-z]{9}\b)', -1, 3, 'glpat-'),
    @('gitlab-pat-routable', '\bglpat-[0-9a-zA-Z_-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7}\b', -1, 4, 'glpat-'),
    @('gitlab-runner-authentication-token', 'glrt-[0-9a-zA-Z_\-]{20}', -1, 3, 'glrt-'),
    @('gitlab-runner-authentication-token-routable', '\bglrt-t\d_[0-9a-zA-Z_\-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7}\b', -1, 4, 'glrt-'),
    @('gitlab-scim-token', 'glsoat-[0-9a-zA-Z_\-]{20}', -1, 3, 'glsoat-'),
    @('gitlab-session-cookie', '_gitlab_session=[0-9a-z]{32}', -1, 3, '_gitlab_session='),
    @('grafana-api-key', '(?i)\b(eyJrIjoi[A-Za-z0-9]{70,400}={0,3})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'eyjrijoi'),
    @('grafana-cloud-api-token', '(?i)\b(glc_[A-Za-z0-9+/]{32,400}={0,3})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'glc_'),
    @('grafana-service-account-token', '(?i)\b(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'glsa_'),
    @('hashicorp-tf-api-token', '(?i)[a-z0-9]{14}\.(?-i:atlasv1)\.[a-z0-9\-_=]{60,70}', -1, 3.5, 'atlasv1'),
    @('heroku-api-key-v2', '\b((HRKU-AA[0-9a-zA-Z_-]{58}))(?:[\x60''"\s;]|\\[nr]|$)', -1, 4, 'hrku-aa'),
    @('huggingface-access-token', '\b(hf_(?i:[a-z]{34}))(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'hf_'),
    @('huggingface-organization-api-token', '\b(api_org_(?i:[a-z]{34}))(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'api_org_'),
    @('jfrog-api-key', '(?i)[\w.-]{0,50}?(?:jfrog|artifactory|bintray|xray)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{73})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'jfrog|artifactory|bintray|xray'),
    @('jfrog-identity-token', '(?i)[\w.-]{0,50}?(?:jfrog|artifactory|bintray|xray)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'jfrog|artifactory|bintray|xray'),
    @('jwt', '\b(ey[a-zA-Z0-9]{17,}\.ey[a-zA-Z0-9\/\\_-]{17,}\.(?:[a-zA-Z0-9\/\\_-]{10,}={0,2})?)(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'ey'),
    @('launchdarkly-access-token', '(?i)[\w.-]{0,50}?(?:launchdarkly)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9=_\-]{40})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'launchdarkly'),
    @('linear-api-key', 'lin_api_(?i)[a-z0-9]{40}', -1, 2, 'lin_api_'),
    @('linear-client-secret', '(?i)[\w.-]{0,50}?(?:linear)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-f0-9]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'linear'),
    @('mailchimp-api-key', '(?i)[\w.-]{0,50}?(?:MailchimpSDK.initialize|mailchimp)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-f0-9]{32}-us\d\d)(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'mailchimp'),
    @('mailgun-private-api-token', '(?i)[\w.-]{0,50}?(?:mailgun)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}(key-[a-f0-9]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'mailgun'),
    @('mailgun-signing-key', '(?i)[\w.-]{0,50}?(?:mailgun)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-h0-9]{32}-[a-h0-9]{8}-[a-h0-9]{8})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'mailgun'),
    @('mattermost-access-token', '(?i)[\w.-]{0,50}?(?:mattermost)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{26})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'mattermost'),
    @('microsoft-teams-webhook', 'https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}@[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}', 0, 0, 'webhook.office.com|webhookb2|incomingwebhook'),
    @('netlify-access-token', '(?i)[\w.-]{0,50}?(?:netlify)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9=_\-]{40,46})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'netlify'),
    @('notion-api-token', '\b(ntn_[0-9]{11}[A-Za-z0-9]{32}[A-Za-z0-9]{3})(?:[\x60''"\s;]|\\[nr]|$)', -1, 4, 'ntn_'),
    @('npm-access-token', '(?i)\b(npm_[a-z0-9]{36})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'npm_'),
    @('octopus-deploy-api-key', '\b(API-[A-Z0-9]{26})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'api-'),
    @('okta-access-token', '[\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:(?-i:[Oo]kta|OKTA))(?:[ \t\w.-]{0,20})[\s''"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}(00[\w=\-]{40})(?:[\x60''"\s;]|\\[nr]|$)', -1, 4, 'okta'),
    @('openai-api-key', '\b(sk-(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})T3BlbkFJ(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})\b|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 't3blbkfj'),
    @('planetscale-api-token', '\b(pscale_tkn_(?i)[\w=\.-]{32,64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'pscale_tkn_'),
    @('planetscale-oauth-token', '\b(pscale_oauth_[\w=\.-]{32,64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'pscale_oauth_'),
    @('planetscale-password', '(?i)\b(pscale_pw_(?i)[\w=\.-]{32,64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'pscale_pw_'),
    @('postman-api-token', '\b(PMAK-(?i)[a-f0-9]{24}\-[a-f0-9]{34})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'pmak-'),
    @('pulumi-api-token', '\b(pul-[a-f0-9]{40})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'pul-'),
    @('pypi-upload-token', 'pypi-AgEIcHlwaS5vcmc[\w-]{50,1000}', -1, 3, 'pypi-ageichlwas5vcmc'),
    @('sendgrid-api-token', '\b(SG\.(?i)[a-z0-9=_\-\.]{66})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'sg.'),
    @('sentry-access-token', '(?i)[\w.-]{0,50}?(?:sentry)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-f0-9]{64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'sentry'),
    @('sentry-org-token', '\bsntrys_eyJpYXQiO[a-zA-Z0-9+/]{10,200}(?:LCJyZWdpb25fdXJs|InJlZ2lvbl91cmwi|cmVnaW9uX3VybCI6)[a-zA-Z0-9+/]{10,200}={0,2}_[a-zA-Z0-9+/]{43}(?=[^a-zA-Z0-9+/]|\z)', -1, 4.5, 'sntrys_eyjpyxqio'),
    @('sentry-user-token', '\b(sntryu_[a-f0-9]{64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3.5, 'sntryu_'),
    @('shopify-access-token', 'shpat_[a-fA-F0-9]{32}', -1, 2, 'shpat_'),
    @('shopify-custom-access-token', 'shpca_[a-fA-F0-9]{32}', -1, 2, 'shpca_'),
    @('shopify-private-app-access-token', 'shppa_[a-fA-F0-9]{32}', -1, 2, 'shppa_'),
    @('shopify-shared-secret', 'shpss_[a-fA-F0-9]{32}', -1, 2, 'shpss_'),
    @('slack-app-token', '(?i)xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+', -1, 2, 'xapp'),
    @('slack-config-access-token', '(?i)xoxe.xox[bp]-\d-[A-Z0-9]{163,166}', -1, 2, 'xoxe.xoxb-|xoxe.xoxp-'),
    @('slack-config-refresh-token', '(?i)xoxe-\d-[A-Z0-9]{146}', -1, 2, 'xoxe-'),
    @('slack-webhook-url', '(?:https?://)?hooks.slack.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}', -1, 0, 'hooks.slack.com'),
    @('snyk-api-token', '(?i)[\w.-]{0,50}?(?:snyk[_.-]?(?:(?:api|oauth)[_.-]?)?(?:key|token))(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'snyk'),
    @('sonar-api-token', '(?i)[\w.-]{0,50}?(?:sonar[_.-]?(login|token))(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}((?:squ_|sqp_|sqa_)?[a-z0-9=_\-]{40})(?:[\x60''"\s;]|\\[nr]|$)', 2, 0, 'sonar'),
    @('square-access-token', '\b((?:EAAA|sq0atp-)[\w-]{22,60})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'sq0atp-|eaaa'),
    @('stripe-access-token', '\b((?:sk|rk)_(?:test|live|prod)_[a-zA-Z0-9]{10,99})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'sk_test|sk_live|sk_prod|rk_test|rk_live|rk_prod'),
    @('telegram-bot-api-token', '(?i)[\w.-]{0,50}?(?:telegr)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([0-9]{5,16}:(?-i:A)[a-z0-9_\-]{34})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'telegr'),
    @('twilio-api-key', 'SK[0-9a-fA-F]{32}', -1, 3, 'sk'),
    @('vault-batch-token', '\b(hvb\.[\w-]{138,300})(?:[\x60''"\s;]|\\[nr]|$)', -1, 4, 'hvb.'),
    @('vault-service-token', '\b((?:hvs\.[\w-]{90,120}|s\.(?i:[a-z0-9]{24})))(?:[\x60''"\s;]|\\[nr]|$)', -1, 3.5, 'hvs.|s.', @('s\.[A-Za-z]{24}')),
    @('adafruit-api-key', '(?i)[\w.-]{0,50}?(?:adafruit)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9_-]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'adafruit'),
    @('adobe-client-secret', '\b(p8e-(?i)[a-z0-9]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'p8e-'),
    @('age-secret-key', 'AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}', -1, 0, 'age-secret-key-1'),
    @('airtable-api-key', '(?i)[\w.-]{0,50}?(?:airtable)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{17})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'airtable'),
    @('alibaba-secret-key', '(?i)[\w.-]{0,50}?(?:alibaba)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{30})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'alibaba'),
    @('asana-client-secret', '(?i)[\w.-]{0,50}?(?:asana)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'asana'),
    @('authress-service-client-access-key', '\b((?:sc|ext|scauth|authress)_(?i)[a-z0-9]{5,30}\.[a-z0-9]{4,6}\.(?-i:acc)[_-][a-z0-9-]{10,32}\.[a-z0-9+/_=-]{30,120})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'sc_|ext_|scauth_|authress_'),
    @('beamer-api-token', '(?i)[\w.-]{0,50}?(?:beamer)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}(b_[a-z0-9=_\-]{44})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'beamer'),
    @('bittrex-secret-key', '(?i)[\w.-]{0,50}?(?:bittrex)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'bittrex'),
    @('cisco-meraki-api-key', '[\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:(?-i:[Mm]eraki|MERAKI))(?:[ \t\w.-]{0,20})[\s''"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([0-9a-f]{40})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'meraki'),
    @('clickhouse-cloud-api-secret-key', '\b(4b1d[A-Za-z0-9]{38})\b', -1, 3, '4b1d'),
    @('clojars-api-token', '(?i)CLOJARS_[a-z0-9]{60}', -1, 2, 'clojars_'),
    @('codecov-access-token', '(?i)[\w.-]{0,50}?(?:codecov)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'codecov'),
    @('coinbase-access-token', '(?i)[\w.-]{0,50}?(?:coinbase)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9_-]{64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'coinbase'),
    @('contentful-delivery-api-token', '(?i)[\w.-]{0,50}?(?:contentful)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9=_\-]{43})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'contentful'),
    @('curl-auth-header', '\bcurl\b(?:.*?|.*?(?:[\r\n]{1,2}.*?){1,5})[ \t\n\r](?:-H|--header)(?:=|[ \t]{0,5})(?:"(?i)(?:Authorization:[ \t]{0,5}(?:Basic[ \t]([a-z0-9+/]{8,}={0,3})|(?:Bearer|(?:Api-)?Token)[ \t]([\w=~@.+/-]{8,})|([\w=~@.+/-]{8,}))|(?:(?:X-(?:[a-z]+-)?)?(?:Api-?)?(?:Key|Token)):[ \t]{0,5}([\w=~@.+/-]{8,}))"|''(?i)(?:Authorization:[ \t]{0,5}(?:Basic[ \t]([a-z0-9+/]{8,}={0,3})|(?:Bearer|(?:Api-)?Token)[ \t]([\w=~@.+/-]{8,})|([\w=~@.+/-]{8,}))|(?:(?:X-(?:[a-z]+-)?)?(?:Api-?)?(?:Key|Token)):[ \t]{0,5}([\w=~@.+/-]{8,}))'')(?:\B|\s|\z)', -1, 2.75, 'curl'),
    @('defined-networking-api-token', '(?i)[\w.-]{0,50}?(?:dnkey)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}(dnkey-[a-z0-9=_\-]{26}-[a-z0-9=_\-]{52})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'dnkey'),
    @('droneci-access-token', '(?i)[\w.-]{0,50}?(?:droneci)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'droneci'),
    @('dropbox-api-token', '(?i)[\w.-]{0,50}?(?:dropbox)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{15})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'dropbox'),
    @('duffel-api-token', 'duffel_(?:test|live)_(?i)[a-z0-9_\-=]{43}', -1, 2, 'duffel_'),
    @('dynatrace-api-token', 'dt0c01\.(?i)[a-z0-9]{24}\.[a-z0-9]{64}', -1, 4, 'dt0c01.'),
    @('easypost-api-token', '\bEZAK(?i)[a-z0-9]{54}\b', -1, 2, 'ezak'),
    @('easypost-test-api-token', '\bEZTK(?i)[a-z0-9]{54}\b', -1, 2, 'eztk'),
    @('etsy-access-token', '(?i)[\w.-]{0,50}?(?:(?-i:ETSY|[Ee]tsy))(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{24})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'etsy'),
    @('facebook-access-token', '(?i)\b(\d{15,16}(\||%)[0-9a-z\-_]{27,40})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'facebook'),
    @('facebook-page-access-token', '\b(EAA[MC](?i)[a-z0-9]{100,})(?:[\x60''"\s;]|\\[nr]|$)', -1, 4, 'eaam|eaac'),
    @('facebook-secret', '(?i)[\w.-]{0,50}?(?:facebook)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-f0-9]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'facebook'),
    @('finicity-api-token', '(?i)[\w.-]{0,50}?(?:finicity)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-f0-9]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'finicity'),
    @('finicity-client-secret', '(?i)[\w.-]{0,50}?(?:finicity)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{20})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'finicity'),
    @('finnhub-access-token', '(?i)[\w.-]{0,50}?(?:finnhub)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{20})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'finnhub'),
    @('flickr-access-token', '(?i)[\w.-]{0,50}?(?:flickr)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'flickr'),
    @('flutterwave-encryption-key', 'FLWSECK_TEST-(?i)[a-h0-9]{12}', -1, 2, 'flwseck_test'),
    @('flutterwave-secret-key', 'FLWSECK_TEST-(?i)[a-h0-9]{32}-X', -1, 2, 'flwseck_test'),
    @('flyio-access-token', '\b((?:fo1_[\w-]{43}|fm1[ar]_[a-zA-Z0-9+\/]{100,}={0,3}|fm2_[a-zA-Z0-9+\/]{100,}={0,3}))(?:[\x60''"\s;]|\\[nr]|$)', -1, 4, 'fo1_|fm1|fm2_'),
    @('frameio-api-token', 'fio-u-(?i)[a-z0-9\-_=]{64}', -1, 0, 'fio-u-'),
    @('freshbooks-access-token', '(?i)[\w.-]{0,50}?(?:freshbooks)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'freshbooks'),
    @('gitlab-incoming-mail-token', 'glimt-[0-9a-zA-Z_\-]{25}', -1, 3, 'glimt-'),
    @('gitlab-ptt', 'glptt-[0-9a-f]{40}', -1, 3, 'glptt-'),
    @('gitlab-rrt', 'GR1348941[\w-]{20}', -1, 3, 'gr1348941'),
    @('gitter-access-token', '(?i)[\w.-]{0,50}?(?:gitter)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9_-]{40})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'gitter'),
    @('gocardless-api-token', '(?i)[\w.-]{0,50}?(?:gocardless)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}(live_(?i)[a-z0-9\-_=]{40})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'live_|gocardless'),
    @('harness-api-key', '(?:pat|sat)\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9]{24}\.[a-zA-Z0-9]{20}', -1, 0, 'pat.|sat.'),
    @('hubspot-api-key', '(?i)[\w.-]{0,50}?(?:hubspot)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'hubspot'),
    @('infracost-api-token', '\b(ico-[a-zA-Z0-9]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'ico-'),
    @('intercom-api-key', '(?i)[\w.-]{0,50}?(?:intercom)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9=_\-]{60})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'intercom'),
    @('intra42-client-secret', '\b(s-s4t2(?:ud|af)-(?i)[abcdef0123456789]{64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'intra|s-s4t2ud-|s-s4t2af-'),
    @('kraken-access-token', '(?i)[\w.-]{0,50}?(?:kraken)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9\/=_\+\-]{80,90})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'kraken'),
    @('kucoin-access-token', '(?i)[\w.-]{0,50}?(?:kucoin)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-f0-9]{24})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'kucoin'),
    @('kucoin-secret-key', '(?i)[\w.-]{0,50}?(?:kucoin)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'kucoin'),
    @('linkedin-client-secret', '(?i)[\w.-]{0,50}?(?:linked[_-]?in)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{16})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'linkedin|linked_in|linked-in'),
    @('lob-api-key', '(?i)[\w.-]{0,50}?(?:lob)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}((live|test)_[a-f0-9]{35})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'test_|live_'),
    @('looker-client-secret', '(?i)[\w.-]{0,50}?(?:looker)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{24})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'looker'),
    @('maxmind-license-key', '\b([A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk)(?:[\x60''"\s;]|\\[nr]|$)', -1, 4, '_mmk'),
    @('messagebird-api-token', '(?i)[\w.-]{0,50}?(?:message[_-]?bird)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{25})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'messagebird|message-bird|message_bird'),
    @('new-relic-insert-key', '(?i)[\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}(NRII-[a-z0-9-]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'nrii-'),
    @('new-relic-user-api-key', '(?i)[\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}(NRAK-[a-z0-9]{27})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'nrak'),
    @('nytimes-access-token', '(?i)[\w.-]{0,50}?(?:nytimes|new-york-times,|newyorktimes)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9=_\-]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'nytimes|new-york-times|newyorktimes'),
    @('openshift-user-token', '\b(sha256~[\w-]{43})(?:[^\w-]|\z)', -1, 3.5, 'sha256~'),
    @('perplexity-api-key', '\b(pplx-[a-zA-Z0-9]{48})(?:[\x60''"\s;]|\\[nr]|$|\b)', -1, 4, 'pplx-'),
    @('plaid-api-token', '(?i)[\w.-]{0,50}?(?:plaid)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}(access-(?:sandbox|development|production)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'plaid'),
    @('plaid-secret-key', '(?i)[\w.-]{0,50}?(?:plaid)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{30})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3.5, 'plaid'),
    @('prefect-api-token', '\b(pnu_[a-zA-Z0-9]{36})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'pnu_'),
    @('privateai-api-token', '[\w.-]{0,50}?(?i:[\w.-]{0,50}?(?:private[_-]?ai)(?:[ \t\w.-]{0,20})[\s''"]{0,3})(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{32})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'privateai|private_ai|private-ai'),
    @('rapidapi-access-token', '(?i)[\w.-]{0,50}?(?:rapidapi)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9_-]{50})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'rapidapi'),
    @('readme-api-token', '\b(rdme_[a-z0-9]{70})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'rdme_'),
    @('rubygems-api-token', '\b(rubygems_[a-f0-9]{48})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'rubygems_'),
    @('scalingo-api-token', '\b(tk-us-[\w-]{48})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'tk-us-'),
    @('sendbird-access-token', '(?i)[\w.-]{0,50}?(?:sendbird)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-f0-9]{40})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'sendbird'),
    @('sendinblue-api-token', '\b(xkeysib-[a-f0-9]{64}\-(?i)[a-z0-9]{16})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'xkeysib-'),
    @('settlemint-application-access-token', '\b(sm_aat_[a-zA-Z0-9]{16})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'sm_aat'),
    @('settlemint-personal-access-token', '\b(sm_pat_[a-zA-Z0-9]{16})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'sm_pat'),
    @('settlemint-service-access-token', '\b(sm_sat_[a-zA-Z0-9]{16})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'sm_sat'),
    @('shippo-api-token', '\b(shippo_(?:live|test)_[a-fA-F0-9]{40})(?:[\x60''"\s;]|\\[nr]|$)', -1, 2, 'shippo_'),
    @('sidekiq-secret', '(?i)[\w.-]{0,50}?(?:BUNDLE_ENTERPRISE__CONTRIBSYS__COM|BUNDLE_GEMS__CONTRIBSYS__COM)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-f0-9]{8}:[a-f0-9]{8})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'bundle_enterprise__contribsys__com|bundle_gems__contribsys__com'),
    @('sourcegraph-access-token', '(?i)\b(\b(sgp_(?:[a-fA-F0-9]{16}|local)_[a-fA-F0-9]{40}|sgp_[a-fA-F0-9]{40}|[a-fA-F0-9]{40})\b)(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'sgp_|sourcegraph'),
    @('squarespace-access-token', '(?i)[\w.-]{0,50}?(?:squarespace)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'squarespace'),
    @('sumologic-access-token', '(?i)[\w.-]{0,50}?(?:(?-i:[Ss]umo|SUMO))(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{64})(?:[\x60''"\s;]|\\[nr]|$)', -1, 3, 'sumo'),
    @('travisci-access-token', '(?i)[\w.-]{0,50}?(?:travis)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{22})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'travis'),
    @('twitch-api-token', '(?i)[\w.-]{0,50}?(?:twitch)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{30})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'twitch'),
    @('twitter-access-secret', '(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{45})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'twitter'),
    @('twitter-access-token', '(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([0-9]{15,25}-[a-zA-Z0-9]{20,40})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'twitter'),
    @('twitter-api-key', '(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{25})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'twitter'),
    @('twitter-api-secret', '(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{50})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'twitter'),
    @('twitter-bearer-token', '(?i)[\w.-]{0,50}?(?:twitter)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}(A{22}[a-zA-Z0-9%]{80,100})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'twitter'),
    @('typeform-api-token', '(?i)[\w.-]{0,50}?(?:typeform)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}(tfp_[a-z0-9\-_\.=]{59})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'tfp_'),
    @('yandex-access-token', '(?i)[\w.-]{0,50}?(?:yandex)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}(t1\.[A-Z0-9a-z_-]+[=]{0,2}\.[A-Z0-9a-z_-]{86}[=]{0,2})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'yandex'),
    @('yandex-api-key', '(?i)[\w.-]{0,50}?(?:yandex)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}(AQVN[A-Za-z0-9_\-]{35,38})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'yandex'),
    @('yandex-aws-access-token', '(?i)[\w.-]{0,50}?(?:yandex)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}(YC[a-zA-Z0-9_\-]{38})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'yandex'),
    @('zendesk-secret-key', '(?i)[\w.-]{0,50}?(?:zendesk)(?:[ \t\w.-]{0,20})[\s''"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60''"\s=]{0,5}([a-z0-9]{40})(?:[\x60''"\s;]|\\[nr]|$)', -1, 0, 'zendesk'),
    # The following 18 rules are adapted from Secrets Patterns DB by Mazin Ahmed and contributors.
    # These adaptations are licensed under CC BY-SA 4.0, following the pinned upstream LICENSE.md.
    # https://github.com/mazen160/secrets-patterns-db/tree/24984df1a3f78475132ed183cebce4452b601161
    # https://creativecommons.org/licenses/by-sa/4.0/
    # Adaptations include .NET syntax, match boundaries, case handling, and entropy thresholds.
    @('aws-appsync-api-key', '(?<![A-Za-z0-9_-])da2-[a-z0-9]{26}(?![A-Za-z0-9_-])', -1, 3, 'da2-'),
    @('aws-mws-token', '(?<![A-Za-z0-9_-])amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![A-Za-z0-9_-])', -1, 3, 'amzn.mws.'),
    @('braintree-production-token', '(?<![A-Za-z0-9_-])access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}(?![A-Za-z0-9_-])', -1, 3, 'access_token$production$'),
    @('google-oauth-access-token', '(?<![A-Za-z0-9_])ya29\.[A-Za-z0-9_-]{20,1024}(?![A-Za-z0-9_-])', -1, 3, 'ya29.'),
    @('mailjet-basic-auth', '(?i)(?:mailjet).{0,40}\b([A-Za-z0-9]{87}\=)', -1, 4, 'mailjet'),
    @('mailjet-sms-token', '(?i)(?:mailjet).{0,40}\b([A-Za-z0-9]{32})\b', -1, 3.5, 'mailjet'),
    @('mavenlink-token', '(?i)(?:mavenlink).{0,40}\b([0-9a-z]{64})\b', -1, 3, 'mavenlink'),
    @('pushbullet-api-key', '(?i)(?:pushbullet).{0,40}\b([A-Za-z0-9_\.]{34})\b', -1, 3.5, 'pushbullet'),
    @('scaleway-secret-key', '(?i)(?:scaleway).{0,40}\b([0-9a-z]{8}-[a-z0-9]{4}-[a-z0-9]{4}-[0-9a-z]{4}-[0-9a-z]{12})\b', -1, 3, 'scaleway'),
    @('segment-api-key', '(?i)(?:segment).{0,40}\b([A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43})\b', -1, 4, 'segment'),
    @('splunk-observability-token', '(?i)(?:splunk).{0,40}\b([a-z0-9A-Z]{22})\b', -1, 3.5, 'splunk'),
    @('stytch-api-key', '(?i)(?:stytch).{0,40}\b([a-zA-Z0-9_-]{47}=)', -1, 4, 'stytch'),
    @('stytch-api-token', '(?i)(?:stytch).{0,40}\b([a-z0-9-]{49})\b', -1, 3, 'stytch'),
    @('trello-api-key', '(?i)(?:trello).{0,40}\b([a-zA-Z-0-9]{32})\b', -1, 3, 'trello'),
    @('vercel-api-token', '(?i)(?:vercel).{0,40}\b([a-zA-Z0-9]{24})\b', -1, 3.5, 'vercel'),
    @('vultr-api-key', '(?i)(?:vultr).{0,40} \b([A-Z0-9]{36})\b', -1, 3.5, 'vultr'),
    @('webflow-api-token', '(?i)(?:webflow).{0,40}\b([a-zA-Z0-9]{64})\b', -1, 3, 'webflow'),
    @('microsoft-teams-legacy-webhook', 'https://outlook\.office\.com/webhook/[A-Za-z0-9\-@]+/IncomingWebhook/[A-Za-z0-9\-]+/[A-Za-z0-9\-]+', -1, 0, 'outlook.office.com/webhook/')
)
$providers = foreach ($definition in $providerPatterns) {
    $excluded = if ($definition.Count -gt 5) { $definition[5] } else { @() }
    @{
        Name = $definition[0]
        Pattern = [regex]::new($definition[1], [Text.RegularExpressions.RegexOptions]::CultureInvariant,
                               [TimeSpan]::FromSeconds(1))
        Group = $definition[2]
        Entropy = $definition[3]
        Keywords = $definition[4].Split('|')
        Excluded = @($excluded)
    }
}
$passwordLabel = '(?:spring_datasource_password|(?:(?:admin|app|anmelde|anwendungs|benutzer|database|datenbank|db|dienst|login|matomo|piwik|service|system|user|zugangs|verbindungs)[ _-]?)?(?:password|passwort|kennwort)|passwd|pwd|passphrase|geheimwort)'
$apiKeyLabel = '(?:api[ _\-\u00a0\u2010\u2011]?key|(?:api|api[ _-]?zugangs)[ _\-\u00a0\u2010\u2011]?schl(?:\u00fc|ue)ssel)'
$usernameLabel = '(?:user(?:[ _-]?(?:name|id))?|login|account|benutzer(?:[ _-]?name)?|nutzer(?:[ _-]?name)?|anmeldename|benutzerkennung|kennung)'
$credentialCellLabel = '\A(?i:' + $passwordLabel + '|' + $apiKeyLabel + ')[ \t]*:?\z'
$usernameCellLabel = '\A(?i:' + $usernameLabel + ')[ \t]*:?\z'
$nextLine = '[ \t]*\r?\n(?:[ \t]*\r?\n){0,3}[ \t]*'
$pairedLogin = '(?im)^[ \t]*' + $usernameLabel + '[ \t]*:?' + $nextLine +
               '[\p{L}\p{Nd}_.@\\+-]{1,128}' + $nextLine + $passwordLabel + '[ \t]*:?' +
               $nextLine + '(?<value>[^\s<>]{1,256})[ \t]*\r?$'
$assignment = (@'
(?ix)\b
(?:
    __PASSWORD_LABEL__|__API_KEY_LABEL__|client[ _-]?secret|
    (?:access|auth|api|refresh|personal[ _-]?access)[ _-]?token|secret[ _-]?key|
    aws[ _-]?(?:secret[ _-]?access[ _-]?key|session[ _-]?token)|
    (?:tls|mtls|gpg|pgp|keystore|truststore|key[ _-]?store|trust[ _-]?store|pkcs12|pfx)[ _-]?(?:passphrase|password|passwort|kennwort|psk)|
    (?:jwt[ _-]?)?(?:signing|encryption|hmac|pre[ _-]?shared)[ _-]?(?:key|secret)|
    (?:zertifikats|schl(?:\u00fc|ue)ssel)[ _-]?(?:passwort|kennwort|passphrase)|
    (?:zugangs|zugriffs|authentifizierungs|dienstkonto)[ _-]?schl(?:\u00fc|ue)ssel|
    geheimer[ _-]schl(?:\u00fc|ue)ssel|(?:client|anwendungs)[ _-]?geheimnis|
    (?:zugangs|zugriffs|authentifizierungs|anmelde|aktualisierungs|sicherheits)[ _-]?token
)
["'\u201c\u201d\u00bb\u00ab]?
(?:[ \t\u00a0]*[:=][ \t\u00a0]*(?:\r?\n[ \t\u00a0]*){0,3}|[ \u00a0]*\t[ \t\u00a0]*|
    [ \t\u00a0]+lautet[ \t\u00a0]+|[ \t\u00a0]+(?:ist|is)[ \t\u00a0]+(?=["'\u201e\u201c\u00bb\u00ab]))
(?:
    (?<doubleQuoted>"(?<value>(?:\\[^\r\n]|[^"\\\r\n])+)")|'(?<value>[^'\r\n]+)'|
    \u201e(?<value>[^\u201c\r\n]+)\u201c|
    \u201c(?<value>[^\u201d\r\n]+)\u201d|
    \u00bb(?<value>[^\u00ab\r\n]+)\u00ab|
    \u00ab(?<value>[^\u00bb\r\n]+)\u00bb|
    (?<unquoted>(?<value>[^\s<>"'\u201e\u201c\u201d\u00bb\u00ab]+))
)
'@).Replace('__PASSWORD_LABEL__', $passwordLabel).Replace('__API_KEY_LABEL__', $apiKeyLabel)
$connectionValue = @'
(?ix)\A(?:password|pwd)[ \t]*=[ \t]*
(?:\{(?<brace>(?:[^}]|}})*)\}| "(?<double>(?:[^"]|"")*)" |
   '(?<single>(?:[^']|'')*)' | (?<bare>(?![{"'])[^;]*))
[ \t]*(?=;|\z)
'@
$placeholder = '\A(?i:\$\{.*\}|\$[a-z_]\w*|\{\{.*\}\}|<.*>|\*+|x{3,}|redacted|masked|example|changeme|your[-_].*|none|null|true|false|n/a|redigiert|maskiert|beispiel|platzhalter|siehe|nicht[ _-]gesetzt|hier[ _-]eintragen|dein[-_].*)\z'
$markup = '<!\[CDATA\[(.*?)\]\]>|</?([\w:-]+)\b(?:[^>"'']|"[^"]*"|''[^'']*'')*>'

function Get-PlainText([string]$Storage) {
    $plain = [regex]::Replace($Storage, $markup, {
        param($match)
        if ($match.Groups[1].Success) { return $match.Groups[1].Value }
        switch -Regex ($match.Groups[2].Value) {
            '^(p|div|li|tr|br|pre|ac:plain-text-body|h[1-3])$' { return [string][char]10 }
            '^(td|th)$' { return [string][char]9 }
            default { return '' }
        }
    }, [Text.RegularExpressions.RegexOptions]::Singleline)
    [Net.WebUtility]::HtmlDecode($plain)
}

function Get-FindingContext([string]$Source, [int]$Index) {
    if ($RedactSecrets -or -not $Source -or $Index -lt 0 -or $Index -ge $Source.Length) { return }
    $start = [Math]::Max(0, $Index - 90)
    $length = [Math]::Min(220, $Source.Length - $start)
    # Keep UTF-16 surrogate pairs intact when cutting a snippet.
    if ([char]::IsLowSurrogate($Source[$start]) -and $start -gt 0) { $start--; $length++ }
    if ([char]::IsHighSurrogate($Source[$start + $length - 1])) { $length-- }
    ([regex]::Replace($Source.Substring($start, $length), '\s+', ' ')).Trim()
}

function Get-TableSecrets([string]$Storage) {
    foreach ($table in [regex]::Matches($Storage, '(?is)<table\b[^>]*>(.*?)</table\s*>')) {
        $credentialColumns = @()
        $headerCells = @()
        foreach ($row in [regex]::Matches($table.Groups[1].Value, '(?is)<tr\b[^>]*>(.*?)</tr\s*>')) {
            $cells = @(
                foreach ($cell in [regex]::Matches($row.Groups[1].Value, '(?is)<t[dh]\b[^>]*>(.*?)</t[dh]\s*>')) {
                    (Get-PlainText $cell.Groups[1].Value).Trim()
                }
            )
            $labels = @(
                for ($column = 0; $column -lt $cells.Count; $column++) {
                    if ($cells[$column] -match $credentialCellLabel) { $column }
                }
            )
            $allHeaders = [regex]::Matches($row.Groups[1].Value, '(?i)<th\b').Count -eq $cells.Count
            if ($labels.Count -and ($allHeaders -or ($cells -match $usernameCellLabel))) {
                $credentialColumns = $labels
                $headerCells = $cells
                continue
            }
            $values = @($credentialColumns)
            foreach ($column in $labels) { $values += $column + 1 }
            foreach ($column in $values) {
                if ($column -ge $cells.Count) { continue }
                $secret = $cells[$column]
                if ($secret -and $secret -notmatch $placeholder -and
                    $secret -notmatch $credentialCellLabel -and $secret -notmatch $usernameCellLabel -and
                    $secret -notmatch '[\r\n]') {
                    $rowText = $cells -join ' | '
                    $index = 0
                    if ($column -gt 0) { $index = ($cells[0..($column - 1)] -join ' | ').Length + 3 }
                    if ($column -in $credentialColumns) {
                        $rowText = $headerCells[$column] + ': ' + $rowText
                        $index += $headerCells[$column].Length + 2
                    }
                    [pscustomobject]@{ Rule = 'credential_assignment'; Secret = $secret; Context = Get-FindingContext $rowText $index }
                }
            }
        }
    }
}

function Get-AssignmentValue([string]$Text, [Text.RegularExpressions.Match]$Match) {
    $value = $Match.Groups['value'].Value
    $quoted = $Match.Groups['doubleQuoted']
    if ($quoted.Success -and $Match.Index -gt 0 -and $Text[$Match.Index - 1] -eq '"' -and
        $Match.Value -match '^[^"]+"\s*:\s*"') {
        try { return (ConvertFrom-Json -InputObject ('{"value":' + $quoted.Value + '}')).value }
        catch { }
    }

    $passwordField = $Match.Value -match '^(?i:password|pwd)[ \t]*='
    $maybeInstruction = $Match.Groups['unquoted'].Success -and $value -in 'auf', 'see'
    if ($maybeInstruction) {
        $valueStart = $Match.Groups['value'].Index
        $valueEnd = $Text.IndexOf([char]10, $valueStart)
        if ($valueEnd -lt 0) { $valueEnd = $Text.Length }
        if ($Text.Substring($valueStart, $valueEnd - $valueStart) -match
            '^(?:auf[ \t]+Anfrage|see[ \t]+(?:the[ \t]+)?vault)[.!]?\s*$') { return }
    }
    if ($passwordField) {
        $lineEnd = $Text.IndexOf([char]10, $Match.Index)
        if ($lineEnd -lt 0) { $lineEnd = $Text.Length }
        $tail = $Text.Substring($Match.Index, $lineEnd - $Match.Index).TrimEnd([char]13)
        $lineStart = $Text.LastIndexOf([char]10, $Match.Index) + 1
        $line = $Text.Substring($lineStart, $lineEnd - $lineStart)
        if ($line.Contains(';') -and $line -match '(?:^|;)[ \t]*(?:driver|dsn|server|data[ \t]+source|host|uid|user[ \t]+id|database)[ \t]*=') {
            $field = [regex]::Match($tail, $connectionValue)
            if ($field.Success) {
                if ($field.Groups['brace'].Success) { return $field.Groups['brace'].Value.Replace('}}', '}') }
                if ($field.Groups['double'].Success) { return $field.Groups['double'].Value.Replace('""', '"') }
                if ($field.Groups['single'].Success) { return $field.Groups['single'].Value.Replace("''", "'") }
                return $field.Groups['bare'].Value.Trim()
            }
        }
    }
    $value.Trim()
}

function Get-ArmoredMaterial([string]$Text) {
    foreach ($match in $armoredMaterial.Matches($Text)) {
        $type = switch -Regex ($match.Groups['label'].Value) {
            '^PGP PRIVATE KEY BLOCK$' { 'pgp_private_key'; break }
            '^PGP PUBLIC KEY BLOCK$' { 'pgp_public_key'; break }
            'PRIVATE KEY$' { 'private_key'; break }
            'PUBLIC KEY$' { 'pem_public_key'; break }
            'CERTIFICATE REQUEST$' { 'x509_csr'; break }
            'CERTIFICATE$' { 'x509_certificate'; break }
            '^PKCS7$' { 'pkcs7_bundle'; break }
            '^PKCS12$' { 'pkcs12_bundle'; break }
            '^OpenVPN ' { 'openvpn_tls_key'; break }
        }
        if ($type) { [pscustomobject]@{ Rule = $type; Secret = $match.Value; Context = Get-FindingContext $Text $match.Index } }
    }
}

function Get-KeyMaterial([string]$Text) {
    if ($Text.Contains('-----BEGIN ')) { Get-ArmoredMaterial $Text }
    foreach ($match in [regex]::Matches($Text, $ssh2ArmoredPublic)) {
        [pscustomobject]@{ Rule = 'ssh_public_key'; Secret = $match.Value; Context = Get-FindingContext $Text $match.Index }
    }
    foreach ($match in [regex]::Matches($Text, $sshPublic)) {
        $algorithm = $match.Groups['algorithm'].Value
        $encoded = $match.Groups['encoded'].Value
        $padded = $encoded.PadRight($encoded.Length + ((4 - $encoded.Length % 4) % 4), '=')
        try { $blob = [Convert]::FromBase64String($padded) }
        catch [FormatException] { continue }
        if ($blob.Length -le 4 + $algorithm.Length -or $blob[0] -or $blob[1] -or $blob[2] -or
            $blob[3] -ne $algorithm.Length -or
            [Text.Encoding]::ASCII.GetString($blob, 4, $algorithm.Length) -cne $algorithm) {
            continue
        }
        $type = if ($algorithm.Contains('-cert-v01@')) { 'ssh_certificate' } else { 'ssh_public_key' }
        [pscustomobject]@{ Rule = $type; Secret = $match.Value; Context = Get-FindingContext $Text $match.Index }
    }
    foreach ($match in [regex]::Matches($Text, $encodedTls)) {
        try {
            $decoded = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($match.Groups['encoded'].Value))
        }
        catch [FormatException] { continue }
        foreach ($entry in Get-ArmoredMaterial $decoded) {
            $entry.Context = Get-FindingContext $Text $match.Groups['encoded'].Index
            $entry
        }
    }
    if ($Text.Contains('"kty"')) {
        foreach ($match in [regex]::Matches($Text, $jwkObject)) {
            try { $jwk = ConvertFrom-Json -InputObject $match.Value }
            catch { continue }
            $hasPrivateFields = $jwk.d -or ($jwk.kty -ceq 'RSA' -and
                ($jwk.p -or $jwk.q -or $jwk.dp -or $jwk.dq -or $jwk.qi))
            $type = if ($jwk.kty -ceq 'oct' -and $jwk.k -cmatch '\A[A-Za-z0-9_-]{16,}\z') {
                'jwk_symmetric_key'
            } elseif ($jwk.kty -cin 'RSA', 'EC', 'OKP' -and $hasPrivateFields) {
                'jwk_private_key'
            } elseif (($jwk.kty -ceq 'RSA' -and $jwk.n -cmatch '\A[A-Za-z0-9_-]{16,}\z' -and $jwk.e) -or
                      ($jwk.kty -cin 'EC', 'OKP' -and $jwk.x -cmatch '\A[A-Za-z0-9_-]{16,}\z' -and $jwk.crv)) {
                'jwk_public_key'
            }
            if ($type) { [pscustomobject]@{ Rule = $type; Secret = $match.Value; Context = Get-FindingContext $Text $match.Index } }
        }
    }
}

function Get-LiteralAuthPassword([string]$Credentials) {
    $separator = $Credentials.IndexOf(':')
    if ($separator -le 0 -or $separator -eq $Credentials.Length - 1 -or
        $Credentials -match '[\x00-\x1f\x7f]') { return }
    $name = $Credentials.Substring(0, $separator)
    $password = $Credentials.Substring($separator + 1)
    if ($name.Trim() -and $password.Trim() -and $password.Trim() -notmatch $placeholder) { $password }
}

function Get-StructuredAuthSecrets([string]$Text) {
    $basic = '(?im)^[ \t]*(?:Authorization|Proxy-Authorization):[ \t]*Basic[ \t]+(?<encoded>[A-Za-z0-9+/]{4,4096}={0,2})[ \t]*\r?$'
    foreach ($match in [regex]::Matches($Text, $basic)) {
        $encoded = $match.Groups['encoded'].Value
        try {
            # Validate the pair without replacing the original header value in the report.
            $decoded = [Text.Encoding]::GetEncoding(28591).GetString([Convert]::FromBase64String($encoded))
        }
        catch [FormatException] { continue }
        if (Get-LiteralAuthPassword $decoded) {
            [pscustomobject]@{ Rule = 'http_basic_auth'; Secret = $encoded; Context = Get-FindingContext $Text ($match.Groups['encoded'].Index) }
        }
    }

    $curl = '(?im)^[ \t]*(?:\$[ \t]+)?curl(?:\.exe)?[ \t]+(?<args>[^\r\n]{1,2048})(?=\r?$)'
    $argumentPattern = '(?:"[^"\r\n]*"|''[^''\r\n]*''|[^\s"'';&|<>]+)+|[;&|<>]'
    foreach ($command in [regex]::Matches($Text, $curl)) {
        $arguments = [regex]::Matches($command.Groups['args'].Value, $argumentPattern)
        for ($i = 0; $i -lt $arguments.Count; $i++) {
            $argument = $arguments[$i].Value
            if ($argument -cin '--', ';', '&', '|', '<', '>') { break }
            if ($argument -cnotmatch '\A(?:-u(?:=?(?<inline>.+))?|--user(?:=(?<inline>.+))?)\z') { continue }
            $credential = $Matches['inline']
            if (-not $credential) {
                if ($i + 1 -ge $arguments.Count) { break }
                $credential = $arguments[++$i].Value
                if ($credential -cin '--', ';', '&', '|', '<', '>') { break }
            }
            if ($credential.Length -gt 1024) { continue }
            $literal = $credential -cmatch "\A'[^']*'\z"
            if ($literal -or $credential -cmatch '\A"[^"]*"\z') {
                $credential = $credential.Substring(1, $credential.Length - 2)
            } elseif ($credential -match '["'']') { continue }
            if (-not $literal -and $credential -match '[\\\x60]|\$(?:[\w{(@*?#$!-])|%[A-Za-z_]\w*%') { continue }
            $password = Get-LiteralAuthPassword $credential
            if ($password) { [pscustomobject]@{ Rule = 'curl_user_password'; Secret = $password; Context = Get-FindingContext $Text ($command.Groups['args'].Index + $arguments[$i].Index) } }
        }
    }

    $netrc = '(?m)^[ \t]*(?:machine[ \t]+[A-Za-z0-9_.:-]{1,255}|default)[ \t\r\n]{1,32}login[ \t]+[^\s"''<>]{1,256}[ \t\r\n]{1,32}password[ \t]+(?:"(?<value>[^"\r\n\\]{1,512})"|(?<value>[^\s"''<>]{1,512}))(?=[ \t\r\n]|\z)'
    foreach ($match in [regex]::Matches($Text, $netrc)) {
        $password = $match.Groups['value'].Value
        if ($password.Trim() -and $password.Trim() -notmatch $placeholder) {
            [pscustomobject]@{ Rule = 'netrc_password'; Secret = $password; Context = Get-FindingContext $Text ($match.Groups['value'].Index) }
        }
    }
}

function Get-SecretMatches([string]$Text, [string]$Raw = '') {
    Get-KeyMaterial $Text
    Get-StructuredAuthSecrets $Text
    foreach ($rule in $rules.Keys) {
        $group = if ($rule -in 'bearer_token', 'credential_in_url', 'matomo_token_auth') { 1 } else { 0 }
        foreach ($source in @($Text, $Raw)) {
            foreach ($match in [regex]::Matches($source, $rules[$rule])) {
                [pscustomobject]@{ Rule = $rule; Secret = $match.Groups[$group].Value; Context = Get-FindingContext $source $match.Groups[$group].Index }
            }
        }
    }
    foreach ($pattern in @($assignment, $pairedLogin)) {
        foreach ($match in [regex]::Matches($Text, $pattern)) {
            $secret = if ($pattern -eq $assignment) { Get-AssignmentValue $Text $match }
                      else { $match.Groups['value'].Value.Trim() }
            if ($secret -and $secret -notmatch $placeholder) {
                [pscustomobject]@{ Rule = 'credential_assignment'; Secret = $secret; Context = Get-FindingContext $Text $match.Groups['value'].Index }
            }
        }
    }
    foreach ($provider in $providers) {
        foreach ($source in @($Text, $Raw)) {
            if (-not $source) { continue }
            $hasKeyword = $false
            foreach ($keyword in $provider.Keywords) {
                if ($source.IndexOf($keyword, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    $hasKeyword = $true
                    break
                }
            }
            if (-not $hasKeyword) { continue }
            foreach ($match in $provider.Pattern.Matches($source)) {
                $secret = $match.Value
                if ($provider.Group -ge 0) {
                    $secret = $match.Groups[$provider.Group].Value
                } else {
                    for ($group = 1; $group -lt $match.Groups.Count; $group++) {
                        if ($match.Groups[$group].Length -gt 0) {
                            $secret = $match.Groups[$group].Value
                            break
                        }
                    }
                }
                if (-not $secret -or $secret -match $placeholder) { continue }
                $isExcluded = $false
                foreach ($excluded in $provider.Excluded) {
                    if ($excluded -and $secret -cmatch $excluded) { $isExcluded = $true; break }
                }
                if ($isExcluded) { continue }
                if ($provider.Entropy -gt 0) {
                    $counts = [Collections.Generic.Dictionary[char,int]]::new()
                    foreach ($character in $secret.ToCharArray()) {
                        if ($counts.ContainsKey($character)) { $counts[$character]++ }
                        else { $counts[$character] = 1 }
                    }
                    $entropy = 0.0
                    foreach ($count in $counts.Values) {
                        $frequency = $count / $secret.Length
                        $entropy -= $frequency * [Math]::Log($frequency, 2)
                    }
                    if ($entropy -le $provider.Entropy) { continue }
                }
                [pscustomobject]@{ Rule = $provider.Name; Secret = $secret; Context = Get-FindingContext $source $match.Index }
            }
        }
    }
}

function Get-Snapshot($Content, $Revision) {
    $raw = $Content.body.storage.value
    if ($raw -isnot [string]) { throw 'Storage body unavailable.' }
    $editor = $Revision.by
    if (-not $editor) { $editor = $Content.version.by }
    @{
        Content = @(Get-SecretMatches (Get-PlainText $raw) ([Net.WebUtility]::HtmlDecode($raw))) +
                  @(Get-TableSecrets $raw) +
                  @(Get-SecretMatches ([string]$Content.title))
        Message = @(Get-SecretMatches ([string]$Revision.message))
        Editor = $editor
    }
}

$users = @{}
$activeUsers = @{}
$lookupState = @{ Loaded = $false }
function Get-Editor($User) {
    if (-not $requestGate) { return (Resolve-Editor $User) }
    [Threading.Monitor]::Enter($users)
    try { Resolve-Editor $User }
    finally { [Threading.Monitor]::Exit($users) }
}

function Resolve-Editor($User) {
    $name = $User.username
    $key = $User.userKey
    $email = $User.email
    if (-not $email) { $email = $User.emailAddress }
    if ($key) { $identity = 'key=' + [uri]::EscapeDataString($key) }
    elseif ($name) { $identity = 'username=' + [uri]::EscapeDataString($name) }
    else { return @{ Name = $null; Email = $null } }
    if ($email -and $name) { return @{ Name = $name; Email = $email } }
    if (-not $users.ContainsKey($identity)) {
        try {
            $profile = Invoke-Confluence ($api + 'user?' + $identity)
            if ($profile.username) { $name = $profile.username }
            if (-not $email) { $email = $profile.email }
            if (-not $email) { $email = $profile.emailAddress }
        }
        catch { Write-ScanError 'Warning: editor profile lookup failed' $_ }
        if (-not $email) {
            if (-not $lookupState.Loaded) {
                $lookupState.Loaded = $true
                try {
                    Get-Results ($api + 'admin/users/list/active') | ForEach-Object {
                        if ($_.userKey) { $activeUsers['key=' + [uri]::EscapeDataString($_.userKey)] = $_ }
                        if ($_.username) { $activeUsers['username=' + [uri]::EscapeDataString($_.username)] = $_ }
                    }
                }
                catch { Write-ScanError 'Warning: administrative email lookup failed' $_ }
            }
            $profile = $activeUsers[$identity]
            if ($profile.username) { $name = $profile.username }
            $email = $profile.email
            if (-not $email) { $email = $profile.emailAddress }
        }
        if (-not $name) { $name = $key }
        if (-not $email) {
            [Console]::Error.WriteLine('Warning: Confluence returned no email for a finding editor. The email field will be blank.')
            Write-CrawlEvent 'confluence.editor.email_unavailable' 'WARN' 'Finding retained without an editor email.' @{
                'crawl.disposition' = 'finding_kept'
            }
        }
        $users[$identity] = @{ Name = $name; Email = $email }
    }
    $users[$identity]
}

function Write-ScanError([string]$Label, $Record) {
    $message = $Record.Exception.Message
    $exception = $Record.Exception
    $failureType = $exception.GetType().FullName
    while ($exception) {
        if ($exception -is [Text.RegularExpressions.RegexMatchTimeoutException]) {
            $failureType = $exception.GetType().FullName
            $message = 'A detection or link pattern exceeded its time limit.'
            break
        }
        $exception = $exception.InnerException
    }
    if ($message -notmatch '^(HTTP [0-9]{3}|Confluence asked the crawler to back off\. Scan stopped\.|Request failed or returned invalid JSON\.|Pagination repeated\.|Expected a paginated results response\.|Unexpected pagination destination\.|Invalid content ID or version\.|Storage body unavailable\.|API returned a different version\.|Attachment download link unavailable\.|Unexpected attachment (destination|response)\.|Invalid crawl target\.|Page link did not resolve(?: uniquely)?\.|Current page space was not returned\.|API returned a different content ID\.|Page version listing (?:is unavailable|returned no revisions)\.|A detection or link pattern exceeded its time limit\.)$') {
        $message = 'Unexpected API response or scanner error.'
    }
    [Console]::Error.WriteLine("$Label - $message")
    if ($detail.Writer) {
        $fields = @{ 'error.type' = $failureType }
        if ($message -match '^HTTP ([0-9]{3})$') {
            $fields['http.response.status_code'] = [int]$Matches[1]
            $fields['error.type'] = $Matches[1]
        }
        $severity = if ($Label -like 'Skipped*' -or $Label -like 'Warning*') { 'WARN' } else { 'ERROR' }
        if ($Label -like 'Skipped*') { $fields['crawl.disposition'] = 'skipped' }
        Write-CrawlEvent 'confluence.target.issue' $severity $message $fields
    }
}

function Get-AttachmentMaterial([byte[]]$Bytes) {
    if (-not $Bytes.Length) { return }
    $stream = [IO.MemoryStream]::new($Bytes)
    $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false, $true), $true)
    try { $text = $reader.ReadToEnd() }
    catch [Text.DecoderFallbackException] { $text = $null }
    finally { $reader.Dispose() }
    if ($text -and -not $text.Contains([string][char]0)) {
        $textFindings = @(Get-SecretMatches $text)
        if ($textFindings.Count) { $textFindings; return }
        # Also recognize a certificate or bundle pasted into a file as plain base64.
        if ($text -match '\A[\sA-Za-z0-9+/]+={0,2}\s*\z') {
            try { $Bytes = [Convert]::FromBase64String($text) }
            catch [FormatException] { return }
        }
    }
    try {
        $contentType = [Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($Bytes)
    }
    catch [Security.Cryptography.CryptographicException] { return }
    $rule = switch ([string]$contentType) {
        'Cert' { 'x509_certificate' }
        'Pkcs7' { 'pkcs7_bundle' }
        'Pkcs12' { 'pkcs12_bundle' }
        'Pfx' { 'pkcs12_bundle' }
    }
    if ($rule) {
        [pscustomobject]@{ Rule = $rule; Secret = [Convert]::ToBase64String($Bytes) }
    }
}

function Get-AttachmentUrl([string]$Link, [long]$PageId) {
    if (-not $Link) { throw 'Attachment download link unavailable.' }
    if ($Link.StartsWith('/download/attachments/', [StringComparison]::Ordinal)) { $Link = $base + $Link }
    $url = [uri]::new([uri]($base + '/'), $Link)
    $path = [uri]::UnescapeDataString($url.AbsolutePath)
    $prefix = [uri]::UnescapeDataString($Site.AbsolutePath.TrimEnd('/')) + "/download/attachments/$PageId/"
    if ($url.GetLeftPart([UriPartial]::Authority) -ne $origin -or $url.UserInfo -or $url.Fragment -or
        -not $path.StartsWith($prefix, [StringComparison]::Ordinal) -or
        $path.Substring($prefix.Length) -notmatch '\A[^/\\\x00-\x1f]+\z') {
        throw 'Unexpected attachment destination.'
    }
    $url
}

function Get-AttachmentFindings([long]$PageId) {
    Get-Results ($api + "content/$PageId/child/attachment") '&expand=version' | ForEach-Object {
        $attachment = $_
        if ($attachment.title -notmatch '\.(?:cert|cer|crt|pem|der|pfx|p12|p7b|p7c|pkcs7|pkcs12|key|pub|asc|pgp|gpg|csr)$' -and
            $attachment.extensions.mediaType -notmatch '\Aapplication/(?:x-pem-file|pkix-cert|x-x509-ca-cert|(?:x-)?pkcs12|pkcs7-mime)\z') {
            return
        }
        try {
            $attachmentKey = if ($attachment.id) {
                "$PageId/$($attachment.id)/$($attachment.version.number)"
            } else { "$PageId/$($attachment._links.download)" }
            if (-not $seenAttachments.Add($attachmentKey)) { return }
            $url = Get-AttachmentUrl $attachment._links.download $PageId
            if ([long]$attachment.extensions.fileSize -gt $MaxAttachmentBytes) {
                throw 'Attachment exceeds the download size limit.'
            }
            $material = @(Get-AttachmentMaterial (Invoke-Confluence $url -AsAttachment))
            $stats.Attachments++
            if (-not $material.Count) { return }
            $editor = Get-Editor $attachment.version.by
            $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($entry in $material) {
                if (-not $seen.Add($entry.Rule + '/' + $entry.Secret)) { continue }
                [pscustomobject][ordered]@{
                    secret = if ($RedactSecrets) { '[REDACTED]' } else { $entry.Secret }
                    rule = $entry.Rule
                    url = $url.AbsoluteUri
                    responsible_user = $editor.Name
                    email = $editor.Email
                    context = Get-FindingContext ("{0} | {1}" -f $attachment.title, $entry.Rule) 0
                }
            }
        }
        catch {
            $message = $_.Exception.Message
            if ($message -in 'Attachment exceeds the download size limit.', 'Attachment download link unavailable.',
                'Unexpected attachment destination.', 'Unexpected attachment response.', 'HTTP 401', 'HTTP 403', 'HTTP 404') {
                $stats.SkippedAttachments++
                if ($message -ne 'Attachment exceeds the download size limit.') {
                    Write-ScanError "Skipped attachment on content $PageId" $_
                } else {
                    Write-CrawlEvent 'confluence.attachment.skipped' 'WARN' 'Attachment exceeds the size limit.' @{
                        'crawl.disposition' = 'skipped'
                        'crawl.attachment.limit_bytes' = $MaxAttachmentBytes
                    }
                }
            } else {
                $stats.Errors++
                Write-ScanError "Attachment on content $PageId" $_
            }
        }
    }
}

function Get-PageWebUri($Content, [long]$PageId) {
    $fallback = [uri]"$base/pages/viewpage.action?pageId=$PageId"
    $location = [string]$Content._links.webui
    if (-not $location) { return $fallback }
    $context = $Site.AbsolutePath.TrimEnd('/')
    if ($context -and $location.StartsWith('/') -and -not $location.StartsWith('//') -and
        -not $location.StartsWith($context + '/', [StringComparison]::Ordinal)) {
        $location = $base + $location
    }
    $webUri = $null
    if ([uri]::TryCreate([uri]($base + '/'), $location, [ref]$webUri) -and
        $webUri.GetLeftPart([UriPartial]::Authority) -eq $origin -and -not $webUri.UserInfo) {
        return $webUri
    }
    $fallback
}

function Add-PageLinks($Content, [string]$DefaultSpace, [uri]$PageUri, $Discovered) {
    $space = if ($Content.space.key) { [string]$Content.space.key } else { $DefaultSpace }
    foreach ($target in @(Get-LinkedTargets ([string]$Content.body.storage.value) $space $PageUri)) {
        [void]$Discovered.Add($target)
    }
}

function Get-PageFindings($Current, [long]$PageId, $Discovered, $JobResult) {
    $latest = Get-PositiveNumber $Current.version.number
    $JobResult.Version = $latest
    $detail.Context['crawl.phase'] = 'current'
    $detail.Context['confluence.revision'] = $latest
    $snapshots = @{}
    $startingErrors = $stats.Errors
    $pageUri = Get-PageWebUri $Current $PageId
    Add-PageLinks $Current ([string]$Current.space.key) $pageUri $Discovered
    try { $snapshots[$latest] = Get-Snapshot $Current $Current.version }
    catch { $stats.Errors++; Write-ScanError "Content $PageId version $latest" $_ }
    if ($latest -gt 1) {
        try {
            $detail.Context['crawl.phase'] = 'history.list'
            [void]$detail.Context.Remove('confluence.revision')
            [Console]::Error.WriteLine("HISTORY: listing revisions for page $PageId")
            foreach ($revision in @(Get-Revisions $PageId)) {
                $version = Get-PositiveNumber $revision.number
                if ($version -ge $latest -or $snapshots.ContainsKey($version)) { continue }
                try {
                    $detail.Context['crawl.phase'] = 'history.read'
                    $detail.Context['confluence.revision'] = $version
                    [Console]::Error.WriteLine("HISTORY: reading page $PageId revision $version")
                    $revisionUrl = Get-HistoricalUrl $PageId $version
                    $historical = Invoke-Confluence $revisionUrl
                    if ((Get-PositiveNumber $historical.version.number) -ne $version) {
                        throw 'API returned a different version.'
                    }
                    $historicalUri = if ($historical._links.webui) { Get-PageWebUri $historical $PageId } else { $pageUri }
                    Add-PageLinks $historical ([string]$Current.space.key) $historicalUri $Discovered
                    $snapshots[$version] = Get-Snapshot $historical $revision
                    $JobResult.RevisionUrls.Add($revisionUrl)
                }
                catch { $stats.Errors++; Write-ScanError "Content $PageId version $version" $_ }
            }
        }
        catch { $stats.Errors++; Write-ScanError "Content $PageId history" $_ }
    }
    if ($stats.Errors -gt $startingErrors) { return }
    [Console]::Error.WriteLine("SCAN: reporting findings from $($snapshots.Count) revisions on page $PageId")
    $JobResult.PageUrl = "$base/pages/viewpage.action?pageId=$PageId"
    $stats.Revisions += $snapshots.Count
    foreach ($version in ($snapshots.Keys | Sort-Object)) {
        $detail.Context['crawl.phase'] = 'findings'
        $detail.Context['confluence.revision'] = $version
        $previous = $snapshots[($version - 1)]
        $inherited = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($entry in $previous.Content) { [void]$inherited.Add($entry.Secret) }
        $snapshot = $snapshots[$version]
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $messages = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($entry in $snapshot.Message) { [void]$messages.Add($entry.Rule + '/' + $entry.Secret) }
        foreach ($entry in ($snapshot.Message + $snapshot.Content)) {
            $entryKey = $entry.Rule + '/' + $entry.Secret
            $isMessage = $messages.Contains($entryKey)
            if (-not $isMessage -and $inherited.Contains($entry.Secret)) { continue }
            if (-not $seen.Add($entryKey)) { continue }
            $editor = if ($isMessage -or $version -eq 1 -or $null -ne $previous) {
                Get-Editor $snapshot.Editor
            } else { @{ Name = $null; Email = $null } }
            $url = if ($version -eq $latest) {
                $pageUri.AbsoluteUri
            } else { Get-HistoricalUrl $PageId $version }
            [pscustomobject][ordered]@{
                secret = if ($RedactSecrets) { '[REDACTED]' } else { $entry.Secret }
                rule = $entry.Rule
                url = $url
                responsible_user = $editor.Name
                email = $editor.Email
                context = $entry.Context
            }
        }
    }
}

function Get-NamedCrawlTarget([string]$Space, [string]$Title, [string]$Day) {
    if ($Space -notmatch '\A[~A-Za-z0-9_.@-]{1,255}\z' -or $Title.Length -gt 1024) { return }
    $path = '/display/' + [uri]::EscapeDataString($Space)
    if ($Day) {
        $date = [datetime]::MinValue
        if (-not [datetime]::TryParseExact($Day.Replace('/', '-'), 'yyyy-MM-dd',
                [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::None, [ref]$date) -or -not $Title) { return }
        $path += '/' + $date.ToString('yyyy/MM/dd', [Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Title) { $path += '/' + [uri]::EscapeDataString($Title) }
    'url:' + $base + $path
}

function Get-CrawlTarget([string]$Link, [uri]$RelativeTo) {
    $Link = $Link.Trim().TrimEnd([char]92).TrimEnd()
    if ($Link -match '\A\s*\[[^\]]+\]\((?<target>https?://[^)\s]+)\)\s*\z') {
        $Link = $Matches['target'].Replace('\&', '&')
    }
    $Link = [Net.WebUtility]::HtmlDecode($Link.Trim().Trim([char[]]@('"', "'", '<', '>')))
    if (-not $Link -or $Link.StartsWith('#') -or $Link -match '[\x00-\x1f\\]') { return }
    if ($Link.StartsWith($Site.Host + '/', [StringComparison]::OrdinalIgnoreCase)) { $Link = 'https://' + $Link }
    if (-not $RelativeTo) { $RelativeTo = [uri]($base + '/') }
    [uri]$url = $null
    if (-not [uri]::TryCreate($RelativeTo, $Link, [ref]$url) -or $url.UserInfo -or
        $url.Scheme -notin 'http', 'https' -or
        $url.IdnHost.TrimEnd('.') -ine $Site.IdnHost.TrimEnd('.') -or
        ($url.Port -ne $Site.Port -and -not ($url.IsDefaultPort -and $Site.IsDefaultPort))) { return }

    # Links identify pages only. REST requests always use the configured origin.
    $context = $Site.AbsolutePath.TrimEnd('/')
    $path = $url.AbsolutePath
    if ($context -and $path.StartsWith($context + '/', [StringComparison]::OrdinalIgnoreCase)) {
        $path = $path.Substring($context.Length)
    } elseif ($path -match '\A/wiki/(?=(?:(?:display|spaces|pages|x|rest)/|dosearchsite\.action$))') {
        $path = $path.Substring(5)
    }

    if ($path -ieq '/dosearchsite.action') {
        $parameters = [regex]::Matches($url.Query, '(?i)[?&]queryString=([^&]+)')
        if ($parameters.Count -eq 1) {
            $term = [Net.WebUtility]::UrlDecode($parameters[0].Groups[1].Value).Trim()
            if ($term -and $term.Length -le 1024 -and $term -notmatch '[\x00-\x1f]') {
                'search:' + [uri]::EscapeDataString($term)
            }
        }
        return
    }

    $idText = ''
    if ($path -match '\A/(?:pages/(?:viewpage|releaseview|viewinfo|viewpreviousversions|viewpageattachments|viewrecentblogposts)\.action|plugins/viewsource/viewpagesrc\.action)\z') {
        $parameters = [regex]::Matches($url.Query, '(?i)[?&]pageId=([0-9]+)(?=&|$)')
        if ($parameters.Count -eq 1) { $idText = $parameters[0].Groups[1].Value }
    } elseif ($path -match '\A/(?:spaces/[^/]+/(?:pages|blogposts)/|rest/api/content/)([0-9]+)(?:/|\z)') {
        $idText = $Matches[1]
    } elseif ($path -cmatch '\A/x/([A-Za-z0-9_-]{1,11})/?\z') {
        # Data Center tiny links encode little-endian IDs, '-' for '/' and '_' for '+'.
        $encoded = $Matches[1].Replace('-', '/').Replace('_', '+')
        if ($encoded.Length % 4 -eq 1) { $encoded += 'A' }
        $encoded = $encoded.PadRight($encoded.Length + ((4 - $encoded.Length % 4) % 4), '=')
        try { $bytes = [Convert]::FromBase64String($encoded) }
        catch [FormatException] { return }
        if ($bytes.Length -gt 8) { return }
        $id = 0L
        for ($index = 0; $index -lt $bytes.Length; $index++) {
            $id = $id -bor ([long]$bytes[$index] -shl (8 * $index))
        }
        if ($id -gt 0) { 'id:' + $id }
        return
    } elseif ($path -match '\A/display/([^/]+)/([0-9]{4}/[0-9]{2}/[0-9]{2})/([^/]+)/?\z') {
        $space = [uri]::UnescapeDataString($Matches[1].Replace('+', ' '))
        $title = [uri]::UnescapeDataString($Matches[3].Replace('+', ' '))
        Get-NamedCrawlTarget $space $title $Matches[2]
        return
    } elseif ($path -match '\A/display/([^/]+)/([^/]+)/?\z') {
        $space = [uri]::UnescapeDataString($Matches[1].Replace('+', ' '))
        $title = [uri]::UnescapeDataString($Matches[2].Replace('+', ' '))
        Get-NamedCrawlTarget $space $title
        return
    } elseif ($path -match '\A/(?:display/([^/]+)|spaces/([^/]+)(?:/overview)?)/?\z') {
        $spacePart = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
        Get-NamedCrawlTarget ([uri]::UnescapeDataString($spacePart.Replace('+', ' ')))
        return
    }

    $id = 0L
    if ([long]::TryParse($idText, [ref]$id) -and $id -gt 0) { 'id:' + $id }
}

function Get-LinkedTargets([string]$Storage, [string]$SpaceKey, [uri]$PageUri) {
    $unique = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $pattern = '(?is)<!--.*?-->|<!\[CDATA\[.*?\]\]>|<(?<tag>a|ri:url|ri:page|ri:blog-post|ri:space)\b(?<attributes>(?:[^<>''"]|''[^'']*''|"[^"]*")*)>'
    foreach ($tag in [regex]::Matches($Storage, $pattern, [Text.RegularExpressions.RegexOptions]::None, [TimeSpan]::FromSeconds(2))) {
        if (-not $tag.Groups['tag'].Success) { continue }
        $attributes = @{}
        foreach ($attribute in [regex]::Matches($tag.Groups['attributes'].Value, '(?<name>[\w:-]+)\s*=\s*(?:"(?<value>[^"]*)"|''(?<value>[^'']*)'')')) {
            $attributes[$attribute.Groups['name'].Value] = [Net.WebUtility]::HtmlDecode($attribute.Groups['value'].Value)
        }
        $target = switch ($tag.Groups['tag'].Value) {
            'a' { Get-CrawlTarget $attributes.href $PageUri }
            'ri:url' { Get-CrawlTarget $attributes['ri:value'] $PageUri }
            'ri:space' { Get-NamedCrawlTarget $attributes['ri:space-key'] }
            default {
                $space = if ($attributes['ri:space-key']) { $attributes['ri:space-key'] } else { $SpaceKey }
                $title = $attributes['ri:content-title']
                if ($title -and ($tag.Groups['tag'].Value -eq 'ri:page' -or $attributes['ri:posting-day'])) {
                    Get-NamedCrawlTarget $space $title $attributes['ri:posting-day']
                }
            }
        }
        if ($target -and $unique.Add($target)) { $target }
    }

    # Confluence also stores pasted URLs as visible text without an anchor.
    foreach ($link in [regex]::Matches((Get-PlainText $Storage), '(?i)\bhttps?://[^\s<>"''\[\]]+')) {
        $target = Get-CrawlTarget ($link.Value.TrimEnd([char[]]'.;,!?)}')) $PageUri
        if ($target -and $unique.Add($target)) { $target }
    }
}

function Resolve-CrawlTarget([string]$Target) {
    if ($Target -cmatch '\Aid:([0-9]+)\z') { return Get-PositiveNumber $Matches[1] }
    if (-not $Target.StartsWith('url:', [StringComparison]::Ordinal)) { throw 'Invalid crawl target.' }
    $link = $Target.Substring(4)
    if ((Get-CrawlTarget $link) -cne $Target) { throw 'Invalid crawl target.' }
    $prefix = $base + '/display/'
    $parts = $link.Substring($prefix.Length).Split('/')
    if ($parts.Length -eq 1) {
        $space = Invoke-Confluence ($api + 'space/' + $parts[0] + '?expand=homepage')
        if (-not $space.homepage.id) { throw 'Page link did not resolve.' }
        return Get-PositiveNumber $space.homepage.id
    }

    $query = '&type=page&spaceKey=' + $parts[0] + '&title=' + $parts[1]
    if ($parts.Length -eq 5) {
        $query = '&type=blogpost&spaceKey=' + $parts[0] + '&title=' + $parts[4] +
                 '&postingDay=' + ($parts[1..3] -join '-')
    }
    $ids = @(Get-Results ($api + 'content') $query | ForEach-Object { Get-PositiveNumber $_.id } | Select-Object -Unique)
    if ($ids.Count -ne 1) { throw 'Page link did not resolve uniquely.' }
    $ids[0]
}

function Get-CrawlJournalBoundary($Stream) {
    # The LF terminates a committed record. An interrupted write can leave a partial record.
    $end = $Stream.Length
    $buffer = [byte[]]::new(4096)
    while ($end -gt 0) {
        $size = [int][Math]::Min($buffer.Length, $end)
        $start = $end - $size
        $Stream.Position = $start
        $read = 0
        while ($read -lt $size) {
            $count = $Stream.Read($buffer, $read, $size - $read)
            if (-not $count) { throw 'Crawl state changed while being read.' }
            $read += $count
        }
        for ($i = $size - 1; $i -ge 0; $i--) {
            if ($buffer[$i] -eq 10) { return ($start + $i + 1) }
        }
        $end = $start
    }
    return 0L
}

function Update-CrawlQueue($State, [string]$Done, [string[]]$Jobs) {
    if ($Done) {
        if (-not $State.Pending.ContainsKey($Done)) { throw 'Crawl state completion has no matching job.' }
        $node = $State.Pending[$Done]
        if ($node.List) { $State.Ready.Remove($node) }
        [void]$State.Pending.Remove($Done)
        [void]$State.Completed.Add($Done)
    }
    foreach ($job in $Jobs) {
        if ($job -and -not $State.Pending.ContainsKey($job) -and -not $State.Completed.Contains($job)) {
            $State.Pending.Add($job, $State.Ready.AddLast($job))
        }
    }
}

function Prioritize-CrawlJob($State, [string]$Key) {
    if (-not $Key) { return }
    $node = $State.Pending[$Key]
    if ($node -and $node.List) {
        $State.Ready.Remove($node)
        $State.Ready.AddFirst($node)
    }
}

function Save-CrawlRecord($State, $Record) {
    try {
        $bytes = $State.Encoding.GetBytes((ConvertTo-Json -InputObject $Record -Depth 5 -Compress) + [char]10)
        $State.Journal.Position = $State.Journal.Length
        $State.Journal.Write($bytes, 0, $bytes.Length)
        $State.Journal.Flush($true)
    }
    catch {
        # The checkpoint might already be on disk. Only replay may decide how much CSV to retain.
        $State.StorageFailed = $true
        throw
    }
}

function Open-CrawlState([string]$JournalPath, [string]$CsvPath, [Collections.IDictionary]$Config) {
    $JournalPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($JournalPath)
    $CsvPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CsvPath)
    if ($JournalPath -eq $CsvPath) { throw 'Crawl state and CSV paths must be different.' }
    $delimiter = [char]$Config['Delimiter']
    if ($delimiter -in [char]0, [char]10, [char]13, [char]34) { throw 'Unsupported CSV delimiter.' }
    $encoding = [Text.UTF8Encoding]::new($true, $true)
    $legacyColumns = 'secret', 'rule', 'url', 'responsible_user', 'email'
    $columns = $legacyColumns + 'context'
    $header = '"' + ($columns -join ('"' + $delimiter + '"')) + '"'
    $headerBytes = [byte[]]($encoding.GetPreamble() + $encoding.GetBytes($header + [char]13 + [char]10))

    $settings = [ordered]@{ CsvPath = $CsvPath }
    $keys = [string[]]@($Config.Keys)
    [Array]::Sort($keys, [StringComparer]::Ordinal)
    foreach ($key in $keys) {
        if ($key -ne 'CsvPath') { $settings[$key] = $Config[$key] }
    }
    $signature = ConvertTo-Json -InputObject $settings -Depth 4 -Compress
    $initialRecord = [ordered]@{ Schema = 2; Config = $signature }
    $state = @{
        Encoding = $encoding; Delimiter = $delimiter; Columns = $columns; CommittedCsvLength = [long]$headerBytes.Length
        CsvHeaderLength = [long]$headerBytes.Length; SkippedAttachments = 0L; Unavailable = 0L
        Pending = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        Completed = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        Ready = [Collections.Generic.LinkedList[string]]::new()
        StorageFailed = $false
    }

    try {
        # Keep the journal exclusive. The CSV remains readable while the scan runs.
        $state.Journal = [IO.File]::Open($JournalPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        $boundary = Get-CrawlJournalBoundary $state.Journal
        $state.Journal.Position = 0
        if ($boundary -gt 0) {
            # Validate the file before trimming a torn record.
            $headerReader = [IO.StreamReader]::new($state.Journal, [Text.Encoding]::UTF8, $false, 8192, $true)
            try { $first = ConvertFrom-Json -InputObject $headerReader.ReadLine() -ErrorAction Stop }
            catch { throw 'Crawl state header is invalid. The file was left intact.' }
            finally { $headerReader.Dispose() }
            if ($first.Schema -notin 1, 2 -or $first.Config -cne $signature) {
                throw 'Crawl state belongs to a different configuration. Choose a new state file and CSV.'
            }
            if ($first.Schema -eq 1) {
                $state.Columns = $legacyColumns
                $header = '"' + ($legacyColumns -join ('"' + $delimiter + '"')) + '"'
                $headerBytes = [byte[]]($encoding.GetPreamble() + $encoding.GetBytes($header + [char]13 + [char]10))
                $state.CsvHeaderLength = $state.CommittedCsvLength = [long]$headerBytes.Length
            }
        } elseif ($state.Journal.Length -gt 0) {
            $expected = $encoding.GetBytes((ConvertTo-Json -InputObject $initialRecord -Depth 5 -Compress) + [char]10)
            if ($state.Journal.Length -ge $expected.Length) {
                throw 'Crawl state header is invalid. The file was left intact.'
            }
            for ($offset = 0; $offset -lt $state.Journal.Length; $offset++) {
                if ($state.Journal.ReadByte() -ne $expected[$offset]) {
                    throw 'Crawl state header is invalid. The file was left intact.'
                }
            }
        }
        if ($boundary -lt $state.Journal.Length) {
            $state.Journal.SetLength($boundary)
            $state.Journal.Flush($true)
        }
        if ($boundary -gt 0) {
            $state.Journal.Position = 0
            $reader = [IO.StreamReader]::new($state.Journal, $encoding, $false, 8192, $true)
            try {
                [void]$reader.ReadLine()
                while ($null -ne ($line = $reader.ReadLine())) {
                    $record = ConvertFrom-Json -InputObject $line
                    $offset = 0L
                    if (-not $record -or -not [long]::TryParse([string]$record.CsvLength, [ref]$offset) -or
                        $offset -lt $state.CommittedCsvLength) {
                        throw 'Crawl state contains an invalid CSV checkpoint.'
                    }
                    Update-CrawlQueue $state $record.Done $record.Jobs
                    Prioritize-CrawlJob $state $record.Priority
                    if ($record.RetryLater) {
                        $node = $state.Pending[[string]$record.RetryLater]
                        if (-not $node -or -not $node.List) { throw 'Crawl state retry has no matching job.' }
                        $state.Ready.Remove($node)
                        $state.Ready.AddLast($node)
                    }
                    $state.CommittedCsvLength = $offset
                    $state.SkippedAttachments += [long]$record.SkippedAttachments
                    $state.Unavailable += [long]$record.Unavailable
                }
            }
            finally { $reader.Dispose() }
        }

        $state.Csv = [IO.File]::Open($CsvPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::Read)
        if ($boundary -eq 0) {
            if ($state.Csv.Length) { throw 'A CSV already exists without matching crawl state. Choose a new output file.' }
            # Save the configuration before creating the CSV header so an interrupted setup is recoverable.
            Save-CrawlRecord $state $initialRecord
        }
        if ($state.Csv.Length -lt $state.CommittedCsvLength -and $state.CommittedCsvLength -gt $headerBytes.Length) {
            throw 'CSV is missing committed findings. Restore the matching CSV before resuming.'
        }
        $prefixLength = [Math]::Min($state.Csv.Length, $headerBytes.Length)
        for ($i = 0; $i -lt $prefixLength; $i++) {
            if ($state.Csv.ReadByte() -ne $headerBytes[$i]) { throw 'CSV header does not match crawl state.' }
        }
        if ($prefixLength -lt $headerBytes.Length) {
            $state.Csv.Write($headerBytes, [int]$prefixLength, $headerBytes.Length - [int]$prefixLength)
            $state.Csv.Flush($true)
        }
        Reset-CrawlJobOutput $state
        $state
    }
    catch {
        Close-CrawlState $state
        throw
    }
}

function Close-CrawlState($State) {
    try { if ($State.Csv) { $State.Csv.Dispose() } }
    finally { if ($State.Journal) { $State.Journal.Dispose() } }
}

function Get-NextCrawlJob($State) {
    if ($State.Ready.First) {
        $job = $State.Ready.First.Value
        $State.Ready.RemoveFirst()
        return $job
    }
}

function Select-NewCrawlJobs($State, [string[]]$Jobs) {
    $unique = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($job in $Jobs) {
        if ($job -and -not $State.Pending.ContainsKey($job) -and -not $State.Completed.Contains($job) -and $unique.Add($job)) {
            $job
        }
    }
}

function Add-CrawlJobs($State, [string[]]$Jobs) {
    $new = @(Select-NewCrawlJobs $State $Jobs)
    if ($new.Count) {
        Save-CrawlRecord $State @{ CsvLength = $State.CommittedCsvLength; Jobs = $new }
        Update-CrawlQueue $State '' $new
    }
}

function Defer-CrawlJob($State, [string]$Key, [string[]]$Jobs) {
    Reset-CrawlJobOutput $State
    $new = @(Select-NewCrawlJobs $State $Jobs)
    Save-CrawlRecord $State @{ CsvLength = $State.CommittedCsvLength; RetryLater = $Key; Jobs = $new }
    Update-CrawlQueue $State '' $new
    # Replay puts the failed item after the independent work. Leave it dequeued in this run.
}

function Commit-CrawlJob($State, [string]$Key, [string[]]$NewKeys, [int]$SkippedAttachments, [int]$Unavailable, [string]$Priority, $PageResult) {
    if (-not $State.Pending.ContainsKey($Key)) { throw 'Cannot complete an unknown crawl job.' }
    $new = @(Select-NewCrawlJobs $State $NewKeys)
    try {
        $State.Csv.Flush($true)
        $record = @{
            CsvLength = $State.Csv.Length; Done = $Key; Jobs = $new
            SkippedAttachments = $SkippedAttachments; Unavailable = $Unavailable; Priority = $Priority
        }
        if ($PageResult -and $PageResult.PageUrl) {
            $record.PageUrl = $PageResult.PageUrl
            $record.RevisionUrls = $PageResult.RevisionUrls.ToArray()
        }
        Save-CrawlRecord $State $record
        $State.CommittedCsvLength = $State.Csv.Length
        $State.SkippedAttachments += $SkippedAttachments
        $State.Unavailable += $Unavailable
        Update-CrawlQueue $State $Key $new
        Prioritize-CrawlJob $State $Priority
    }
    catch {
        $State.StorageFailed = $true
        throw
    }
}

function Reset-CrawlJobOutput($State) {
    if ($State.StorageFailed) { throw 'Crawl storage failed. Reopen the crawl to recover.' }
    try {
        if ($State.Csv.Length -gt $State.CommittedCsvLength) {
            $State.Csv.SetLength($State.CommittedCsvLength)
            $State.Csv.Flush($true)
        }
        $State.Csv.Position = $State.CommittedCsvLength
    }
    catch {
        $State.StorageFailed = $true
        throw
    }
}

function Write-CrawlFinding($State, $Row) {
    if ($null -ne $State.Findings) {
        $State.Findings.Add($Row)
        return
    }
    $csvRow = [ordered]@{}
    foreach ($name in $State.Columns) {
        $value = $Row.$name
        if ($value -match '\A(?:[\t\r\n]|\s*[=+\-@\uff1d\uff0b\uff0d\uff20])') { $value = "'" + $value }
        $csvRow[$name] = $value
    }
    try {
        $lines = @([pscustomobject]$csvRow | ConvertTo-Csv -NoTypeInformation -Delimiter $State.Delimiter)
        $bytes = $State.Encoding.GetBytes($lines[1] + [char]13 + [char]10)
        $State.Csv.Write($bytes, 0, $bytes.Length)
        $State.Csv.Flush($true)
    }
    catch {
        $State.StorageFailed = $true
        throw
    }
    $announcement = [ordered]@{
        rule = $Row.rule; url = $Row.url; responsible_user = $Row.responsible_user; email = $Row.email
    }
    Write-Host ('FINDING ' + (ConvertTo-Json -InputObject $announcement -Depth 3 -Compress)) -ForegroundColor Red
}

function Import-CrawlSeeds($State, [string]$SeedPath, $SeedUpdate) {
    $file = [IO.FileInfo]::new($SeedPath)
    if (-not $file.Exists) { throw 'The seed file is missing.' }
    $stamp = "$($file.LastWriteTimeUtc.Ticks):$($file.Length)"
    if ($stamp -ceq $SeedUpdate.Stamp) { return }
    $seedUpdate.Invalid = 0
        $lineNumber = 0L
        $accepted = 0L
        $seedBatch = [Collections.Generic.List[string]]::new()
        foreach ($line in [IO.File]::ReadLines($seedPath, [Text.Encoding]::UTF8)) {
            $lineNumber++
            $line = $line.Trim()
            if (-not $line -or $line.StartsWith('#')) { continue }
            $seed = Get-CrawlTarget $line
            if ($seed) {
                $accepted++
                $seedBatch.Add($seed)
                if ($seedBatch.Count -ge 250) {
                    Add-CrawlJobs $state $seedBatch.ToArray()
                    $seedBatch.Clear()
                }
            } else {
                $seedUpdate.Invalid++
                [Console]::Error.WriteLine("Skipped seed line $lineNumber (expected a recognized Confluence page URL or search URL on the configured hostname and port).")
            }
        }
        Add-CrawlJobs $state $seedBatch.ToArray()
    $SeedUpdate.Stamp = $stamp
    $SeedUpdate.Accepted = $accepted
    [Console]::Error.WriteLine("SEEDS: loaded $accepted usable entries.")
}

function Invoke-CrawlJob([string]$JobKey, $State, $Discovered, $JobResult) {
    if ($JobKey.StartsWith('search:', [StringComparison]::Ordinal)) {
        $detail.Context['crawl.phase'] = 'search'
        $term = [uri]::UnescapeDataString($JobKey.Substring(7))
        $escaped = $term.Replace('\', '\\').Replace('"', '\"')
        $cql = 'type in (page, blogpost) AND text ~ "' + $escaped + '"'
        [Console]::Error.WriteLine('CRAWL: looking up Confluence search results')
        Get-Results ($api + 'content/search') ('&cql=' + [uri]::EscapeDataString($cql)) | ForEach-Object {
            [void]$Discovered.Add('id:' + (Get-PositiveNumber $_.id))
        }
        return
    }

    if ($JobKey.StartsWith('list:', [StringComparison]::Ordinal)) {
        $detail.Context['crawl.phase'] = 'listing'
        $endpoint = [uri]($api + 'content')
        $listUri = [uri]$JobKey.Substring(5)
        $batch = Get-ResultsPage $listUri $endpoint.AbsolutePath
        foreach ($content in $batch.Items) {
            [void]$Discovered.Add('id:' + (Get-PositiveNumber $content.id))
        }
        if ($batch.Next) {
            $nextJob = 'list:' + $batch.Next.AbsoluteUri
            if ($nextJob -ceq $JobKey -or $State.Completed.Contains($nextJob)) { throw 'Pagination repeated.' }
            [void]$Discovered.Add($nextJob)
        }
        return
    }

    if ($JobKey.StartsWith('url:', [StringComparison]::Ordinal)) {
        $detail.Context['crawl.phase'] = 'resolve'
        [Console]::Error.WriteLine("CRAWL: resolving a page link")
        try {
            $JobResult.Priority = 'id:' + (Resolve-CrawlTarget $JobKey)
            [void]$Discovered.Add($JobResult.Priority)
        }
        catch {
            if ($_.Exception.Message -notin 'HTTP 403', 'HTTP 404',
                'Page link did not resolve.', 'Page link did not resolve uniquely.') { throw }
            $stats.Unavailable++
            Write-ScanError 'Skipped a page link' $_
        }
        return
    }

    $pageId = Resolve-CrawlTarget $JobKey
    $JobResult.Label = "Content $pageId"
    $detail.Context['confluence.page.id'] = $pageId
    $detail.Context['crawl.phase'] = 'current'
    [Console]::Error.WriteLine("CRAWL: loading page $pageId")
    try {
        $current = Invoke-Confluence ($api + ('content/{0}?status=current&expand=body.storage,version,space' -f $pageId))
    }
    catch {
        if ($_.Exception.Message -notin 'HTTP 403', 'HTTP 404') { throw }
        $stats.Unavailable++
        Write-ScanError "Skipped content $pageId" $_
        return
    }
    if ((Get-PositiveNumber $current.id) -ne $pageId) { throw 'API returned a different content ID.' }
    if ($current.type -and $current.type -notin 'page', 'blogpost') { return }
    if ($SpaceKey) {
        if (-not $current.space.key) { throw 'Current page space was not returned.' }
        if ($current.space.key -ine $SpaceKey) { return }
    }
    $startingErrors = $stats.Errors
    Get-PageFindings $current $pageId $Discovered $JobResult | ForEach-Object {
        Write-CrawlFinding $State $_
        $JobResult.Rows++
    }
    if ($stats.Errors -eq $startingErrors -and -not $pacing.Halted) {
        $detail.Context['crawl.phase'] = 'attachments'
        [void]$detail.Context.Remove('confluence.revision')
        [Console]::Error.WriteLine("ATTACHMENTS: checking certificate and key files on page $pageId")
        Get-AttachmentFindings $pageId | ForEach-Object {
            Write-CrawlFinding $State $_
            $JobResult.Rows++
        }
    }
    $JobResult.Scanned = $true
}

function New-CrawlWorkerPool {
    $session = [Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $tokens = $null
    $parseErrors = $null
    $root = [Management.Automation.Language.Parser]::ParseFile($MyInvocation.PSCommandPath, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { throw 'Could not load crawl worker functions.' }
    foreach ($definition in $root.EndBlock.Statements) {
        if ($definition -is [Management.Automation.Language.FunctionDefinitionAst]) {
            $body = $definition.Body.Extent.Text
            $code = $body.Substring(1, $body.Length - 2)
            if ($definition.Parameters.Count) {
                $parameters = ($definition.Parameters | ForEach-Object { $_.Extent.Text }) -join ','
                $code = "param($parameters)`n$code"
            }
            $session.Commands.Add([Management.Automation.Runspaces.SessionStateFunctionEntry]::new(
                $definition.Name, $code))
        }
    }
    foreach ($name in 'base', 'api', 'origin', 'headers', 'SpaceKey', 'RedactSecrets', 'MaxAttachmentBytes',
        'RequestIntervalMs', 'RequestJitterMs', 'pacing', 'requestGate', 'historyRoute', 'users',
        'activeUsers', 'lookupState', 'rules', 'providers', 'armoredMaterial', 'ssh2ArmoredPublic',
        'sshPublic', 'encodedTls', 'jwkObject', 'credentialCellLabel', 'usernameCellLabel',
        'pairedLogin', 'assignment', 'connectionValue', 'placeholder', 'markup') {
        $session.Variables.Add([Management.Automation.Runspaces.SessionStateVariableEntry]::new(
            $name, (Get-Variable -Name $name -ValueOnly), ''))
    }
    $pool = [RunspaceFactory]::CreateRunspacePool(1, $ParallelRequests, $session, $Host)
    try { $pool.Open(); $pool }
    catch { $pool.Dispose(); throw }
}

function Invoke-ParallelPage([string]$JobKey, [bool]$LogEvents) {
    $ErrorActionPreference = 'Stop'
    $stats = @{ Errors = 0; Revisions = 0; Attachments = 0; SkippedAttachments = 0; Unavailable = 0 }
    $seenAttachments = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $events = [Collections.Generic.List[object]]::new()
    $detail = @{ Writer = $LogEvents; Context = @{'crawl.job.kind' = 'id'} }
    if ($LogEvents) {
        $detail.Events = $events
        $detail.Context['confluence.page.id'] = [long]$JobKey.Substring(3)
        Write-CrawlEvent 'confluence.target.started' 'DEBUG' 'Started queued work.'
    }
    $result = @{
        Job = @{ Label = 'Crawl work item'; Rows = 0L; Scanned = $false; RevisionUrls = [Collections.Generic.List[string]]::new() }
        Discovered = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        Findings = [Collections.Generic.List[object]]::new()
        Stats = $stats
        Events = $events
    }
    try { Invoke-CrawlJob $JobKey $result $result.Discovered $result.Job }
    catch { $stats.Errors++; Write-ScanError $result.Job.Label $_ }
    $result
}

function Start-ParallelPage($Pool, [string]$Key, [bool]$LogEvents) {
    $worker = [PowerShell]::Create()
    try {
        $worker.RunspacePool = $Pool
        [void]$worker.AddCommand('Invoke-ParallelPage').AddArgument($Key).AddArgument($LogEvents)
        @{ Key = $Key; Worker = $worker; Timer = [Diagnostics.Stopwatch]::StartNew(); Handle = $worker.BeginInvoke() }
    }
    catch { $worker.Dispose(); throw }
}

if ($SelfTest) {
    $contextFixture = 'Demo configuration: Password: synthetic-only'
    $contextMatch = @(Get-SecretMatches $contextFixture | Where-Object { $_.Rule -eq 'credential_assignment' })
    $expectedContext = if (-not $RedactSecrets) { $contextFixture }
    if ($contextMatch.Count -ne 1 -or $contextMatch[0].Context -cne $expectedContext) {
        throw 'Self-test failed: contextual finding.'
    }

    $detail.Writer = [IO.StringWriter]::new()
    $detail.RunId = 'self-test'
    try {
        Write-CrawlEvent 'confluence.request.retry' 'WARN' 'Synthetic retry.' @{ 'http.response.status_code' = 429 }
        $event = ConvertFrom-Json -InputObject $detail.Writer.ToString()
        if ($event.eventName -cne 'confluence.request.retry' -or $event.severityNumber -ne 13 -or
            $event.attributes.'crawl.run_id' -cne 'self-test' -or $event.attributes.'http.response.status_code' -ne 429) {
            throw 'Self-test failed: detailed log schema.'
        }
    }
    finally { Close-DetailedLog }
    $basicFixture = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('test-user:synthetic:only'))
    $noPasswordFixture = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('test-user:'))
    $authCases = @(
        @("Authorization: Basic $basicFixture", 'http_basic_auth', $basicFixture),
        @("Proxy-Authorization: Basic $basicFixture", 'http_basic_auth', $basicFixture),
        @('curl -u "test-user:synthetic: only" https://example.test', 'curl_user_password', 'synthetic: only'),
        @("curl --user='test-user:synthetic-only' https://example.test", 'curl_user_password', 'synthetic-only'),
        @("curl -u'test-user:synthetic-only' https://example.test", 'curl_user_password', 'synthetic-only'),
        @("machine example.test$([char]10)login test-user$([char]10)password synthetic-only", 'netrc_password', 'synthetic-only'),
        @('default login test-user password "synthetic only"', 'netrc_password', 'synthetic only'),
        @("Authorization: Basic $noPasswordFixture", '', ''),
        @('Authorization: Basic invalidbase64', '', ''),
        @('curl -u "test-user:$PASSWORD" https://example.test', '', ''),
        @('curl -u test-user https://example.test', '', ''),
        @('curl -H "x-debug: -u test-user:demo" https://example.test', '', ''),
        @('curl https://example.test; echo -u test-user:synthetic-only', '', ''),
        @('curl -u; echo -u test-user:synthetic-only', '', ''),
        @('machine example.test login test-user password redacted', '', ''),
        @('login test-user password synthetic-only', '', '')
    )
    foreach ($case in $authCases) {
        $found = @(Get-StructuredAuthSecrets $case[0])
        if (($case[1] -and ($found.Count -ne 1 -or $found[0].Rule -cne $case[1] -or $found[0].Secret -cne $case[2])) -or
            (-not $case[1] -and $found.Count)) {
            throw 'Self-test failed: structured authentication detection.'
        }
    }
    $assignmentCases = @(
        @('Password: sample-password', 'sample-password'),
        @('Passwort: Beispielwert', 'Beispielwert'),
        @('Kennwort lautet "Beispiel mit Leerzeichen"', 'Beispiel mit Leerzeichen'),
        @('Password is "sample with spaces"', 'sample with spaces'),
        @('Passwort ist erforderlich', ''),
        @('API key: sample-key', 'sample-key'),
        @(('API Schl' + [char]0x00FC + 'ssel: sample-key'), 'sample-key'),
        @(('API' + [char]0x2011 + 'Schl' + [char]0x00FC + 'ssel: sample-key'), 'sample-key'),
        @('Driver={PostgreSQL};UID=fixture;PWD={two words; and a }} brace};SSLmode=require', 'two words; and a } brace'),
        @('Server=localhost;User ID=fixture;Password=1234;Encrypt=True', '1234'),
        @('{"password" : "synthetic\"quote"}', 'synthetic"quote'),
        @('SPRING_DATASOURCE_PASSWORD=synthetic-value', 'synthetic-value'),
        @('Password: sample;literal', 'sample;literal'),
        @('Passwort: auf Anfrage', ''),
        @("Password:$([char]10)see vault.", ''),
        @('Passwort: "auf Anfrage"', 'auf Anfrage')
    )
    foreach ($case in $assignmentCases) {
        $found = @(Get-SecretMatches $case[0] | Where-Object { $_.Rule -eq 'credential_assignment' })
        if (($case[1] -and ($found.Count -ne 1 -or $found[0].Secret -cne $case[1])) -or
            (-not $case[1] -and $found.Count)) {
            throw 'Self-test failed: extracting a literal credential assignment.'
        }
    }
    $apiColumn = '<table><tr><th>System</th><th><p>API-Schl' + [char]0x00FC +
        'ssel</p></th></tr><tr><td>Example</td><td><p>synthetic-key</p></td></tr></table>'
    $tableFindings = @(Get-TableSecrets $apiColumn)
    if ($tableFindings.Count -ne 1 -or $tableFindings[0].Secret -cne 'synthetic-key') {
        throw 'Self-test failed: German API key table column.'
    }
    $german = 'API-Schl' + [char]0x00FC + 'ssel: synthetic-test-value'
    $certificate = "-----BEGIN CERTIFICATE-----$([char]10)Zml4dHVyZQ==$([char]10)-----END CERTIFICATE-----"
    $fixture = @(
        Get-SecretMatches $german
        Get-SecretMatches $certificate
    )
    $csvRows = @($fixture | ConvertTo-Csv -NoTypeInformation | ConvertFrom-Csv)
    if ($csvRows.Count -ne 2 -or $csvRows[0].Secret -cne 'synthetic-test-value' -or
        $csvRows[1].Rule -cne 'x509_certificate' -or $csvRows[1].Secret -cne $certificate) {
        throw 'Self-test failed: detection or CSV round trip.'
    }
    $legacyHeaders = [Net.WebHeaderCollection]::new()
    $legacyHeaders['Retry-After'] = '3'
    if ((Get-RetryDelay @{ Headers = $legacyHeaders }) -ne 3) {
        throw 'Self-test failed: Windows HTTP retry header.'
    }
    $testDir = Join-Path ([IO.Path]::GetTempPath()) ('cf-crawl-' + [guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($testDir)
    $offline = $null
    try {
        $journal = Join-Path $testDir 'state.jsonl'
        $report = Join-Path $testDir 'findings.csv'
        $config = @{ Delimiter = ',' }
        $offline = Open-CrawlState $journal $report $config
        Add-CrawlJobs $offline @('id:1', 'id:1')
        $job = Get-NextCrawlJob $offline
        if ($job -cne 'id:1') { throw 'Self-test failed: seed queue.' }
        Commit-CrawlJob $offline $job @('id:2') 0 0
        $offline.Csv.WriteByte(65)
        Close-CrawlState $offline
        $offline = $null
        [IO.File]::AppendAllText($journal, '{"torn":')
        $offline = Open-CrawlState $journal $report $config
        if (-not $offline.Completed.Contains('id:1') -or (Get-NextCrawlJob $offline) -cne 'id:2' -or
            $offline.Csv.Length -ne $offline.CsvHeaderLength) {
            throw 'Self-test failed: durable resume or CSV rollback.'
        }
    }
    finally {
        if ($offline) { Close-CrawlState $offline }
        [IO.Directory]::Delete($testDir, $true)
    }
    Write-Output "Self-test passed on PowerShell $($PSVersionTable.PSVersion)."
    exit 0
}

if (-not $Site) {
    if (-not $ConfluenceHost -or $ConfluenceHost -eq 'https://confluence.example.internal') {
        throw 'Set $ConfluenceHost at the top of this script or pass -Site.'
    }
    $Site = if ($ConfluenceHost -match '^[a-zA-Z][a-zA-Z0-9+.-]*://') { [uri]$ConfluenceHost } else { [uri]("https://" + $ConfluenceHost) }
}
if (-not $OutputPath) {
    $filename = if ($PageUrl) { 'findings-page-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + '.csv' }
                else { 'findings.csv' }
    $OutputPath = Join-Path $PSScriptRoot $filename
}
if (-not $Site.IsAbsoluteUri -or
    ($Site.Scheme -ne 'https' -and -not ($Site.Scheme -eq 'http' -and $Site.IsLoopback)) -or
    $Site.UserInfo -or $Site.Query -or $Site.Fragment) {
    throw 'Use an HTTPS Confluence base URL. HTTP is accepted only for loopback testing.'
}
$base = $Site.AbsoluteUri.TrimEnd('/')
$api = "$base/rest/api/"
$origin = $Site.GetLeftPart([UriPartial]::Authority)
$token = $ConfluenceToken
if (-not $token) { $token = $env:CONFLUENCE_API_TOKEN }
if (-not $token) {
    $secure = Read-Host 'Confluence personal access token' -AsSecureString
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
}
if (-not $token) { throw 'Confluence personal access token is empty.' }
$headers = @{ Authorization = "Bearer $token"; Accept = 'application/json' }
Remove-Variable token

if ($PageUrl) {
    if ($SeedFile -or $StatePath) { throw '-PageUrl uses a fresh report and cannot be combined with -SeedFile or -StatePath.' }
    $StatePath = $OutputPath + '.state.jsonl'
    if ((Test-Path -LiteralPath $OutputPath) -or (Test-Path -LiteralPath $StatePath)) {
        throw 'Single-page scan requires a new output file. Omit -OutputPath to generate a fresh name.'
    }
} elseif (-not $SeedFile) {
    $SeedFile = $SeedUrlsFile
}
if (-not $StatePath) { $StatePath = $OutputPath + '.state.jsonl' }
$stats = @{ Errors = 0; Revisions = 0; Attachments = 0; SkippedAttachments = 0; Unavailable = 0 }
$seenAttachments = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$state = $null
$rowsWritten = 0L
$pagesScanned = 0L
$seedUpdate = @{ Stamp = $null; Accepted = 0; Invalid = 0 }
$pool = $null
$workers = [Collections.Generic.List[object]]::new()
if ($ParallelRequests -gt 1 -and -not $PageUrl) {
    $pacing = [hashtable]::Synchronized($pacing)
    $requestGate = @{ Clock = [Diagnostics.Stopwatch]::StartNew(); Next = 0L; Backoff = 0L }
}
Start-DetailedLog
$exitCode = 2
try {
    if ($detail.Writer) {
        $mode = if ($PageUrl) { 'single_page' } elseif ($SeedFile) { 'seeded' } else { 'all_content' }
        Write-CrawlEvent 'confluence.run.started' 'INFO' 'Scan started.' @{
            'crawl.mode' = $mode
            'crawl.request.interval_ms' = $RequestIntervalMs
            'crawl.request.parallel_limit' = $ParallelRequests
            'crawl.request.jitter_ms' = $RequestJitterMs
            'crawl.attachment.limit_bytes' = $MaxAttachmentBytes
            'crawl.redact_secrets' = [bool]$RedactSecrets
        }
    }
    try {
        $me = Invoke-Confluence ($api + 'user/current')
        if ($me.type -eq 'anonymous' -or -not ($me.username -or $me.userKey)) {
            [Console]::Error.WriteLine('Confluence did not return an authenticated user.')
            Write-CrawlEvent 'confluence.auth.failed' 'ERROR' 'Confluence did not return an authenticated user.'
            exit 2
        }
    }
    catch { Write-ScanError 'Confluence sign-in failed' $_; exit 2 }

    $account = if ($me.username) { $me.username } else { $me.userKey }
    [Console]::Error.WriteLine('Scanning as ' + (ConvertTo-Json -InputObject $account -Compress))
    try {
        if ($SeedFile) {
            $seedPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SeedFile)
            $journalFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($StatePath)
            $csvFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
            if ($seedPath -eq $journalFile -or $seedPath -eq $csvFile) {
                throw 'The seed file must be separate from the crawl state and CSV.'
            }
        }
        $identity = if ($me.userKey) { $me.userKey } else { $me.username }
        $state = Open-CrawlState $StatePath $OutputPath ([ordered]@{
            Site = $base
            Account = $identity
            SpaceKey = $SpaceKey
            Delimiter = [string]$Delimiter
            RedactSecrets = [bool]$RedactSecrets
            MaxAttachmentBytes = $MaxAttachmentBytes
        })
        Write-CrawlStateOpened $state
        if ($PageUrl) {
            $target = Get-CrawlTarget $PageUrl
            if (-not $target -or $target.StartsWith('search:')) { throw 'Single-page scan requires a recognized Confluence page URL.' }
            $pageId = Resolve-CrawlTarget $target
            Add-CrawlJobs $state @("id:$pageId")
            [Console]::Error.WriteLine("Single-page scan: content $pageId. CSV: $OutputPath")
        } elseif ($SeedFile) {
            Import-CrawlSeeds $state $seedPath $seedUpdate
            Write-CrawlEvent 'confluence.seeds.loaded' 'INFO' 'Seed list processed.' @{
                'crawl.seed.accepted_count' = $seedUpdate.Accepted
                'crawl.seed.rejected_count' = $seedUpdate.Invalid
            }
            if (-not $seedUpdate.Accepted -and -not ($state.Pending.Count + $state.Completed.Count)) {
                throw 'The seed file contains no usable Confluence page or search URLs.'
            }
        } elseif (-not ($state.Pending.Count + $state.Completed.Count)) {
            $jobs = @(
                foreach ($kind in 'page', 'blogpost') {
                    $query = "?limit=25&type=$kind&status=current"
                    if ($SpaceKey) { $query += '&spaceKey=' + [uri]::EscapeDataString($SpaceKey) }
                    'list:' + $api + 'content' + $query
                }
            )
            Add-CrawlJobs $state $jobs
        }
        [Console]::Error.WriteLine("Crawl state: $($state.Completed.Count) completed work items, $($state.Pending.Count) pending.")
        while (-not $pacing.Halted -or $workers.Count) {
            $finished = $null
            if ($requestGate) {
                while ($workers.Count -lt $ParallelRequests -and $state.Ready.First -and
                    $state.Ready.First.Value.StartsWith('id:', [StringComparison]::Ordinal)) {
                    if ($pacing.Halted) { break }
                    if (-not $pool) { $pool = New-CrawlWorkerPool }
                    $key = Get-NextCrawlJob $state
                    $workers.Add((Start-ParallelPage $pool $key ([bool]$detail.Writer)))
                }
                if ($workers.Count) {
                    foreach ($worker in $workers) {
                        if ($worker.Handle.IsCompleted) { $finished = $worker; break }
                    }
                    if (-not $finished) { Start-Sleep -Milliseconds 25; continue }
                }
            }
            $jobKey = if ($finished) { $finished.Key } elseif (-not $pacing.Halted) { Get-NextCrawlJob $state }
            if (-not $jobKey) { break }
            $detail.Context = @{}
            if ($detail.Writer) {
                if ($jobKey -match '^(id|url|list|search):') { $detail.Context['crawl.job.kind'] = $Matches[1] }
                if ($jobKey -match '^id:([0-9]+)$') { $detail.Context['confluence.page.id'] = [long]$Matches[1] }
                $jobTimer = if ($finished) { $finished.Timer } else { [Diagnostics.Stopwatch]::StartNew() }
                if (-not $finished) { Write-CrawlEvent 'confluence.target.started' 'DEBUG' 'Started queued work.' }
            }
            $discovered = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            $jobResult = @{ Label = 'Crawl work item'; Rows = 0L; Scanned = $false; RevisionUrls = [Collections.Generic.List[string]]::new() }
            $startingErrors = $stats.Errors
            $startingSkipped = $stats.SkippedAttachments
            $startingUnavailable = $stats.Unavailable
            $startingAttachments = $stats.Attachments
            try {
                if ($finished) {
                    try {
                        $result = $finished.Worker.EndInvoke($finished.Handle)
                        if ($result.Count -ne 1 -or -not $result[0].Job) { throw 'Unexpected worker result.' }
                        $result = $result[0]
                    }
                    finally {
                        $finished.Worker.Dispose()
                        [void]$workers.Remove($finished)
                    }
                    $jobResult = $result.Job
                    $discovered = $result.Discovered
                    foreach ($counter in $result.Stats.Keys) { $stats[$counter] += $result.Stats[$counter] }
                    foreach ($event in $result.Events) {
                        Write-CrawlEvent $event.Name $event.Severity $event.Body $event.Fields $event.Timestamp
                    }
                    if (-not $result.Stats.Errors -and -not $pacing.Halted) {
                        foreach ($row in $result.Findings) { Write-CrawlFinding $state $row }
                    }
                } else {
                    Invoke-CrawlJob $jobKey $state $discovered $jobResult
                }
            }
            catch {
                if ($state.StorageFailed) { throw }
                $stats.Errors++
                Write-ScanError $jobResult.Label $_
            }
            if ($PageUrl) { $discovered.Clear() }
            if ($stats.Errors -gt $startingErrors -or $pacing.Halted) {
                Defer-CrawlJob $state $jobKey @($discovered)
                [Console]::Error.WriteLine("$($jobResult.Label) remains pending for the next run.")
                if ($detail.Writer) {
                    Write-CrawlEvent 'confluence.target.deferred' 'WARN' 'Target remains pending for retry.' @{
                        'crawl.disposition' = 'pending_retry'
                        'crawl.duration_ms' = $jobTimer.ElapsedMilliseconds
                        'crawl.pending_count' = $state.Pending.Count
                    }
                }
            } else {
                Commit-CrawlJob $state $jobKey @($discovered) ($stats.SkippedAttachments - $startingSkipped) ($stats.Unavailable - $startingUnavailable) $jobResult.Priority $jobResult
                $rowsWritten += $jobResult.Rows
                if ($jobResult.Scanned) {
                    $pagesScanned++
                    if ($detail.Writer) {
                        $detail.Context['crawl.phase'] = 'checkpoint'
                        $detail.Context['confluence.revision'] = $jobResult.Version
                        Write-CrawlEvent 'confluence.page.committed' 'INFO' 'Page findings and checkpoint committed.' @{
                            'crawl.duration_ms' = $jobTimer.ElapsedMilliseconds
                            'crawl.revision_count' = $jobResult.RevisionUrls.Count
                            'crawl.attachment_count' = $stats.Attachments - $startingAttachments
                            'crawl.skipped_attachment_count' = $stats.SkippedAttachments - $startingSkipped
                            'crawl.finding_count' = $jobResult.Rows
                            'crawl.discovered_count' = $discovered.Count
                            'crawl.pending_count' = $state.Pending.Count
                        }
                    }
                } elseif ($detail.Writer) {
                    $skipped = $stats.Unavailable -gt $startingUnavailable
                    $outcome = if ($skipped) { 'unavailable' } else { 'completed' }
                    Write-CrawlEvent 'confluence.target.closed' 'DEBUG' 'Queued work closed.' @{
                        'crawl.disposition' = $outcome
                        'crawl.duration_ms' = $jobTimer.ElapsedMilliseconds
                        'crawl.discovered_count' = $discovered.Count
                        'crawl.pending_count' = $state.Pending.Count
                    }
                }
            }
        }
        $remaining = $state.Pending.Count
        $skippedAttachments = $state.SkippedAttachments
        $unavailable = $state.Unavailable
        $hasFindings = $state.CommittedCsvLength -gt $state.CsvHeaderLength
    }
    catch {
        # Give an actionable local error without printing API responses, credentials or seed URLs.
        $message = $_.Exception.Message
        if ($message -match '^(Crawl state |CSV |A CSV already|Unsupported CSV delimiter|The seed file |Cannot complete|Single-page scan)') {
            [Console]::Error.WriteLine($message)
        } else {
            [Console]::Error.WriteLine('Could not read the seed file or write the crawl state/CSV. Check paths, permissions, free disk space, and whether a second crawl is running.')
        }
        if ($detail.Writer) {
            Write-CrawlEvent 'confluence.run.failed' 'ERROR' 'The scan could not proceed.' @{
                'error.type' = $_.Exception.GetType().FullName
            }
        }
        exit 2
    }
    finally {
        foreach ($worker in $workers) {
            try { $worker.Worker.Stop() }
            finally { $worker.Worker.Dispose() }
        }
        if ($pool) { $pool.Dispose() }
        if ($state) { Close-CrawlState $state }
    }
    [Console]::Error.WriteLine("This run committed $pagesScanned pages/posts and $rowsWritten findings. Checked $($stats.Revisions) revisions and $($stats.Attachments) certificate/key attachments.")
    [Console]::Error.WriteLine("Pending work items: $remaining. Unreadable or missing targets: $unavailable. Errors this run: $($stats.Errors).")
    if ($skippedAttachments) {
        [Console]::Error.WriteLine("Skipped $skippedAttachments certificate/key attachments because of size, access, or download restrictions.")
    }
    if ($PageUrl -and -not $pagesScanned) {
        [Console]::Error.WriteLine('Single-page scan did not complete. Check the target and the messages above.')
        exit 2
    }
    if ($remaining -or $pacing.Halted -or $stats.Errors -or $skippedAttachments -or $seedUpdate.Invalid) { exit 2 }
    $exitCode = if ($hasFindings) { 1 } else { 0 }
    exit $exitCode
}
finally {
    if ($detail.Writer) {
        $detail.Context = @{}
        $level = if ($exitCode -eq 2) { 'WARN' } else { 'INFO' }
        Write-CrawlEvent 'confluence.run.finished' $level 'Scan ended.' @{
            'crawl.exit_code' = $exitCode
            'crawl.duration_ms' = $detail.Timer.ElapsedMilliseconds
            'crawl.page_count' = $pagesScanned
            'crawl.finding_count' = $rowsWritten
            'crawl.revision_count' = $stats.Revisions
            'crawl.attachment_count' = $stats.Attachments
            'crawl.error_count' = $stats.Errors
            'crawl.pending_count' = if ($state) { $state.Pending.Count } else { 0 }
            'crawl.unavailable_count' = if ($state) { $state.Unavailable } else { 0 }
            'crawl.skipped_attachment_count' = if ($state) { $state.SkippedAttachments } else { 0 }
        }
        Close-DetailedLog
    }
}

<#
MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
#>
