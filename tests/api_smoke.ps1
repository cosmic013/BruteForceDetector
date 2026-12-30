# api_smoke.ps1 - checks a RUNNING detector.exe through its HTTP API.
# 1. In one PowerShell window:   .\run.bat
# 2. In a second window:         powershell -ExecutionPolicy Bypass -File tests\api_smoke.ps1
#    (add  -Port 8081  if detector.exe printed a different port)
# Works with Windows PowerShell 5.1 and PowerShell 7. Changes nothing on the PC
# except one test account "smoke_NNNN" in data\users.db (real login flow at the end).
# Start the server with  .\run.bat --dev  to also test blocking with a simulated IP;
# without --dev the test blocks 127.0.0.1 for a moment and then unblocks it.
param([int]$Port = 8080)

$base = "http://localhost:$Port"
$passed = 0; $failed = 0
function Check($name, $condition) {
    if ($condition) { Write-Host "  PASS  $name" -ForegroundColor Green; $script:passed++ }
    else            { Write-Host "  FAIL  $name" -ForegroundColor Red;   $script:failed++ }
}
function Post($path, $form) {
    # Invoke-RestMethod sends a hashtable as form data (a=1&b=2), like the dashboard.
    try { return Invoke-RestMethod -Method Post -Uri "$base$path" -Body $form }
    catch { return $null }
}
function State { return Invoke-RestMethod -Uri "$base/api/state" }

try { $s = State } catch {
    Write-Host "Cannot reach $base. Start detector.exe first (.\run.bat)." -ForegroundColor Red
    exit 1
}
Check "GET /api/state answers" ($null -ne $s.mode)

$r = Post "/api/simulate" @{ type = "fast"; attempts = 40; ips = 1; username = "admin"; seed = 3 }
Check "fast attack simulation starts" ($r.ok -eq $true)
$null = Post "/api/speed" @{ speed = 60 }
Start-Sleep -Seconds 4
$s = State
Check "events are being processed" ($s.progress.processed -gt 0)
$fast = $s.categories | Where-Object { $_.name -eq "Fast brute-force" }
Check "attacker classified as fast brute-force" ($fast.ips -ge 1)
Check "at least one ban was started" ($s.counters.total_bans -ge 1)

if ($s.blocked.Count -gt 0) {
    $ip = $s.blocked[0].ip
    $r = Post "/api/unblock" @{ ip = $ip }
    Check "manual unblock of $ip" ($r.ok -eq $true)
}

$r = Post "/api/settings" @{ short = 4; score = 55 }
$s = State
Check "settings change is applied" ($s.settings.score_threshold -eq 55)
$r = Post "/api/settings/undo" @{}
$s = State
Check "undo restores the old settings" ($s.settings.score_threshold -eq 60)

$r = Post "/api/simulate" @{ type = "evil" }
Check "invalid request is refused" ($null -eq $r)

$r = Post "/api/load_sample" @{}
Check "sample log loads (2 malformed lines skipped)" ($r.ok -eq $true -and $r.malformed -eq 2)

Write-Host "  ...running a small evaluation (a few seconds)"
$r = Post "/api/evaluate" @{ seeds = 1; events = 20000 }
Check "evaluation returns real results" ($r.ok -eq $true -and $r.evaluation.types.Count -eq 5)
Check "lookalike accuracy is measured" ($r.evaluation.lookalike.techniques.Count -eq 5)

$page = Invoke-WebRequest -Uri "$base/" -UseBasicParsing
Check "dashboard page is served" ($page.StatusCode -eq 200 -and $page.Content -match "AuthShield")

# ---------------- real authentication ----------------
# Auth requests need the header X-Requested-With: AuthShield. 4xx answers throw in PowerShell,
# so the status and the JSON body are taken from the exception.
function AuthPost($path, $form, $session) {
    $headers = @{ "X-Requested-With" = "AuthShield" }
    try {
        $resp = Invoke-WebRequest -Method Post -Uri "$base$path" -Body $form -Headers $headers -WebSession $session -UseBasicParsing
        return @{ Status = [int]$resp.StatusCode; Body = ($resp.Content | ConvertFrom-Json) }
    } catch {
        $r = $_.Exception.Response
        if ($null -eq $r) { return @{ Status = 0; Body = $null } }
        $body = $null
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { try { $body = $_.ErrorDetails.Message | ConvertFrom-Json } catch { } }
        return @{ Status = [int]$r.StatusCode; Body = $body }
    }
}
function Me($session) { return Invoke-RestMethod -Uri "$base/api/auth/me" -WebSession $session }

$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$dev = (State).dev_mode
$user = "smoke_" + (Get-Random -Minimum 1000 -Maximum 9999)
$pass = "Smoke-pass-123"
$attackerIp = if ($dev) { "203.0.113.77" } else { "127.0.0.1" }
Write-Host "  ...real login flow as $user (dev mode: $dev, attacker IP $attackerIp)"

$r = AuthPost "/api/auth/register" @{ username = $user; password = $pass } $session
Check "register a new account (201)" ($r.Status -eq 201)
$r = AuthPost "/api/auth/register" @{ username = $user; password = $pass } $session
Check "duplicate registration refused (409)" ($r.Status -eq 409)
$r = AuthPost "/api/auth/register" @{ username = "rnicrosoft"; password = $pass } $session
Check "lookalike registration refused (409)" ($r.Status -eq 409 -and $r.Body.code -eq "lookalike")
$r = AuthPost "/api/auth/login" @{ username = $user; password = $pass } $session
Check "correct password signs in (200)" ($r.Status -eq 200)
Check "session cookie works (/api/auth/me)" ((Me $session).authenticated -eq $true)
$noHeader = $null
try { Invoke-WebRequest -Method Post -Uri "$base/api/auth/login" -Body @{ username = $user; password = $pass } -UseBasicParsing | Out-Null }
catch { $noHeader = [int]$_.Exception.Response.StatusCode }
Check "request without X-Requested-With refused (403)" ($noHeader -eq 403)

$wrong = @{ username = $user; password = "wrong-password" }
if ($dev) { $wrong.client_ip = $attackerIp }
$codes = @()
for ($i = 0; $i -lt 12; $i++) {
    $r = AuthPost "/api/auth/login" $wrong $session
    $codes += $r.Status
    if ($r.Status -eq 429) { break }
}
Check "wrong passwords answer 401" ($codes[0] -eq 401)
Check "the IP is blocked after repeated failures (429)" ($codes[-1] -eq 429)
$right = @{ username = $user; password = $pass }
if ($dev) { $right.client_ip = $attackerIp }
$r = AuthPost "/api/auth/login" $right $session
Check "blocked IP refused even with the right password (429)" ($r.Status -eq 429 -and $r.Body.retry_after -gt 0)
$s = State
Check "blocked IP listed on the dashboard" (@($s.blocked | Where-Object { $_.ip -eq $attackerIp }).Count -eq 1)
$r = Post "/api/unblock" @{ ip = $attackerIp }
Check "manual unblock" ($r.ok -eq $true)
$r = AuthPost "/api/auth/login" $right $session
Check "after unblock the login works again (200)" ($r.Status -eq 200)

$look = @{ username = "rnicrosoft"; password = "whatever-123" }
if ($dev) { $look.client_ip = "192.0.2.77" }
$r = AuthPost "/api/auth/login" $look $session
$s = State
Check "lookalike username flagged (rnicrosoft ~ microsoft)" ($r.Status -eq 401 -and @($s.lookalike.recent | Where-Object { $_.name -eq "rnicrosoft" -and $_.target -eq "microsoft" }).Count -eq 1)
Check "no password hash in the dashboard data" (-not ((Invoke-WebRequest -Uri "$base/api/state" -UseBasicParsing).Content -match "argon2id"))
if (-not $dev) { $null = Post "/api/unblock" @{ ip = "127.0.0.1" } }
$r = AuthPost "/api/auth/logout" @{} $session
Check "logout ends the session" ($r.Status -eq 200 -and (Me $session).authenticated -eq $false)

Write-Host ""
Write-Host "$passed passed, $failed failed"
if ($failed -gt 0) { exit 1 }
