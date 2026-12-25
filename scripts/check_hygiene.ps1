# Text format, authorship, and private words. Exits 1 if any of them fails. Works in any PowerShell.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
. (Join-Path $PSScriptRoot 'hygiene.ps1')
Push-Location (Split-Path -Parent $PSScriptRoot)
$failed = $false

function Write-Check([string]$Name, [string[]]$Hits, [string]$Note) {
    Write-Output ('{0,-14} {1}  {2}' -f $Name, $(if ($Hits) { 'FAIL' } else { 'ok  ' }), $Note)
    if ($Hits) { $script:failed = $true; $Hits }
}

$files = @(git -c core.quotepath=off ls-files --cached --others --exclude-standard)
if (-not $files) { throw 'git lists no files' }
Write-Check 'text' @(Find-BadText $files) "$($files.Count) files"

# A pull request is tested on a merge commit that GitHub writes under another name.
if ($env:GITHUB_EVENT_NAME -eq 'pull_request') { Write-Output 'authorship     not checked in a pull request' }
else {
    $author = 'Gabriel-nux <301549380+Gabriel-nux@users.noreply.github.com>'
    $log = (@(git log '--format=%h|%an <%ae>|%cn <%ce>|%B%x00') -join "`n") -split "`0"
    $commits = @($log | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if (-not $commits) { throw 'git lists no commits' }
    Write-Check 'authorship' @(Find-ForeignCommit $commits $author) "$($commits.Count) commits"
}

# Optional private word list, one per line, that must never reach the repository.
if (Test-Path 'hygiene.local.txt') {
    $terms = @(Get-Content 'hygiene.local.txt' | Where-Object { $_.Trim() })
    $names = 'hygiene.imposed.local.txt'
    $imposed = @(if (Test-Path $names) { Get-Content $names -Encoding UTF8 | Where-Object { $_.Trim() } })
    $hits = @(Find-PrivateWord $files $terms $imposed)
    $log = @(git log --all --format='%an %ae %cn %ce %B')
    $hits += @($log | Select-String -SimpleMatch -Pattern $terms | ForEach-Object { "history:$($_.LineNumber)" })
    Write-Check 'private words' $hits "$($imposed.Count) imposed names"
}
else { Write-Output 'private words  no list on this machine' }

Pop-Location
if ($failed) { exit 1 }
exit 0
