# Full local gate. Exits 1 if any check fails; a missing scanner is reported, never hidden.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
$python = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) { $python = 'python' }

# Pillow only runs in tools/, which never calls ImageMath. No fixed release exists yet;
# drop this exception as soon as one does.
$accepted = 'CVE-2026-137940'

$checks = [ordered]@{
    'pytest (50ms)' = @($python, '-m', 'pytest', '-ra', 'tests/test_linearity.py::test_builtin_patterns_stay_linear', 'tests/test_linearity.py::test_strict_patterns_stay_linear', 'tests/test_linearity.py::test_whole_engine_stays_within_its_budget')
    'pytest (cli)'  = @($python, '-m', 'pytest', '-ra', 'tests/test_cli.py', 'tests/test_offline.py', 'tests/test_clipboard.py')
    'pytest (O(n))' = @($python, '-m', 'pytest', '-ra', 'tests/test_linearity.py::test_time_grows_with_size_not_its_square')
    'pytest (bake)' = @($python, '-m', 'pytest', '-ra', 'tests/test_bake.py', 'tests/test_installer.py')
    'pytest (core)' = @($python, '-m', 'pytest', '-ra', 'tests', '--ignore=tests/test_bake.py', '--ignore=tests/test_installer.py', '--ignore=tests/test_cli.py', '--ignore=tests/test_offline.py', '--ignore=tests/test_clipboard.py', '--ignore=tests/test_linearity.py')
    'ruff'          = @($python, '-m', 'ruff', 'check', '.')
    'ruff security' = @($python, '-m', 'ruff', 'check', '--select', 'S', 'src', 'tools', 'installer')
    'bandit'        = @($python, '-m', 'bandit', '-q', '-c', 'pyproject.toml', '-r', 'src', 'tools', 'installer')
    'zizmor'        = @((Join-Path $root '.venv\Scripts\zizmor.exe'), '--offline', '--no-progress', '.github/workflows')
    'pip-audit'     = @((Join-Path $root '.venv\Scripts\pip-audit.exe'), '--skip-editable', '--progress-spinner', 'off', '--ignore-vuln', $accepted)
    'gitleaks'      = @('gitleaks', 'git', '--no-banner', '--redact', '.')
    'gitleaks tree' = @('gitleaks', 'dir', '--no-banner', '--redact', 'src')
    'actionlint'    = @('actionlint')
}
$missing = @()
if (Test-Path (Join-Path $root 'dist\SHA256SUMS.txt')) {
    $checks['pytest (exe)'] = @($python, '-m', 'pytest', '-ra', 'tests/check_artifacts.py')
    $checks['pytest (setup)'] = @($python, '-m', 'pytest', '-ra', 'tests/check_setup.py')
}
else { $missing += 'executables (installer/build_windows.py)' }
& $python -I -c "import sys; from importlib.util import find_spec as find; sys.exit(not (find('build') and find('twine')))"
if ($LASTEXITCODE -eq 0) { $checks['pytest (package)'] = @($python, '-m', 'pytest', '-ra', 'tests/check_package.py') }
else { $missing += 'package (pip install -e ".[release]")' }

function Resolve-Tool([string]$name) {
    $command = Get-Command $name -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    $packages = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages'
    $found = Get-ChildItem $packages -Recurse -Filter "$name.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { return $found.FullName }
}

$failed = @()
$logs = Join-Path ([IO.Path]::GetTempPath()) ('kuro-veil-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $logs | Out-Null
try {
    $running = foreach ($name in $checks.Keys) {
        $command = $checks[$name]
        $program = Resolve-Tool $command[0]
        if (-not $program) { $missing += $name; continue }
        $log = Join-Path $logs ($name -replace '\W', '_')
        $start = @{
            FilePath = $program; WorkingDirectory = $root; NoNewWindow = $true; PassThru = $true
            RedirectStandardOutput = "$log.out"; RedirectStandardError = "$log.err"
        }
        if ($command.Count -gt 1) { $start.ArgumentList = $command[1..($command.Count - 1)] }
        $process = Start-Process @start
        $null = $process.Handle  # keeps ExitCode readable after the process ends
        # Latency is only meaningful without the other suites competing for the CPU.
        if ($name -eq 'pytest (50ms)') { $process.WaitForExit() }
        [pscustomobject]@{ Name = $name; Process = $process; Log = $log }
    }
    foreach ($item in $running) {
        $item.Process.WaitForExit()
        $text = @(Get-Content "$($item.Log).out", "$($item.Log).err")
        $summary = $text | Where-Object { $_ -match 'passed|failed|skipped' } | Select-Object -Last 1
        $ok = $item.Process.ExitCode -eq 0 -and "$summary" -notmatch 'skipped|xfailed|deselected'
        Write-Output ('{0,-14} {1}  {2}' -f $item.Name, $(if ($ok) { 'ok  ' } else { 'FAIL' }), $summary)
        if (-not $ok) { $failed += $item.Name; $text | Select-Object -Last 40 }
    }
}
finally {
    Remove-Item $logs -Recurse -Force -ErrorAction SilentlyContinue
}

$files = @(git ls-files --cached --others --exclude-standard)
$crlf = @($files | Where-Object { $_ -notmatch '\.(gif|ico)$' } | Where-Object { (Test-Path -LiteralPath $_) -and [IO.File]::ReadAllText((Join-Path $root $_)).Contains("`r") })
Write-Output ('{0,-14} {1}  {2} files' -f 'line endings', $(if ($crlf) { 'FAIL' } else { 'ok  ' }), $files.Count)
if ($crlf) { $failed += 'line endings'; $crlf }

# Optional private word list, one per line, that must never reach the repository.
. (Join-Path $PSScriptRoot 'hygiene.ps1')
$words = Join-Path $root 'hygiene.local.txt'
$names = Join-Path $root 'hygiene.imposed.local.txt'
if (Test-Path $words) {
    $terms = @(Get-Content $words | Where-Object { $_.Trim() })
    $imposed = @(if (Test-Path $names) { Get-Content $names -Encoding UTF8 | Where-Object { $_.Trim() } })
    $hits = @(Find-PrivateWord $files $terms $imposed)
    $log = @(git log --all --format='%an %ae %cn %ce %B')
    $hits += @($log | Select-String -SimpleMatch -Pattern $terms | ForEach-Object { "history:$($_.LineNumber)" })
    Write-Output ('{0,-14} {1}  {2} imposed names' -f 'hygiene', $(if ($hits) { 'FAIL' } else { 'ok  ' }), $imposed.Count)
    if ($hits) { $failed += 'hygiene'; $hits }
}

Write-Output "accepted: $accepted (Pillow, tools only)"
Pop-Location
if ($failed -and $missing) { Write-Output "not installed: $($missing -join ', ')" }
if ($failed) { Write-Output "FAILED: $($failed -join ', ')"; exit 1 }
if ($missing) { Write-Output "Passed, but incomplete. Not installed: $($missing -join ', ')"; exit 0 }
Write-Output 'All checks passed.'
