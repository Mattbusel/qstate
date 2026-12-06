<#
.SYNOPSIS
Reproduce qstate's published results from a clean checkout, into a fresh directory, and print a
diff-friendly summary. Same steps and summary format as scripts/reproduce.sh.

.DESCRIPTION
  scripts\reproduce.ps1            full: tests, NIST ACVP vectors, the security suite on every scenario,
                                   the simulator sweep, the examples, the criterion benches, and
                                   qstate-eval on every published run in results\
  scripts\reproduce.ps1 -Quick     smoke (minutes): ACVP vectors, the simulator sweep, and every
                                   published run in results\ with the same security settings but reduced
                                   benchmark iterations
  -Out DIR     output directory (default: repro-out\<UTC timestamp>-<mode>; must not exist)
  -Strict      exit 1 if a deterministic result differs from the published one
  -FullAcvp    also download the complete ACVP files at the pinned commit (scripts\fetch-vectors.ps1,
               ~120 MB) and run the vectors against them
  -NoBench     full mode without the criterion benches
  -DryRun      print the plan (every command) and exit

Output: DIR\summary.txt (deterministic results only: test counts, ACVP counts, check statuses and
summaries, comparisons with the published files; no timings), DIR\env.txt (machine, toolchain, git
state), DIR\logs\*.log (every command's full output), and the reports qstate-eval wrote.
Seeded simulator results, check statuses and summaries, test and ACVP counts must match exactly
(compared automatically). Timings are regenerated but never compared. Exit status: 0 = every step ran
and no security check FAILed (with -Strict: and every comparison matched); 1 otherwise; 2 = usage error.
Experimental research software. Not audited. Not production-certified.
#>
[CmdletBinding()]
param(
    [switch]$Quick,
    [switch]$Strict,
    [switch]$FullAcvp,
    [switch]$NoBench,
    [switch]$DryRun,
    [string]$Out = ''
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $Root
$Utf8 = New-Object System.Text.UTF8Encoding $false

$Mode = 'full'
if ($Quick) { $Mode = 'quick' }
if (-not $Out) { $Out = Join-Path 'repro-out' ((Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ') + "-$Mode") }
if (-not $DryRun) {
    if (Test-Path -LiteralPath $Out) { Write-Error "$Out already exists (results go into a fresh directory)"; exit 2 }
    New-Item -ItemType Directory -Force -Path (Join-Path $Out 'logs') | Out-Null
    $Out = (Resolve-Path -LiteralPath $Out).Path
}
$LogDir = Join-Path $Out 'logs'
$Summary = Join-Path $Out 'summary.txt'
if (-not $env:CARGO_BUILD_JOBS) { $env:CARGO_BUILD_JOBS = '4' }
$env:CARGO_TERM_COLOR = 'never'

# Reduced benchmark settings for -Quick (security and simulator settings are left as published).
$QuickSets = @('--set', 'bench.iterations=5', '--set', 'bench.warmup=1', '--set', 'bench.threads=1,2',
    '--set', 'bench.scaling_batch=4', '--set', 'bench.scaling_reps=1', '--set', 'bench.refresh_nodes=3,5',
    '--set', 'bench.network_rounds=3', '--set', 'bench.rotations=1', '--set', 'bench.cpu_window_ms=200',
    '--set', 'workload.tx_count=10')
$CriterionGroups = @('ml_dsa_87', 'slh_dsa_shake_256f', 'slh_dsa_shake_256s', 'hybrid_mldsa87_slh256f',
    'hybrid_mldsa87_slh256s', 'static_vs_evolving_256f', 'static_vs_evolving_256s', 'threshold_3of5_256f',
    'shamir_32B', 'shamir_4KiB_3of5', 'refresh_round_32B', 'refresh_node_local', 'batch_verify_96_hybrid_256f')
$EvalCmd = @('cargo', 'run', '--release', '--locked', '-q', '-p', 'qstate-eval', '--')

$script:FailedSteps = 0
$script:Mismatches = 0
$script:CheckFails = 0
$script:RC = 0

function Write-Summary([string]$Line) {
    if (-not $DryRun) { [System.IO.File]::AppendAllText($Summary, $Line + "`n", $Utf8) }
}

function Format-Arg([string]$A) {
    if ($A -match '[\s"&|<>^]') { return '"' + ($A -replace '"', '\"') + '"' }
    return $A
}

# Run a command with its full output (stdout and stderr, in order) in logs\NAME.log.
function Invoke-Step([string]$Name, [string[]]$Cmd) {
    $line = ($Cmd | ForEach-Object { Format-Arg $_ }) -join ' '
    if ($DryRun) { Write-Host "  [$Name] $line"; $script:RC = 0; return }
    $log = Join-Path $LogDir "$Name.log"
    [System.IO.File]::WriteAllText($log, "# $line`n# started $((Get-Date).ToUniversalTime().ToString('s'))Z`n", $Utf8)
    Write-Host -NoNewline ('{0,-34} ' -f $Name)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    # cmd /s /c "..." runs the text between the outer quotes verbatim (no PowerShell argument rewriting).
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $env:ComSpec
    $psi.Arguments = '/d /s /c "' + $line + ' >> "' + $log + '" 2>&1"'
    $psi.UseShellExecute = $false
    $psi.WorkingDirectory = $Root
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.WaitForExit()
    $rc = $p.ExitCode
    $script:RC = $rc
    [System.IO.File]::AppendAllText($log, "# exit status $rc, finished $((Get-Date).ToUniversalTime().ToString('s'))Z`n", $Utf8)
    if ($rc -eq 0) {
        Write-Host ('ok      ({0} s)' -f [int]$sw.Elapsed.TotalSeconds)
        Write-Summary "step`t$Name`tok"
    } else {
        Write-Host "FAILED  (exit $rc; last lines of ${log}:)"
        Get-Content -LiteralPath $log -Tail 25 -Encoding UTF8 | ForEach-Object { Write-Host "    $_" }
        Write-Summary "step`t$Name`tFAILED (exit $rc)"
        $script:FailedSteps++
    }
}

function Test-Ok { return ((-not $DryRun) -and ($script:RC -eq 0)) }

function Read-Utf8Lines([string]$Path) {
    return [System.IO.File]::ReadAllLines($Path, $Utf8)
}

# id, status and summary of every row of a qstate-eval checks.csv, tab separated.
function Get-ChecksTsv([string]$Path) {
    $rows = Read-Utf8Lines $Path | Where-Object { -not $_.StartsWith('#') } | ConvertFrom-Csv
    foreach ($r in $rows) { '{0}{1}{2}{1}{3}' -f $r.id, "`t", $r.status, $r.summary }
}

# Deterministic lines of an adversary_sim log: tables and section-E lines, wall times masked.
function Get-SimLines([string]$Path) {
    Read-Utf8Lines $Path | Where-Object {
        -not $_.StartsWith('#') -and
        $_ -notmatch '^\s*(Finished|Running|Compiling|Blocking|real|user|sys)(\s|$)' -and
        $_ -notmatch '^total wall time' -and $_ -notmatch '^exit( status)?:' -and $_ -notmatch '^\s*$'
    } | ForEach-Object { $_ -replace '[0-9]+(\.[0-9]+)?(ns|\u00B5s|us|ms|s)([^A-Za-z0-9]|$)', '<t>$3' }
}

function Compare-Lines([string]$Label, [string[]]$Published, [string[]]$Reproduced) {
    $pubFile = Join-Path $LogDir "$Label.published.txt"
    $repFile = Join-Path $LogDir "$Label.reproduced.txt"
    [System.IO.File]::WriteAllText($pubFile, (($Published -join "`n") + "`n"), $Utf8)
    [System.IO.File]::WriteAllText($repFile, (($Reproduced -join "`n") + "`n"), $Utf8)
    $same = ($Published.Count -eq $Reproduced.Count)
    if ($same) { for ($i = 0; $i -lt $Published.Count; $i++) { if ($Published[$i] -cne $Reproduced[$i]) { $same = $false; break } } }
    if ($same) {
        Write-Summary "compare`t$Label`tidentical ($($Reproduced.Count) lines)"
        Write-Host "  compare ${Label}: identical"
    } else {
        $diffFile = Join-Path $LogDir "compare-$Label.diff"
        $d = Compare-Object -ReferenceObject $Published -DifferenceObject $Reproduced -CaseSensitive |
            ForEach-Object { if ($_.SideIndicator -eq '<=') { "- $($_.InputObject)" } else { "+ $($_.InputObject)" } }
        [System.IO.File]::WriteAllText($diffFile, (($d -join "`n") + "`n"), $Utf8)
        Write-Summary "compare`t$Label`tDIFFERS (see logs/compare-$Label.diff)"
        Write-Host "  compare ${Label}: DIFFERS (see $diffFile)"
        $script:Mismatches++
    }
}

function Write-Checks([string]$Label, [string]$Csv) {
    if (-not (Test-Path -LiteralPath $Csv)) { return }
    foreach ($row in @(Get-ChecksTsv $Csv)) {
        Write-Summary "check`t$Label`t$row"
        if (($row -split "`t")[1] -eq 'FAIL') { $script:CheckFails++ }
    }
}

function Get-FirstLine([string]$Cmd) {
    try { return (& cmd.exe /d /c "$Cmd 2>nul" | Select-Object -First 1) } catch { return 'unknown' }
}

# ---------------------------------------------------------------------------------------------------
Write-Host "qstate reproduction ($Mode) -> $Out"
if (-not $DryRun) {
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $cs = Get-CimInstance Win32_ComputerSystem
    $os = Get-CimInstance Win32_OperatingSystem
    $git = Get-FirstLine 'git rev-parse HEAD'
    if (-not $git) { $git = 'not a git checkout' }
    & cmd.exe /d /c 'git diff --quiet HEAD 2>nul'
    if ($LASTEXITCODE -ne 0) { $git = "$git+dirty" }
    $envLines = @(
        "date_utc`t$((Get-Date).ToUniversalTime().ToString('s'))Z",
        "mode`t$Mode",
        "command`tscripts/reproduce.ps1 $(($PSBoundParameters.GetEnumerator() | Sort-Object Key | ForEach-Object { if ($_.Value -is [System.Management.Automation.SwitchParameter]) { "-$($_.Key)" } else { "-$($_.Key) $($_.Value)" } }) -join ' ')",
        "git`t$git",
        "rustc`t$(Get-FirstLine 'rustc -V')",
        "cargo`t$(Get-FirstLine 'cargo -V')",
        "os`t$($os.Caption) $($os.Version)",
        "cpus`t$($cpu.NumberOfLogicalProcessors)",
        "cpu`t$($cpu.Name)",
        "memory`t$([math]::Round($cs.TotalPhysicalMemory / 1KB)) kB",
        "CARGO_BUILD_JOBS`t$env:CARGO_BUILD_JOBS")
    [System.IO.File]::WriteAllText((Join-Path $Out 'env.txt'), (($envLines -join "`n") + "`n"), $Utf8)
    [System.IO.File]::WriteAllText($Summary, "# qstate reproduction summary: deterministic results only (no timings, no machine data; see env.txt).`n# Compare two runs with: diff <dir1>/summary.txt <dir2>/summary.txt`nmode`t$Mode`n", $Utf8)
} else {
    Write-Host 'plan:'
}

# 1. Build first, so a compile error shows up as its own step (later steps reuse the build).
if ($Quick) {
    Invoke-Step 'build' @('cargo', 'build', '--release', '--locked', '-p', 'qstate-eval', '--bin', 'qstate-eval')
} else {
    Invoke-Step 'build' @('cargo', 'build', '--release', '--locked', '--workspace', '--all-targets')
}

# 2. Tests (full mode; CI runs them in its own job).
if (-not $Quick) {
    Invoke-Step 'tests' @('cargo', 'test', '--workspace', '--release', '--locked')
    if (Test-Ok) {
        $p = 0; $f = 0; $g = 0
        foreach ($l in (Read-Utf8Lines (Join-Path $LogDir 'tests.log'))) {
            if ($l -match '^test result: .*?(\d+) passed; (\d+) failed; (\d+) ignored') {
                $p += [int]$Matches[1]; $f += [int]$Matches[2]; $g += [int]$Matches[3]
            }
        }
        Write-Summary "tests`tpassed=$p failed=$f ignored=$g"
    }
}

# 3. NIST ACVP vectors through the exact ml-dsa / slh-dsa calls qstate makes.
function Write-AcvpTotals([string]$Log, [string]$Key) {
    # The ACVP tests run in parallel, so their TOTAL lines come in any order: sort them (ordinal, as
    # `LC_ALL=C sort` in reproduce.sh).
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($l in (Read-Utf8Lines $Log)) {
        if ($l -match '^TOTAL ([^:]+): (.*)$') { $lines.Add("$Key`t$($Matches[1])`t$($Matches[2])") }
    }
    $arr = $lines.ToArray()
    [Array]::Sort($arr, [StringComparer]::Ordinal)
    foreach ($l in $arr) { Write-Summary $l }
}
Invoke-Step 'acvp' @('cargo', 'test', '--release', '--locked', '--test', 'acvp', '--', '--nocapture')
if (Test-Ok) { Write-AcvpTotals (Join-Path $LogDir 'acvp.log') 'acvp' }
if ($FullAcvp) {
    $full = Join-Path $Out 'acvp-full'
    Invoke-Step 'fetch-acvp' @('powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'scripts\fetch-vectors.ps1', $full)
    if ((Test-Ok) -or $DryRun) {
        $env:QSTATE_ACVP_DIR = $full
        if ($DryRun) { Write-Host "  (next step with QSTATE_ACVP_DIR=$full)" }
        Invoke-Step 'acvp-full' @('cargo', 'test', '--release', '--locked', '--test', 'acvp', '--', '--nocapture')
        Remove-Item Env:\QSTATE_ACVP_DIR
        if (Test-Ok) { Write-AcvpTotals (Join-Path $LogDir 'acvp-full.log') 'acvp-full' }
    }
}

# 4. Simulator sweep (seeded; every count must match the published log).
Invoke-Step 'adversary-sim' @('cargo', 'run', '--release', '--locked', '-q', '--example', 'adversary_sim')
if (Test-Ok) {
    Compare-Lines 'adversary-sim' @(Get-SimLines 'bench-results\adversary_sim_2026-12-05.txt') @(Get-SimLines (Join-Path $LogDir 'adversary-sim.log'))
}

# 5. Full mode: the security suite on every scenario, the examples and the criterion benches.
if (-not $Quick) {
    foreach ($s in (Get-ChildItem -Path 'scenarios' -Filter '*.toml' | Sort-Object Name)) {
        $name = $s.BaseName
        Invoke-Step "security-$name" ($EvalCmd + @('security', '--config', "scenarios/$($s.Name)", '--out', (Join-Path $Out 'security'), '--run-id', $name, '--quiet'))
        if (Test-Ok) { Write-Checks "scenario:$name" (Join-Path $Out "security\$name\csv\checks.csv") }
    }
    foreach ($ex in @('memory_profile', 'distributed_demo', 'blockchain_auth')) {
        Invoke-Step "example-$ex" @('cargo', 'run', '--release', '--locked', '-q', '--example', $ex)
    }
    if (-not $NoBench) {
        foreach ($b in @('primitives', 'evolving', 'sharing', 'scaling')) {
            Invoke-Step "bench-$b" @('cargo', 'bench', '--locked', '--bench', $b)
        }
        $py = Get-Command python -ErrorAction SilentlyContinue
        if ((-not $DryRun) -and $py) {
            $td = (& cmd.exe /d /c 'cargo metadata --format-version 1 --no-deps 2>nul' | Out-String | ConvertFrom-Json).target_directory
            Invoke-Step 'bench-medians' (@('python', 'bench-results\medians.py', '--snapshot', (Join-Path $Out 'criterion'), (Join-Path $td 'criterion')) + $CriterionGroups)
        }
    }
}

# 6. Every published evaluation run in results\, from its own effective configuration.
foreach ($dir in (Get-ChildItem -Path 'results' -Directory | Sort-Object Name)) {
    $runId = $dir.Name
    $cfg = Join-Path $dir.FullName 'config.toml'
    if (-not (Test-Path -LiteralPath $cfg)) { continue }
    $kind = 'all'
    $k = Select-String -LiteralPath (Join-Path $dir.FullName 'results.json') -Pattern '"kind": *"([a-z]+)"' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($k) { $kind = $k.Matches[0].Groups[1].Value }
    $pubChecks = Join-Path $dir.FullName 'csv\checks.csv'
    $only = ''
    if (Test-Path -LiteralPath $pubChecks) {
        $c = Select-String -LiteralPath $pubChecks -Pattern '^# command:.*--only ([^ ]+)' | Select-Object -First 1
        if ($c) { $only = $c.Matches[0].Groups[1].Value }
    }
    $evalArgs = @($kind, '--config', "results/$runId/config.toml", '--out', (Join-Path $Out 'results'), '--run-id', $runId, '--quiet')
    if ($only) { $evalArgs += @('--only', $only) }
    if ($Quick) { $evalArgs += $QuickSets }
    Invoke-Step "eval-$runId" ($EvalCmd + $evalArgs)
    $repChecks = Join-Path $Out "results\$runId\csv\checks.csv"
    if ((Test-Ok) -and (Test-Path -LiteralPath $repChecks)) {
        Write-Checks $runId $repChecks
        if (Test-Path -LiteralPath $pubChecks) {
            Compare-Lines "checks-$runId" @(Get-ChecksTsv $pubChecks) @(Get-ChecksTsv $repChecks)
        }
    }
}

if ($DryRun) { exit 0 }

# ---------------------------------------------------------------------------------------------------
$status = 'ok'
if ($script:FailedSteps -gt 0) { $status = "FAILED ($($script:FailedSteps) step(s) failed)" }
if ($script:CheckFails -gt 0) { $status = "FAILED ($($script:CheckFails) security check(s) FAILed)" }
Write-Summary "steps_failed`t$($script:FailedSteps)"
Write-Summary "checks_failed`t$($script:CheckFails)"
Write-Summary "mismatches`t$($script:Mismatches)"
Write-Summary "result`t$status"
Write-Host ''
Write-Host "summary: $Summary"
Read-Utf8Lines $Summary | ForEach-Object { Write-Host $_ }
if (($script:FailedSteps -gt 0) -or ($script:CheckFails -gt 0)) { exit 1 }
if ($Strict -and ($script:Mismatches -gt 0)) {
    Write-Host "strict: $($script:Mismatches) comparison(s) with the published results differ"
    exit 1
}
exit 0
