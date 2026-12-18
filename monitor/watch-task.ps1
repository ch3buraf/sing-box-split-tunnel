# watch-task.ps1 - register the RouterNightWatch scheduled task (09.12.2026).
# Обёртка над общей библиотекой tools/sched-task.ps1 (вынесена 12.12).
# The night watchman (monitor/watch-rungate.py) must outlive the agent runtime: a process
# started as a background task of the runtime dies with it - on 09.12 the watchman was
# silent from 07:12 to 15:22, almost 8 hours without an eye on the router. A scheduled
# task with an AtLogOn trigger is started by Windows itself and survives runtime restarts.
# The watchman is idempotent: the pid file out/monitor/night-watch.pid guards a second copy.
# NOTE: ASCII only on purpose - Windows PowerShell 5.1 misreads UTF-8 without BOM.
param([switch]$Remove, [switch]$Status, [switch]$Run)

$proj = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)   # repo root
$name = 'RouterNightWatch'
$script = Join-Path $proj 'monitor\watch-rungate.py'

. (Join-Path $proj 'tools\sched-task.ps1')

if ($Status) {
    Show-JetonTask -Name $name
    Get-Content (Join-Path $proj 'out\monitor\night-watch.pid') -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Output ("watchman pid={0}" -f $_) }
    exit 0
}
if ($Remove) {
    Remove-JetonTask -Name $name
    exit 0
}

Register-JetonTask -Name $name -Script $script -Args '--interval 300' -Trigger 'AtLogOn' `
    -TimeLimit ([TimeSpan]::Zero) -RestartCount 3 -Run:$Run `
    -Description 'Jeton night watch: access probes every 300 s + router state (sing-box, MemAvailable). Journal: out\monitor\night-watch.log' | Out-Null
