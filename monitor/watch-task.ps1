# watch-task.ps1 - register the RouterNightWatch scheduled task (09.12.2026).
# The night watchman (monitor/watch-rungate.py) must outlive the agent runtime: a process
# started as a background task of the runtime dies with it - on 09.12 the watchman was
# silent from 07:12 to 15:22, almost 8 hours without an eye on the router. A scheduled
# task with an AtLogOn trigger is started by Windows itself and survives runtime restarts.
# The watchman is idempotent: the pid file out/monitor/night-watch.pid guards a second copy.
# NOTE: ASCII only on purpose - Windows PowerShell 5.1 misreads UTF-8 without BOM.
param([switch]$Remove, [switch]$Status, [switch]$Run)

$proj = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)   # repo root
$name = 'RouterNightWatch'
$py = 'C:\Python314\pythonw.exe'
$script = Join-Path $proj 'monitor\watch-rungate.py'

if ($Status) {
    $t = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if (-not $t) { Write-Output "task $name not found"; exit 1 }
    $i = $t | Get-ScheduledTaskInfo
    Write-Output ("state={0} last={1} result={2}" -f $t.State, $i.LastRunTime, $i.LastTaskResult)
    Get-Content (Join-Path $proj 'out\monitor\night-watch.pid') -ErrorAction SilentlyContinue | ForEach-Object { Write-Output ("watchman pid={0}" -f $_) }
    exit 0
}
if ($Remove) {
    Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    Write-Output "task $name removed"
    exit 0
}

if (-not (Test-Path $py)) { Write-Output "!! no pythonw: $py"; exit 1 }
if (-not (Test-Path $script)) { Write-Output "!! no watchman: $script"; exit 1 }

$action = New-ScheduledTaskAction -Execute $py -Argument ('"' + $script + '" --interval 300') -WorkingDirectory $proj
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 5)
try {
    Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Settings $settings -Description 'Jeton night watch: access + band probes every 300 s, self-healing (blanket nft table removal, band restart). Journal: out\monitor\night-watch.log' -Force -ErrorAction Stop | Out-Null
} catch {
    Write-Output ("!! registration failed: " + $_.Exception.Message)
    Write-Output "   Registering a scheduled task needs elevation. Run from an ADMIN PowerShell:"
    Write-Output "   powershell -ExecutionPolicy Bypass -File monitor/watch-task.ps1 -Run"
    exit 1
}
$t = Get-ScheduledTask -TaskName $name -ErrorAction Stop
Write-Output ("REGISTERED {0}: state={1} action={2} {3}" -f $name, $t.State, $t.Actions[0].Execute, $t.Actions[0].Arguments)

if ($Run) {
    Start-ScheduledTask -TaskName $name
    Start-Sleep -Seconds 5
    $i = Get-ScheduledTask -TaskName $name | Get-ScheduledTaskInfo
    Write-Output ("STARTED: state={0} last={1} result={2}" -f (Get-ScheduledTask -TaskName $name).State, $i.LastRunTime, $i.LastTaskResult)
}
