$r = Invoke-RestMethod -Uri 'http://localhost:3000/api/processes'
Write-Host "=== STATS ==="
Write-Host "Total: $($r.stats.total)"
Write-Host "Safe: $($r.stats.safe)"
Write-Host "Suspicious: $($r.stats.suspicious)"
Write-Host "Malicious: $($r.stats.malicious)"
Write-Host "Native Windows: $($r.stats.nativeWindows)"
Write-Host "Microsoft: $($r.stats.microsoft)"
Write-Host "Third-party: $($r.stats.thirdParty)"
Write-Host "Unknown: $($r.stats.unknown)"
Write-Host ""
Write-Host "=== FIRST 8 PROCESSES ==="
$r.processes | Select-Object -First 8 | ForEach-Object {
    Write-Host "$($_.name) | PID:$($_.pid) | Cat:$($_.category) | Threat:$($_.threatLevel) | Score:$($_.threatScore)"
}
