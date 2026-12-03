param([string]$Destination = "$env:ProgramData\MarketSquare")
$ErrorActionPreference = 'Stop'
$plan = Join-Path $Destination 'deployment-plan.json'
if (-not (Test-Path -LiteralPath $plan)) {
    Write-Output 'NOT ACTIVATED. No native service deployment was found. The ordinary launcher shares the operator account.'
    Write-Output 'The service identities, OS egress policy and bounded volumes remain deferred.'
    return
}
$manifest = Get-Content -LiteralPath $plan -Raw | ConvertFrom-Json
$firewall = New-Object -ComObject HNetCfg.FwPolicy2
$python = Join-Path $Destination 'python\python.exe'
$results = foreach ($role in $manifest.roles.PSObject.Properties) {
    $service = Get-CimInstance Win32_Service -Filter ("Name='" + $role.Value.service + "'")
    $expected = 'NT SERVICE\' + $role.Value.service
    $restriction = $firewall.ServiceRestriction.ServiceRestricted($role.Value.service, $python)
    [pscustomobject]@{ Role=$role.Name; Installed=($null -ne $service); ExpectedIdentity=($service.StartName -eq $expected);
        ServiceRestriction=$restriction; State=$service.State }
}
$results | Format-Table -AutoSize
foreach ($name in @('temp','audit')) {
    $mount = Join-Path $Destination "bounded-$name"
    $volume = Get-Volume -FilePath $mount -ErrorAction Stop
    [pscustomobject]@{ Volume=$name; Filesystem=$volume.FileSystemType; SizeBytes=$volume.Size; FreeBytes=$volume.SizeRemaining } | Format-List
    if ($volume.FileSystemType -ne 'NTFS' -or $volume.Size -gt 268435456) { throw 'Bounded-volume verification failed.' }
}
if ($results | Where-Object { -not $_.Installed -or -not $_.ExpectedIdentity -or -not $_.ServiceRestriction }) {
    throw 'Native deployment inventory failed. Keep services stopped and review the installation.'
}
Write-Output 'Inventory passed. This is read-only configuration evidence, not an effective-permission or packet test.'
Write-Output 'Before activation, perform identity-level denied file reads/writes, external and forbidden-loopback egress probes, legitimate service requests, volume-exhaustion checks and restart tests as listed in extra documentation/technical-notes/HARDENING.md.'
