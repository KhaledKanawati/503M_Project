param(
    [string]$Destination = "$env:ProgramData\MarketSquare",
    [string]$Runtime = "$PSScriptRoot\runtime",
    [string]$IncidentOwner = 'Local operator',
    [switch]$Install
)
$ErrorActionPreference = 'Stop'
$serviceNames = @('MarketSquareCollector','MarketSquareClamd','MarketSquareDecoder','MarketSquareGateway','MarketSquareApp','MarketSquareNginx','MarketSquareFreshclam')
if (-not $Install) {
    Write-Output 'PREVIEW ONLY. No services, disks, accounts, ACLs or firewall settings have changed.'
    Write-Output "Fresh destination: $Destination"
    Write-Output 'The installer creates seven virtual service identities, two fixed 256 MiB NTFS volumes, separate role directories and Windows Service Hardening network rules.'
    Write-Output 'App, gateway and decoder get only fixed loopback destinations. The definition updater has a separate DNS/HTTPS exception.'
    Write-Output 'Docker and BitLocker remain deferred. PostgreSQL activation is a separate migration.'
    Write-Output 'Read extra documentation/technical-notes/HARDENING.md, make an encrypted backup, then run with -Install from an administrator PowerShell when ready.'
    return
}
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this installer in an administrator PowerShell. It never starts UAC automatically.' }
$targetRoot = [IO.Path]::GetFullPath($Destination).TrimEnd('\')
$expectedRoot = [IO.Path]::GetFullPath("$env:ProgramData\MarketSquare").TrimEnd('\')
if ($targetRoot -ne $expectedRoot) { throw 'This installer is limited to the explicitly named ProgramData\MarketSquare directory.' }
if (Test-Path -LiteralPath $targetRoot) { throw 'The destination already exists. Existing installations are never overwritten.' }
foreach ($name in $serviceNames) { if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw "Service already exists: $name" } }
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw 'Create the project virtual environment and install requirements.lock first.' }
& $python "$PSScriptRoot\prepare-services.py" $targetRoot --runtime $Runtime --owner $IncidentOwner --clone-python
if ($LASTEXITCODE -ne 0) { throw 'Service staging failed. No services have been started.' }
$manifest = Get-Content -LiteralPath "$targetRoot\deployment-plan.json" -Raw | ConvertFrom-Json
$runtimePython = "$targetRoot\python\python.exe"
$hostScript = "$targetRoot\code\service-host.py"

function Private-Directory([string]$Path) {
    & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "ACL setup failed: $Path" }
}
function Role-Read([string]$Path, [string]$Identity) {
    & icacls.exe $Path /grant "${Identity}:(OI)(CI)(RX)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Read ACL setup failed: $Path" }
}
function Role-Data([string]$Path, [string]$Identity) {
    & icacls.exe $Path /grant "${Identity}:(OI)(CI)(M)" /deny "${Identity}:(OI)(IO)(X)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Data ACL setup failed: $Path" }
}
function Bounded-Volume([string]$Name) {
    $volume = "$targetRoot\volumes\$Name.vhdx"
    $mount = "$targetRoot\bounded-$Name"
    if (Test-Path -LiteralPath $volume) { throw 'A bounded volume already exists.' }
    New-Item -ItemType Directory -Path $mount | Out-Null
    $instructions = @("create vdisk file=`"$volume`" maximum=256 type=fixed", "select vdisk file=`"$volume`"", 'attach vdisk',
                      'create partition primary', "format fs=ntfs quick label=MSQ-$Name", "assign mount=`"$mount`"")
    $script = "$targetRoot\volumes\$Name.diskpart"
    $instructions | Set-Content -LiteralPath $script -Encoding ASCII
    & diskpart.exe /s $script | Out-File -LiteralPath "$targetRoot\volumes\$Name-result.txt"
    $drive = Get-Volume -FilePath $mount -ErrorAction Stop
    if ($drive.FileSystemType -ne 'NTFS' -or $drive.Size -gt 268435456 -or $drive.Size -lt 200000000) { throw 'Bounded volume verification failed.' }
    Private-Directory $mount
    return $mount
}
function Junction([string]$Path, [string]$Storage) {
    $resolved = [IO.Path]::GetFullPath($Path)
    if (-not $resolved.StartsWith($targetRoot + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Junction path escaped the deployment root.' }
    if (Test-Path -LiteralPath $Path) {
        if (@(Get-ChildItem -LiteralPath $Path -Force).Count -ne 0) { throw "Mount target must be empty: $Path" }
        Remove-Item -LiteralPath $Path # Verified empty directory; never recursive.
    }
    New-Item -ItemType Junction -Path $Path -Target $Storage | Out-Null
}
function Wsh-Allow($Rules, [string]$Name, [string]$Service, [string]$Executable, [int]$Direction, [string]$Ports, [string]$Addresses, [int]$Protocol=6) {
    $rule = New-Object -ComObject HNetCfg.FWRule
    $rule.Name = $Name; $rule.ServiceName = $Service; $rule.ApplicationName = $Executable
    $rule.Protocol = $Protocol; $rule.Direction = $Direction; $rule.Action = 1; $rule.Enabled = $true; $rule.Profiles = 2147483647
    if ($Direction -eq 1) { $rule.LocalPorts = $Ports } else { $rule.RemotePorts = $Ports }
    $rule.RemoteAddresses = $Addresses
    $Rules.Add($rule)
}

Private-Directory $targetRoot
if (Test-Path -LiteralPath "$targetRoot\operator-secrets") { Private-Directory "$targetRoot\operator-secrets" }
New-Item -ItemType Directory -Path "$targetRoot\volumes" | Out-Null
$boundedTemp = Bounded-Volume 'temp'
$boundedAudit = Bounded-Volume 'audit'
$firewall = New-Object -ComObject HNetCfg.FwPolicy2
foreach ($profile in @(1,2,4)) { if (-not $firewall.FirewallEnabled($profile)) { throw 'Windows Firewall must be enabled before installing service restrictions.' } }
try {
    foreach ($role in $manifest.roles.PSObject.Properties) {
        $name = $role.Name; $spec = $role.Value; $service = $spec.service; $identity = "NT SERVICE\$service"
        $root = "$targetRoot\state\$name"
        $command = '"' + $runtimePython + '" -I "' + $hostScript + '" ' + $service + ' "' + "$targetRoot\$name.json" + '"'
        & sc.exe create $service binPath= $command obj= $identity start= demand | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Service registration failed: $service" }
        & sc.exe sidtype $service restricted | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Service SID setup failed: $service" }
        & sc.exe failure $service reset= 86400 actions= restart/10000/restart/30000/none/0 | Out-Null
        # Runtime binaries and source remain read-only to every service identity.
        Role-Read $targetRoot $identity
        Private-Directory $root
        Role-Read $root $identity
        Get-ChildItem -LiteralPath "$root\secrets" -File | ForEach-Object {
            & icacls.exe $_.FullName /grant "${identity}:(R)" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Service key ACL setup failed.' }
        }
        Role-Data "$root\data" $identity
        $storage = "$boundedTemp\$name"
        New-Item -ItemType Directory -Path $storage | Out-Null
        Private-Directory $storage
        Role-Data $storage $identity
        Junction "$root\temp" $storage
        if ($name -eq 'nginx') {
            foreach ($folder in @('body','proxy','logs','temp')) {
                $part = "$storage\$folder"
                New-Item -ItemType Directory -Path $part | Out-Null
                Junction "$root\nginx\$folder" $part
            }
        }
        if ($name -eq 'collector') {
            Junction "$root\audit" $boundedAudit
            Role-Data $boundedAudit $identity
            New-Item -ItemType Directory -Path "$root\collector-secrets" -Force | Out-Null
            Role-Data "$root\collector-secrets" $identity
        }
        $firewall.ServiceRestriction.RestrictService($service, $runtimePython, $true, $true)
        if ($spec.in.Count -gt 0) { Wsh-Allow $firewall.ServiceRestriction.Rules "MSQ $name inbound" $service $runtimePython 1 ($spec.in -join ',') '127.0.0.1' }
        if ($name -ne 'freshclam' -and $spec.out.Count -gt 0) { Wsh-Allow $firewall.ServiceRestriction.Rules "MSQ $name outbound" $service $runtimePython 2 ($spec.out -join ',') '127.0.0.1' }
        if ($name -eq 'nginx') {
            $nginx = "$targetRoot\bin\nginx\nginx.exe"
            $firewall.ServiceRestriction.RestrictService($service, $nginx, $true, $true)
            Wsh-Allow $firewall.ServiceRestriction.Rules 'MSQ nginx edge' $service $nginx 1 '8080,8443,8444' '127.0.0.1'
            Wsh-Allow $firewall.ServiceRestriction.Rules 'MSQ nginx upstream' $service $nginx 2 '18001' '127.0.0.1'
        }
        if ($name -eq 'clamd') {
            $clamd = "$targetRoot\bin\clamav\clamd.exe"
            $firewall.ServiceRestriction.RestrictService($service, $clamd, $true, $true)
            Wsh-Allow $firewall.ServiceRestriction.Rules 'MSQ clamd local scanner' $service $clamd 1 '3310' '127.0.0.1'
        }
        if ($name -eq 'freshclam') {
            $updater = "$targetRoot\bin\clamav\freshclam.exe"
            $firewall.ServiceRestriction.RestrictService($service, $updater, $true, $true)
            $addresses = @((Resolve-DnsName database.clamav.net -Type A).IPAddress | Where-Object { $_ }) -join ','
            if (-not $addresses) { throw 'Cannot resolve the approved signature mirror.' }
            Wsh-Allow $firewall.ServiceRestriction.Rules 'MSQ signature HTTPS mirror' $service $updater 2 '443' $addresses
            $dns = @((Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses | Select-Object -Unique) -join ','
            if (-not $dns) { throw 'No IPv4 DNS resolvers are configured.' }
            Wsh-Allow $firewall.ServiceRestriction.Rules 'MSQ updater DNS UDP' $service $updater 2 '53' $dns 17
            Wsh-Allow $firewall.ServiceRestriction.Rules 'MSQ updater DNS TCP' $service $updater 2 '53' $dns 6
        }
    }
    # Remove broad inherited role access before granting each role only its own subtree.
    foreach ($role in $manifest.roles.PSObject.Properties) {
        $identity = 'NT SERVICE\' + $role.Value.service
        & icacls.exe $targetRoot /remove:g $identity | Out-Null
        & icacls.exe $targetRoot /grant "${identity}:(RX)" | Out-Null
        foreach ($folder in @('code','python','bin')) { Role-Read "$targetRoot\$folder" $identity }
        & icacls.exe "$targetRoot\state" /grant "${identity}:(RX)" | Out-Null
        & icacls.exe "$targetRoot\$($role.Name).json" /grant "${identity}:(R)" | Out-Null
    }
    Private-Directory "$targetRoot\signatures"
    Role-Data "$targetRoot\signatures" 'NT SERVICE\MarketSquareFreshclam'
    Role-Read "$targetRoot\signatures" 'NT SERVICE\MarketSquareClamd'
    $manifest.activation = 'installed, stopped, requires host verification'
    $manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath "$targetRoot\deployment-plan.json" -Encoding UTF8
    Write-Output 'Services are installed and stopped. Run verify-host.ps1 and the documented startup checks before using this deployment.'
} catch {
    foreach ($service in $serviceNames) { Stop-Service -Name $service -ErrorAction SilentlyContinue }
    throw
}
