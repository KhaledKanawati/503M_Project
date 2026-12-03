param([switch]$UpdateOnly)
$ErrorActionPreference = 'Stop'
$directory = Join-Path $PSScriptRoot 'tools\clamav'
$engine = Join-Path $directory 'clamav-1.5.5.win.x64'
$database = Join-Path $directory 'database'
if (-not $UpdateOnly -and -not (Test-Path -LiteralPath "$engine\clamd.exe")) {
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    $archive = Join-Path $directory 'clamav-1.5.5.win.x64.zip'
    Invoke-WebRequest -Uri 'https://www.clamav.net/downloads/production/clamav-1.5.5.win.x64.zip' -OutFile $archive
    # The archive was checked against Talos's detached release signature during development.
    $expected = '90169F5E551010BFBD0208B50D9B2FA8988EF396CCCBD46B0CC8CAE03E22A4A4'
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expected) { throw 'ClamAV archive integrity check failed.' }
    Expand-Archive -LiteralPath $archive -DestinationPath $directory -Force
}
if (-not (Test-Path -LiteralPath "$engine\freshclam.exe")) { throw 'Install the ClamAV engine before updating signatures.' }
New-Item -ItemType Directory -Path $database -Force | Out-Null
$config = Join-Path $directory 'freshclam.conf'
@("DatabaseDirectory `"$database`"", 'DatabaseMirror database.clamav.net', 'Checks 12', 'TestDatabases yes', 'ConnectTimeout 10', 'ReceiveTimeout 20') |
    Set-Content -LiteralPath $config -Encoding ASCII
& "$engine\freshclam.exe" "--config-file=$config" --quiet
if ($LASTEXITCODE -ne 0) { throw 'Signature update failed. Uploads will fail closed if signatures become stale.' }
Write-Output 'ClamAV is installed and its signed definitions have been checked. No Windows service was installed.'
