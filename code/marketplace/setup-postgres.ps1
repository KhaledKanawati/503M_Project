$ErrorActionPreference = 'Stop'
$directory = Join-Path $PSScriptRoot 'tools\postgres'
if (Test-Path -LiteralPath "$directory\pgsql\bin\postgres.exe") {
    Write-Output 'PostgreSQL binaries are present. No database or Windows service has been created.'
    return
}
New-Item -ItemType Directory -Path $directory -Force | Out-Null
$archive = Join-Path $directory 'postgresql-18.7-1-windows-x64-binaries.zip'
Invoke-WebRequest -Uri 'https://get.enterprisedb.com/postgresql/postgresql-18.7-1-windows-x64-binaries.zip' -OutFile $archive
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne 'EAD0BBC27FB678FA24DCF86B738981323042ABD073C744103BF7F3AED23F9A33') {
    throw 'PostgreSQL archive integrity check failed.'
}
Expand-Archive -LiteralPath $archive -DestinationPath $directory -Force
$signature = Get-AuthenticodeSignature -LiteralPath "$directory\pgsql\bin\postgres.exe"
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=EnterpriseDB Corporation') {
    throw 'PostgreSQL publisher signature verification failed.'
}
Write-Output 'Verified PostgreSQL binaries installed. No live database or Windows service was created.'
