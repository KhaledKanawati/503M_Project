$ErrorActionPreference = 'Stop'
$nginxVersion = '1.31.9'
$expectedHash = '6902ED577B34C0DFC744CDC28A4EBFCB3B73712E015FBD2AEF2C3BFBAB20DBA5'
$toolsRoot = Join-Path $PSScriptRoot 'tools'
$archivePath = Join-Path $toolsRoot "nginx-$nginxVersion.zip"
$expandedRoot = Join-Path $toolsRoot "nginx-$nginxVersion"
$installRoot = Join-Path $toolsRoot 'nginx'
New-Item -ItemType Directory -Path $toolsRoot -Force | Out-Null
if (!(Test-Path -LiteralPath $archivePath)) {
    Invoke-WebRequest -Uri "https://nginx.org/download/nginx-$nginxVersion.zip" -OutFile $archivePath
}
if ((Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash -ne $expectedHash) {
    throw 'The Nginx archive failed its pinned checksum. No executable was installed.'
}
Expand-Archive -LiteralPath $archivePath -DestinationPath $toolsRoot -Force
New-Item -ItemType Directory -Path $installRoot -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $expandedRoot 'nginx.exe') -Destination (Join-Path $installRoot 'nginx.exe') -Force
Copy-Item -LiteralPath (Join-Path $expandedRoot 'docs') -Destination $installRoot -Recurse -Force
Write-Output "Nginx $nginxVersion installed locally in $installRoot"
Write-Output 'Start the application with .\.venv\Scripts\python.exe run.py'
