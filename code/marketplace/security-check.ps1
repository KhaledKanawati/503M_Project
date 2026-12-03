param([switch]$IncludeLiveTests)
$ErrorActionPreference = 'Stop'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw 'Create .venv and install requirements-security.lock first. See README.md.' }
Push-Location -LiteralPath $PSScriptRoot
try {
    & $python -m pip check
    if ($LASTEXITCODE -ne 0) { throw 'Installed dependency consistency check failed.' }
    foreach ($lock in @('requirements.lock','requirements-test.lock','requirements-security.lock')) {
        & $python -m pip_audit -r $lock --require-hashes --disable-pip --strict --progress-spinner off -f json -o "evidence\$lock.audit.json"
        if ($LASTEXITCODE -ne 0) { throw "Dependency advisory check failed: $lock" }
    }
    & $python -m pip_audit -r requirements.lock --require-hashes --disable-pip --strict --progress-spinner off -f cyclonedx-json -o evidence\sbom.cdx.json
    if ($LASTEXITCODE -ne 0) { throw 'SBOM generation/advisory check failed.' }
    & $python security-scan.py
    if ($LASTEXITCODE -ne 0) { throw 'Source scan failed.' }
    if ($IncludeLiveTests) { & $python -m pytest -q --junitxml=evidence\pytest.xml -p no:cacheprovider }
    else { & $python -m pytest -q -m 'not live' --junitxml=evidence\pytest-core.xml -p no:cacheprovider }
    if ($LASTEXITCODE -ne 0) { throw 'Security regression tests failed.' }
    Write-Output 'All selected checks passed. Review dated reports in evidence. Host controls still require their separate activation checks.'
} finally { Pop-Location }
