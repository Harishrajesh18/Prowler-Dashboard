# Installs Prowler CLI into a dedicated local virtualenv (.venv-prowler)
$ErrorActionPreference = "Stop"
$VenvDir = Join-Path $PSScriptRoot ".venv-prowler"

# Prefer Python 3.12 / 3.13 / 3.11 (Prowler does not yet support 3.15+)
$Candidates = @(
  "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
  "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe",
  "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
  "python"
)

$PythonExe = $null
foreach ($c in $Candidates) {
  if ($c -eq "python") {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { $PythonExe = $cmd.Source; break }
  } elseif (Test-Path $c) {
    $PythonExe = $c
    break
  }
}

if (-not $PythonExe) {
  throw "No compatible Python 3.11-3.13 found. Please install Python 3.12 or 3.13."
}

Write-Host "Using Python: $PythonExe"
& $PythonExe -m venv $VenvDir
& (Join-Path $VenvDir "Scripts\pip.exe") install --no-cache-dir --upgrade pip uv
& (Join-Path $VenvDir "Scripts\uv.exe") pip install --python (Join-Path $VenvDir "Scripts\python.exe") prowler
& (Join-Path $VenvDir "Scripts\prowler.exe") --version
Write-Host "Prowler CLI installed successfully at $VenvDir\Scripts\prowler.exe"
