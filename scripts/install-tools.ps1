param(
  [switch]$WithSpiderFoot
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$Py = Join-Path $Root '.tools-venv\Scripts\python.exe'
$Uv = Get-Command uv -ErrorAction SilentlyContinue

Write-Host ''
Write-Host '  ARGUS tool pack installer' -ForegroundColor Yellow
Write-Host '  -------------------------' -ForegroundColor DarkGray

if ($Uv) {
  if (-not (Test-Path $Py)) {
    Write-Host '[1/3] Creating the Python 3.13 tool environment with uv...'
    & uv venv .tools-venv --python 3.13
  }
  Write-Host '[2/3] Installing Sherlock, Maigret and Holehe...'
  & uv pip install --python $Py sherlock-project maigret holehe
} else {
  if (-not (Test-Path $Py)) {
    Write-Host '[1/3] uv was not found. Falling back to python -m venv...'
    python -m venv .tools-venv
  }
  Write-Host '[2/3] Installing Sherlock, Maigret and Holehe...'
  & $Py -m pip install --upgrade pip
  & $Py -m pip install sherlock-project maigret holehe
}

Write-Host '[3/3] Installing theHarvester (needs Python 3.14)...'
try {
  $HarvPy = Join-Path $Root '.tools-harvester-venv\Scripts\python.exe'
  if ($Uv) {
    if (-not (Test-Path $HarvPy)) { & uv venv .tools-harvester-venv --python 3.14 }
    & uv pip install --python $HarvPy 'git+https://github.com/laramies/theHarvester.git'
  } else {
    $Py314 = Get-Command py -ErrorAction SilentlyContinue
    if (-not $Py314) { throw 'Python 3.14 launcher not found. Install uv from https://docs.astral.sh/uv/ or Python 3.14.' }
    if (-not (Test-Path $HarvPy)) { & py -3.14 -m venv .tools-harvester-venv }
    & $HarvPy -m pip install 'git+https://github.com/laramies/theHarvester.git'
  }
  Write-Host '  theHarvester installed.' -ForegroundColor Green
} catch {
  Write-Warning "theHarvester was not installed: $($_.Exception.Message)"
  Write-Host '  ARGUS still works; theHarvester is skipped until it is available.' -ForegroundColor DarkYellow
}

if ($WithSpiderFoot) {
  Write-Host '[optional] Installing SpiderFoot into tools\spiderfoot...'
  if (-not (Test-Path 'tools\spiderfoot\sf.py')) {
    New-Item -ItemType Directory -Force -Path 'tools' | Out-Null
    git clone --depth 1 https://github.com/smicallef/spiderfoot.git tools\spiderfoot
  }
  try {
    $SfPy = Join-Path $Root '.tools-spiderfoot-venv\Scripts\python.exe'
    if ($Uv) {
      # SpiderFoot 4.0 pins older libraries, so it gets a Python 3.10 environment.
      if (-not (Test-Path $SfPy)) { & uv venv .tools-spiderfoot-venv --python 3.10 }
      & uv pip install --python $SfPy -r tools\spiderfoot\requirements.txt
    } else {
      $Py310 = Get-Command py -ErrorAction SilentlyContinue
      if (-not $Py310) { throw 'Python 3.10 launcher not found. Install uv from https://docs.astral.sh/uv/ or Python 3.10.' }
      if (-not (Test-Path $SfPy)) { & py -3.10 -m venv .tools-spiderfoot-venv }
      & $SfPy -m pip install -r tools\spiderfoot\requirements.txt
    }
    Write-Host '  SpiderFoot installed. ARGUS runs only its passive, keyless modules.' -ForegroundColor Green
  } catch {
    Write-Warning "SpiderFoot was not installed: $($_.Exception.Message)"
    Write-Host '  ARGUS still works; SpiderFoot is skipped until it is available.' -ForegroundColor DarkYellow
  }
}

Write-Host '[optional] Installing PhoneInfoga...'
$PhoneInfoga = Join-Path $Root 'tools\bin\phoneinfoga.exe'
if (Test-Path $PhoneInfoga) {
  Write-Host '  PhoneInfoga is already installed.' -ForegroundColor Green
} else {
  try {
    $binDir = Join-Path $Root 'tools\bin'
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    $tmpTar = Join-Path ([System.IO.Path]::GetTempPath()) 'phoneinfoga.tar.gz'
    Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/sundowndev/phoneinfoga/releases/download/v2.11.0/phoneinfoga_Windows_x86_64.tar.gz' -OutFile $tmpTar
    & tar -xzf $tmpTar -C $binDir
    Remove-Item $tmpTar -Force -ErrorAction SilentlyContinue
    Write-Host '  PhoneInfoga installed.' -ForegroundColor Green
  } catch {
    Write-Warning "PhoneInfoga was not installed: $($_.Exception.Message)"
    Write-Host '  ARGUS still works; phone metadata and web search remain available.' -ForegroundColor DarkYellow
  }
}

Write-Host ''
Write-Host '  Tool status:' -ForegroundColor Yellow
Get-ChildItem (Join-Path $Root '.tools-venv\Scripts') -ErrorAction SilentlyContinue |
  Where-Object { $_.Name -match '^(sherlock|maigret|holehe)\.exe$' } |
  ForEach-Object { Write-Host "    ready  $($_.Name)" -ForegroundColor Green }
if (Test-Path (Join-Path $Root '.tools-harvester-venv\Scripts\theHarvester.exe')) {
  Write-Host '    ready  theHarvester.exe' -ForegroundColor Green
}
if (Test-Path (Join-Path $Root 'tools\bin\phoneinfoga.exe')) {
  Write-Host '    ready  phoneinfoga.exe' -ForegroundColor Green
}
if ($WithSpiderFoot -and (Test-Path 'tools\spiderfoot\sf.py') -and (Test-Path '.tools-spiderfoot-venv\Scripts\python.exe')) {
  Write-Host '    ready  SpiderFoot (passive modules)' -ForegroundColor Green
}
Write-Host ''
Write-Host '  Restart the ARGUS server, then open Tool Deck to confirm.' -ForegroundColor Cyan
Write-Host ''
