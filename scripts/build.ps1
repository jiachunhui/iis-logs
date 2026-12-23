<#
.SYNOPSIS
  Build IIS Logs: compile the frontend, embed it into the backend, publish a single exe.

.DESCRIPTION
  Output defaults to dist\win-x64\iis-logs.exe (self-contained, no .NET runtime needed on target).
  Requires Node.js 18+ and .NET 10 SDK.

.EXAMPLE
  .\scripts\build.ps1
  .\scripts\build.ps1 -Runtime win-arm64
  .\scripts\build.ps1 -SkipWeb
  .\scripts\build.ps1 -FrameworkDependent
#>
[CmdletBinding()]
param(
    [string]$Runtime = "win-x64",
    [switch]$SkipWeb,
    [switch]$FrameworkDependent,
    [string]$Output = "",
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$webDir = Join-Path $root "web"
$proj = Join-Path $root "src\IisLogs\IisLogs.csproj"
if (-not $Output) { $Output = Join-Path $root "dist\$Runtime" }

function Write-Step($msg) { Write-Host "`n=== $msg ===" -ForegroundColor Cyan }

if (-not $SkipWeb) {
    Write-Step "Build frontend (Vue 3 + Vite)"
    Push-Location $webDir
    try {
        if (-not (Test-Path (Join-Path $webDir "node_modules"))) {
            npm install
            if ($LASTEXITCODE -ne 0) { throw "npm install failed" }
        }
        npm run build
        if ($LASTEXITCODE -ne 0) { throw "frontend build failed" }
    }
    finally { Pop-Location }
}

Write-Step "Publish backend ($Runtime)"
$argsList = @(
    "publish", $proj,
    "-c", "Release",
    "-o", $Output,
    "-p:PublishSingleFile=true",
    "-p:DebugType=none",
    "-p:DebugSymbols=false",
    "-p:EnableCompressionInSingleFile=true",
    "-p:IncludeNativeLibrariesForSelfExtract=true"
)
if ($FrameworkDependent) {
    $argsList += @("-p:SelfContained=false", "-r", $Runtime)
} else {
    $argsList += @("-p:SelfContained=true", "-r", $Runtime)
}
if ($Version) {
    $argsList += @("-p:Version=$Version")
}
& dotnet @argsList
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed" }

# Remove publish artifacts that are not needed for the single-file exe
foreach ($extra in @("web.config", "appsettings.json", "appsettings.Development.json", "iis-logs.staticwebassets.endpoints.json", "iis-logs.pdb")) {
    $p = Join-Path $Output $extra
    if (Test-Path $p) { Remove-Item $p -Force }
}

$exe = Join-Path $Output "iis-logs.exe"
if (Test-Path $exe) {
    $size = (Get-Item $exe).Length / 1MB
    Write-Host ("`nBuild OK: {0} ({1:N1} MB)" -f $exe, $size) -ForegroundColor Green
    Write-Host "Deploy steps:"
    Write-Host "  1. Copy iis-logs.exe to the server, e.g. C:\ProgramData\IISLogs\iis-logs.exe"
    Write-Host "  2. Run as Administrator: iis-logs.exe init        (create config + admin account)"
    Write-Host "  3. Edit config.yaml as needed (log dirs, listen address, TLS, AI)"
    Write-Host "  4. Run: iis-logs.exe doctor                      (environment self-check)"
    Write-Host "  5. Install as service: iis-logs.exe install && iis-logs.exe start"
} else {
    throw "exe not found: $exe"
}
