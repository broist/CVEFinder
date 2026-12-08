# CVEfinder – statikus binárisok fordítása Windowsra és Linuxra (CGO nélkül, runtime-függőség nincs)
param([string]$Version = "1.0.0")
$ErrorActionPreference = "Stop"
if (-not (Get-Command go -ErrorAction SilentlyContinue)) { $env:Path = "C:\Program Files\Go\bin;" + $env:Path }
Set-Location $PSScriptRoot
New-Item -ItemType Directory -Force dist | Out-Null
$env:CGO_ENABLED = "0"
$targets = @(
    @{ os = "windows"; arch = "amd64"; out = "cvefinder-windows-amd64.exe" },
    @{ os = "windows"; arch = "arm64"; out = "cvefinder-windows-arm64.exe" },
    @{ os = "linux";   arch = "amd64"; out = "cvefinder-linux-amd64" },
    @{ os = "linux";   arch = "arm64"; out = "cvefinder-linux-arm64" }
)
foreach ($t in $targets) {
    $env:GOOS = $t.os; $env:GOARCH = $t.arch
    go build -trimpath -ldflags "-s -w -X main.version=$Version" -o "dist/$($t.out)" .
    if ($LASTEXITCODE -ne 0) { throw "build hiba: $($t.out)" }
    "{0,-32} {1,6:N1} MB" -f $t.out, ((Get-Item "dist/$($t.out)").Length / 1MB)
}
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED
