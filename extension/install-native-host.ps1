# Registers PenVault Native Messaging Host (`pv-host.exe`) in HKCU for Chrome, Edge, and Firefox.
param(
    [string]$HostExe = (Join-Path (Split-Path -Parent $PSScriptRoot) "pv-host.exe"),
    [string]$ChromeExtensionId = ""
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $HostExe)) {
    Write-Error "pv-host.exe not found at: $HostExe"
}
$HostExe = (Resolve-Path $HostExe).Path
$ManifestDir = Join-Path $env:LOCALAPPDATA "PenVault"
New-Item -ItemType Directory -Force -Path $ManifestDir | Out-Null

# Chrome / Edge manifest
$chromeOrigins = if ($ChromeExtensionId) {
    @("chrome-extension://$ChromeExtensionId/")
} else {
    @("chrome-extension://REPLACE_WITH_YOUR_EXTENSION_ID/")
}
$chromeManifest = @{
    name = "com.penvault.host"
    description = "PenVault offline native messaging host"
    path = $HostExe
    type = "stdio"
    allowed_origins = $chromeOrigins
} | ConvertTo-Json -Depth 4

$chromePath = Join-Path $ManifestDir "com.penvault.host.chrome.json"
Set-Content -Path $chromePath -Value $chromeManifest -Encoding UTF8

# Firefox manifest
$ffManifest = @{
    name = "com.penvault.host"
    description = "PenVault offline native messaging host"
    path = $HostExe
    type = "stdio"
    allowed_extensions = @("penvault@offline.local")
} | ConvertTo-Json -Depth 4

$ffPath = Join-Path $ManifestDir "com.penvault.host.firefox.json"
Set-Content -Path $ffPath -Value $ffManifest -Encoding UTF8

$regTargets = @(
    @{ Path = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.penvault.host"; Manifest = $chromePath },
    @{ Path = "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.penvault.host"; Manifest = $chromePath },
    @{ Path = "HKCU:\Software\Mozilla\NativeMessagingHosts\com.penvault.host"; Manifest = $ffPath }
)

foreach ($t in $regTargets) {
    New-Item -Path $t.Path -Force | Out-Null
    Set-ItemProperty -Path $t.Path -Name "(Default)" -Value $t.Manifest
    Write-Host "Registered $($t.Path) -> $($t.Manifest)"
}
