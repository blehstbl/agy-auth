param(
    [string]$OfficialCLI = (Join-Path $env:LOCALAPPDATA 'agy\bin\agy.exe'),
    [string]$ProfilePath = $PROFILE.CurrentUserCurrentHost
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $OfficialCLI -PathType Leaf)) { throw 'Official Antigravity CLI executable not found.' }
if ([string]::IsNullOrWhiteSpace($ProfilePath)) { throw 'PowerShell profile path is unavailable.' }
$marker = '# BEGIN agy-auth separate CLI'
$existing = if (Test-Path -LiteralPath $ProfilePath) { [IO.File]::ReadAllText($ProfilePath) } else { '' }
if ($existing.Contains($marker)) { Write-Output 'Separate CLI function is already installed.'; exit 0 }
$escapedCLI = $OfficialCLI.Replace("'", "''")
$block = @'
# BEGIN agy-auth separate CLI
function global:agy {
    $previousFileStorage = $env:AGY_CLI_FORCE_FILE_TOKEN_STORAGE
    try {
        $env:AGY_CLI_FORCE_FILE_TOKEN_STORAGE = '1'
        & '__OFFICIAL_CLI__' @args
    }
    finally {
        if ($null -eq $previousFileStorage) {
            Remove-Item Env:AGY_CLI_FORCE_FILE_TOKEN_STORAGE -ErrorAction SilentlyContinue
        }
        else {
            $env:AGY_CLI_FORCE_FILE_TOKEN_STORAGE = $previousFileStorage
        }
    }
}
# END agy-auth separate CLI
'@
$block = $block.Replace('__OFFICIAL_CLI__', $escapedCLI)
$parentPath = Split-Path -Parent $ProfilePath
New-Item -ItemType Directory -Path $parentPath -Force | Out-Null
if (Test-Path -LiteralPath $ProfilePath) {
    Copy-Item -LiteralPath $ProfilePath -Destination ($ProfilePath + '.agy-auth-backup-' + (Get-Date -Format 'yyyyMMddHHmmssfff'))
}
[IO.File]::WriteAllText($ProfilePath, $existing + "`r`n" + $block + "`r`n", (New-Object Text.UTF8Encoding($true)))
Write-Output "Installed separate CLI function in $ProfilePath. Open a new PowerShell window to use it."
