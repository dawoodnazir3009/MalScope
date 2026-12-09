param(
    [Parameter(Mandatory)][string]$HostUrl,
    [string]$Certificate,
    [string]$EvidenceDirectory,
    [string]$DownloadDirectory,
    [string]$TokenFile
)

$ErrorActionPreference = 'Stop'
$certificatePath = if ($Certificate) { (Resolve-Path -LiteralPath $Certificate).Path }
$evidencePath = if ($EvidenceDirectory) { (Resolve-Path -LiteralPath $EvidenceDirectory).Path }
$downloadPath = if ($DownloadDirectory) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DownloadDirectory)
} else {
    try {
        $downloads = (New-Object -ComObject Shell.Application).NameSpace('shell:Downloads')
        if ($downloads) { Join-Path $downloads.Self.Path 'MalScope-Quarantine' }
    } catch {
        Join-Path $env:USERPROFILE 'Downloads\MalScope-Quarantine'
    }
}
$tokenPath = if ($TokenFile) {
    (Resolve-Path -LiteralPath $TokenFile).Path
} else {
    Join-Path $PSScriptRoot 'token.txt'
}
$previousToken = $env:FLARE_WORKER_TOKEN
Push-Location -LiteralPath $PSScriptRoot
try {
    if ($TokenFile -or (Test-Path -LiteralPath $tokenPath -PathType Leaf)) {
        $token = ([string](Get-Content -LiteralPath $tokenPath -Raw)).Trim()
        if ($token.Length -lt 32 -or $token -match '\s') {
            throw 'The token file must contain a single worker token of at least 32 characters.'
        }
        $env:FLARE_WORKER_TOKEN = $token
    } elseif (-not $previousToken) {
        $secret = Read-Host 'FLARE worker token' -AsSecureString
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
        try {
            $env:FLARE_WORKER_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
        }
        finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
        }
    }
    $python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
        throw 'Create the worker virtual environment before starting FLARE.'
    }
    & $python -c "import importlib.util; raise SystemExit(0 if importlib.util.find_spec('psutil') else 1)"
    if ($LASTEXITCODE -ne 0) {
        $wheelhouse = Join-Path (Split-Path -Parent $PSScriptRoot) 'wheelhouse'
        $wheel = Get-ChildItem -LiteralPath $wheelhouse -Filter 'psutil-*.whl' -File -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($wheel) {
            & $python -m pip install --no-index --no-deps $wheel.FullName
        }
        if (-not $wheel -or $LASTEXITCODE -ne 0) {
            Write-Warning 'psutil is missing. Sample analysis can continue, but FLARE Monitor needs this dependency.'
        }
    }
    $workerArguments = @('-m', 'app.flare_worker', '--host', $HostUrl)
    if ($certificatePath) { $workerArguments += @('--ca', $certificatePath) }
    if ($evidencePath) { $workerArguments += @('--evidence', $evidencePath) }
    if ($downloadPath) { $workerArguments += @('--downloads', $downloadPath) }
    & $python @workerArguments
    exit $LASTEXITCODE
}
finally {
    $env:FLARE_WORKER_TOKEN = $previousToken
    Pop-Location
}
