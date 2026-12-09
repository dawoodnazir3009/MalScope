param(
    [string]$AdminUser = 'root',
    [string]$MySql = 'C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe'
)

$ErrorActionPreference = 'Stop'
$backend = Join-Path $PSScriptRoot 'backend'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) {
    throw 'Install the backend dependencies in the project .venv first.'
}
if (-not (Test-Path -LiteralPath $MySql)) {
    throw 'Pass the full path to mysql.exe with -MySql.'
}
$service = Get-Service -Name MySQL80 -ErrorAction SilentlyContinue
if ($null -ne $service -and $service.Status -ne 'Running') {
    throw 'Start the MySQL80 Windows service from Services, then rerun this script.'
}

Push-Location -LiteralPath $backend
try {
    $config = if (Test-Path -LiteralPath '.env') { Get-Content -LiteralPath '.env' -Raw } else { '' }
    if ($config -match '(?m)^DATABASE_URL=mysql\+aiomysql://[^\r\n]+/malscope_history\?charset=utf8mb4\s*$') {
        & $python -m alembic upgrade head
        if ($LASTEXITCODE -ne 0) { throw 'Could not update the existing MySQL schema.' }
        return
    }

    $credentials = & $python -c "import secrets; print(secrets.token_hex(8)); print(secrets.token_hex(32)); print(secrets.token_hex(32))"
    if ($LASTEXITCODE -ne 0 -or $credentials.Count -ne 3) { throw 'Credential generation failed.' }
    $appUser = "malscope_$($credentials[0])"
    $appPassword = $credentials[1]
    $jwtSecret = $credentials[2]
    $databaseUrl = "mysql+aiomysql://${appUser}:${appPassword}@127.0.0.1:3306/malscope_history?charset=utf8mb4"
    $sql = @"
CREATE DATABASE IF NOT EXISTS malscope_history CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE USER '$appUser'@'127.0.0.1' IDENTIFIED BY '$appPassword';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, DROP, INDEX, REFERENCES ON malscope_history.* TO '$appUser'@'127.0.0.1';
"@
    Write-Output "Enter the MySQL password for $AdminUser when prompted."
    $sql | & $MySql --protocol=TCP --host=127.0.0.1 --port=3306 --user=$AdminUser --password --batch
    if ($LASTEXITCODE -ne 0) { throw 'MySQL provisioning failed. The MalScope configuration was preserved.' }

    $previousUrl = $env:DATABASE_URL
    $previousSecret = $env:JWT_SECRET
    try {
        $env:DATABASE_URL = $databaseUrl
        $env:JWT_SECRET = $jwtSecret
        & $python -m alembic upgrade head
        if ($LASTEXITCODE -ne 0) { throw 'Migration failed. The MalScope configuration was preserved.' }
    }
    finally {
        $env:DATABASE_URL = $previousUrl
        $env:JWT_SECRET = $previousSecret
    }
    $otherSettings = $config -split '\r?\n' | Where-Object { $_ -and $_ -notmatch '^\s*(?:DATABASE_URL|JWT_SECRET|INLINE_JOBS)\s*=' }
    $newConfig = @($otherSettings) + @("DATABASE_URL=$databaseUrl", "JWT_SECRET=$jwtSecret", 'INLINE_JOBS=true')
    $temporary = Join-Path $backend ".env.malscope-$([guid]::NewGuid().ToString('N')).tmp"
    [System.IO.File]::WriteAllLines($temporary, [string[]]$newConfig, [System.Text.UTF8Encoding]::new($false))
    if (Test-Path -LiteralPath '.env') {
        [System.IO.File]::Replace($temporary, (Join-Path $backend '.env'), [NullString]::Value)
    } else {
        Move-Item -LiteralPath $temporary -Destination (Join-Path $backend '.env')
    }
    Write-Output 'MalScope is configured for malscope_history. Restart the portal and create your first account.'
}
finally {
    Pop-Location
}
