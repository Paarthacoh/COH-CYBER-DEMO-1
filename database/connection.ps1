function Get-SentinelDatabaseConnection {
    param([string]$ProjectRoot = (Split-Path -Parent $PSScriptRoot))

    $databaseUrl = $env:DATABASE_URL
    if (-not $databaseUrl) {
        $envFile = Join-Path $ProjectRoot 'backend\.env'
        if (-not (Test-Path -LiteralPath $envFile)) {
            throw "Set DATABASE_URL or create $envFile first."
        }
        $databaseLine = Get-Content -LiteralPath $envFile | Where-Object { $_ -match '^DATABASE_URL=' } | Select-Object -First 1
        if (-not $databaseLine) { throw 'DATABASE_URL was not found in backend\.env.' }
        $databaseUrl = $databaseLine.Substring('DATABASE_URL='.Length).Trim().Trim('"')
    }

    try { $uri = [Uri]$databaseUrl } catch { throw 'DATABASE_URL must be a valid postgresql:// connection URL.' }
    if ($uri.Scheme -notin @('postgres', 'postgresql') -or -not $uri.Host) {
        throw 'DATABASE_URL must use postgresql:// and include a host.'
    }
    $credentials = $uri.UserInfo.Split(':', 2)
    if ($credentials.Count -ne 2) { throw 'DATABASE_URL must include a username and password.' }
    $databaseName = [Uri]::UnescapeDataString($uri.AbsolutePath.TrimStart('/'))
    if (-not $databaseName) { throw 'DATABASE_URL must include a database name.' }
    $databasePort = $uri.Port
    if ($databasePort -lt 1) { $databasePort = 5432 }

    $env:PGPASSWORD = [Uri]::UnescapeDataString($credentials[1])
    return [PSCustomObject]@{
        Host = $uri.Host
        Port = $databasePort
        Username = [Uri]::UnescapeDataString($credentials[0])
        Database = $databaseName
    }
}

function Get-PostgresToolPath {
    param([Parameter(Mandatory)][string]$Name)
    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    $defaultPath = Join-Path $env:ProgramFiles "PostgreSQL\18\bin\$Name.exe"
    if (Test-Path -LiteralPath $defaultPath) { return $defaultPath }
    throw "$Name was not found. Add PostgreSQL's bin folder to PATH or install PostgreSQL 18."
}
