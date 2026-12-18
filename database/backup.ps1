param(
    [string]$OutputDirectory = (Join-Path (Split-Path -Parent $PSScriptRoot) 'backups')
)

. (Join-Path $PSScriptRoot 'connection.ps1')
$connection = Get-SentinelDatabaseConnection
$pgDump = Get-PostgresToolPath 'pg_dump'
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupFile = Join-Path $OutputDirectory "sentinel-intel-$stamp.dump"
try {
    & $pgDump --host $connection.Host --port $connection.Port --username $connection.Username --dbname $connection.Database --format=custom --no-owner --file $backupFile
    if ($LASTEXITCODE -ne 0) { throw "pg_dump failed with exit code $LASTEXITCODE." }
    Write-Output "Backup created: $backupFile"
} finally {
    Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
}
