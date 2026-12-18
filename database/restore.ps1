param(
    [Parameter(Mandatory)][string]$BackupFile
)

. (Join-Path $PSScriptRoot 'connection.ps1')
if (-not (Test-Path -LiteralPath $BackupFile -PathType Leaf)) { throw "Backup file not found: $BackupFile" }
$connection = Get-SentinelDatabaseConnection
$pgRestore = Get-PostgresToolPath 'pg_restore'
Write-Warning "This replaces matching objects in '$($connection.Database)' using the selected backup. Prefer restoring into a separate empty database first."
$confirmation = Read-Host "Type RESTORE to continue"
if ($confirmation -cne 'RESTORE') { throw 'Restore cancelled.' }
try {
    & $pgRestore --host $connection.Host --port $connection.Port --username $connection.Username --dbname $connection.Database --clean --if-exists --no-owner $BackupFile
    if ($LASTEXITCODE -ne 0) { throw "pg_restore failed with exit code $LASTEXITCODE." }
    Write-Output "Restore completed from: $BackupFile"
} finally {
    Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
}
