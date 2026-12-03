<#
.SYNOPSIS
    MailSentra Automated PostgreSQL Backup Script (Windows PowerShell)
.DESCRIPTION
    Runs pg_dump (custom format), validates archive integrity via pg_restore --list,
    computes SHA-256 checksum, and prunes old backups. Encrypt output with GPG/BitLocker/KMS
    and store keys separately from BackupDir.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$DatabaseUrl,
    [string]$BackupDir = "C:\Backups\MailSentra",
    [int]$RetentionDays = 30
)

$ErrorActionPreference = "Stop"
$PgUri = $DatabaseUrl -replace "^postgresql\+asyncpg://", "postgresql://"
$Ts = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")

New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
$DumpFile = Join-Path $BackupDir "mailsentra_$Ts.dump"

& pg_dump --format=custom --no-owner --no-privileges --file="$DumpFile" "$PgUri"
if ($LASTEXITCODE -ne 0) { throw "pg_dump failed with exit code $LASTEXITCODE" }

& pg_restore --list "$DumpFile" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "pg_restore integrity check failed with exit code $LASTEXITCODE" }

$Hash = (Get-FileHash -Path $DumpFile -Algorithm SHA256).Hash
"$Hash  $(Split-Path $DumpFile -Leaf)" | Set-Content -Path "$DumpFile.sha256"

Get-ChildItem -Path $BackupDir -Filter "mailsentra_*.dump*" |
    Where-Object { $_.LastWriteTimeUtc -lt (Get-Date).ToUniversalTime().AddDays(-$RetentionDays) } |
    Remove-Item -Force

Write-Output "Backup verified: $DumpFile (SHA256=$Hash)"
