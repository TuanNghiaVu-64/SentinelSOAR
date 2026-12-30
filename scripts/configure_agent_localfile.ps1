# Safe elevated PowerShell helper to add the JSONL replay <localfile> entry
# to C:\Program Files (x86)\ossec-agent\ossec.conf without touching existing blocks.
# Run from an Administrator PowerShell prompt.

$ErrorActionPreference = "Stop"

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) {
    throw "Please run this script from an elevated (Run as Administrator) PowerShell prompt."
}

$ConfPath = "C:\Program Files (x86)\ossec-agent\ossec.conf"
$IngestFile = "C:\Projects\wazuh-soar\ingest\sysmon_replay.jsonl"
$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$BackupDir = "C:\Projects\wazuh-soar\backups"
New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
$BackupPath = Join-Path $BackupDir "ossec.conf.bak.$Timestamp"

if (-not (Test-Path $IngestFile)) {
    New-Item -ItemType File -Path $IngestFile -Force | Out-Null
}

# 1. Back up the original configuration
Copy-Item -Path $ConfPath -Destination $BackupPath -Force
Write-Host "Backup created at: $BackupPath"

# 2. Check if already configured (idempotent)
$Raw = Get-Content -Path $ConfPath -Raw -Encoding UTF8
if ($Raw -match [regex]::Escape($IngestFile)) {
    Write-Host "Ingest file is already configured in ossec.conf. No changes made."
    exit 0
}

# 3. Insert a single <localfile> block before </ossec_config>
$Snippet = @"
  <!-- SOAR Phase 2: Historical Sysmon JSONL replay (separate from live eventchannel) -->
  <localfile>
    <log_format>json</log_format>
    <location>$IngestFile</location>
  </localfile>

</ossec_config>
"@

$Idx = $Raw.LastIndexOf("</ossec_config>")
if ($Idx -lt 0) {
    throw "Could not find closing </ossec_config> tag in $ConfPath"
}
$Updated = $Raw.Substring(0, $Idx) + $Snippet + $Raw.Substring($Idx + "</ossec_config>".Length)

# 4. Validate XML before writing to ossec.conf
$TempPath = Join-Path $env:TEMP "ossec.conf.candidate.xml"
Set-Content -Path $TempPath -Value $Updated -Encoding UTF8 -NoNewline
try {
    [xml]$null = "<root>$Updated</root>"
    Write-Host "XML syntax validation passed."
} catch {
    throw "XML validation FAILED; ossec.conf was NOT modified. Error: $_"
}

# 5. Write updated config and restart WazuhSvc with automatic rollback on failure
try {
    Copy-Item -Path $TempPath -Destination $ConfPath -Force
    Restart-Service -Name WazuhSvc -Force
    Start-Sleep -Seconds 3
    $Svc = Get-Service -Name WazuhSvc
    if ($Svc.Status -ne "Running") {
        throw "WazuhSvc status is $($Svc.Status) after restart"
    }
    Write-Host "WazuhSvc restarted successfully and is Running."
} catch {
    Write-Warning "Restart failed! Restoring backup from $BackupPath"
    Copy-Item -Path $BackupPath -Destination $ConfPath -Force
    Restart-Service -Name WazuhSvc -Force
    throw "Rolled back ossec.conf due to error: $_"
} finally {
    Remove-Item -Path $TempPath -Force -ErrorAction SilentlyContinue
}
