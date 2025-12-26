<#
Repair-WMI.ps1
pellis@cmitsolutions.com
2025.12.26.001

Runs remediation after check fails with invalid class

#>
# ---------------------------
# Config via environment
# ---------------------------
$ExpectedText     = $env:ExpectedText
if ([string]::IsNullOrWhiteSpace($ExpectedText)) { $ExpectedText = "ERROR: Invalid class" }

$MaxRetries       = [int]($env:Retries)
if ($MaxRetries -le 0) { $MaxRetries = 1 }

$EventSource      = $env:EventSource
if ([string]::IsNullOrWhiteSpace($EventSource)) { $EventSource = "WMI-InvalidClass-Remediation" }

$MaxLogAgeMinutes = [int]($env:MaxLogAgeMinutes)
if ($MaxLogAgeMinutes -le 0) { $MaxLogAgeMinutes = 60 }

# ---------------------------
# Helpers
# ---------------------------
function Write-Log {
    param([string]$Message,[string]$EntryType="Information",[int]$EventId=2000)
    try {
        if (-not (Get-EventLog -LogName Application -Source $EventSource -ErrorAction SilentlyContinue)) {
            New-EventLog -LogName Application -Source $EventSource -ErrorAction SilentlyContinue | Out-Null
        }
        Write-EventLog -LogName Application -Source $EventSource -EntryType $EntryType -EventId $EventId -Message $Message
    } catch { }
    Write-Output "[$EntryType] $Message"
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Detect-InvalidClassOnce {
    try {
        $sys = & systeminfo 2>&1
        if ($sys -match [regex]::Escape($ExpectedText)) { return $true }
    } catch { }

    $invalid = $false
    foreach ($name in @("Win32_OperatingSystem","Win32_ComputerSystem")) {
        try { $null = Get-CimInstance -ClassName $name -ErrorAction Stop }
        catch {
            $m = $_.Exception.Message
            if ($m -match "Invalid class") { $invalid = $true }
        }
    }

    try {
        $wmic = & wmic os get caption 2>&1
        if ($wmic -match "Invalid class") { $invalid = $true }
    } catch { }

    return $invalid
}

function Validate-HealthyAfterRepair {
    try {
        $sys = & systeminfo 2>&1
        if ($sys -match [regex]::Escape($ExpectedText)) { return $false }
    } catch { }

    try {
        $null = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $null = Get-CimInstance Win32_ComputerSystem  -ErrorAction Stop
        $null = Get-CimInstance Win32_Service -Filter "Name='Winmgmt'" -ErrorAction Stop
    } catch { return $false }

    # Context info
    try {
        $log = "Microsoft-Windows-WMI-Activity/Operational"
        $window = (Get-Date).AddMinutes(-1 * $MaxLogAgeMinutes)
        $errs = (Get-WinEvent -LogName $log -ErrorAction SilentlyContinue |
                 Where-Object { $_.TimeCreated -ge $window -and $_.LevelDisplayName -eq 'Error' })
        Write-Log "Validation OK. Recent WMI-Activity errors in last $MaxLogAgeMinutes minutes: $($errs.Count)." "Information" 2102
    } catch { }

    return $true
}

function Invoke-WmiRepair {
    # Matches the method in Technicians channel notes. [1](https://fullercomputer.sharepoint.com/sites/Administration/_layouts/15/Doc.aspx?sourcedoc=%7B43BF4AF3-6868-489A-BE43-D0FB503FAC54%7D&file=AOC%20Change%20Management%20Procedures%20Policy.docx&action=default&mobileredirect=true&DefaultItemOpen=1)
    $wbem = Join-Path $env:SystemRoot "System32\wbem"
    if (-not (Test-Path $wbem)) { throw "WBEM folder not found: $wbem" }

    Write-Log "Starting WMI remediation (MOF/MFL recompile, DLL re-registration, WMI restart, GP refresh)..." "Warning" 2100

    Push-Location $wbem
    try {
        $mofs = Get-ChildItem -Filter *.mof -ErrorAction SilentlyContinue
        $mfls = Get-ChildItem -Filter *.mfl -ErrorAction SilentlyContinue
        foreach ($f in $mofs + $mfls) { & mofcomp $f.FullName | Out-Null }

        $dlls = Get-ChildItem -Filter *.dll -ErrorAction SilentlyContinue
        foreach ($d in $dlls) { & regsvr32.exe /s $d.FullName }

        & net stop winmgmt /y | Out-Null
        & net start winmgmt     | Out-Null

        & gpupdate /force | Out-Null
    } finally {
        Pop-Location
    }
    Write-Log "WMI remediation routine completed. Running validation..." "Information" 2101
}

# ---------------------------
# Main
# ---------------------------
if (-not (Test-Admin)) {
    Write-Log "Remediation requires administrative privileges. Run under SYSTEM or as local admin." "Error" 2099
    exit 1
}

# Confirm Invalid Class before doing anything
$invalidDetected = $false
for ($i=1; $i -le $MaxRetries; $i++) {
    if (Detect-InvalidClassOnce) { $invalidDetected = $true; break }
    Start-Sleep -Seconds 2
}

if (-not $invalidDetected) {
    Write-Log "No Invalid Class condition found. Remediation not executed." "Information" 2001
    exit 0
}

try {
    Invoke-WmiRepair
    if (Validate-HealthyAfterRepair) {
        Write-Log "WMI repaired successfully. Invalid Class cleared." "Information" 2003
        exit 0
    } else {
        Write-Log "Remediation attempted but validation failed. Invalid Class persists." "Error" 2004
        exit 2
    }
} catch {
    Write-Log "Remediation failed: $($_.Exception.Message)" "Error" 2005
    exit 1
}
