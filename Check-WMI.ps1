
# WMI-Detect.ps1 (parameter-less, RMM-friendly)

# ---------------------------
# Config via environment
# ---------------------------
$ExpectedText     = $env:ExpectedText
if ([string]::IsNullOrWhiteSpace($ExpectedText)) { $ExpectedText = "ERROR: Invalid class" }

$MaxRetries       = [int]$env:Retries
if ($MaxRetries -le 0) { $MaxRetries = 1 }

$EventSource      = $env:EventSource
if ([string]::IsNullOrWhiteSpace($EventSource)) { $EventSource = "WMI-Health-Monitor" }

$MaxLogAgeMinutes = [int]$env:MaxLogAgeMinutes
if ($MaxLogAgeMinutes -le 0) { $MaxLogAgeMinutes = 60 }

# ---------------------------
# Helpers
# ---------------------------
function Write-Log {
    param([string]$Message,[string]$EntryType="Information",[int]$EventId=1000)
    try {
        if (-not (Get-EventLog -LogName Application -Source $EventSource -ErrorAction SilentlyContinue)) {
            New-EventLog -LogName Application -Source $EventSource -ErrorAction SilentlyContinue | Out-Null
        }
        Write-EventLog -LogName Application -Source $EventSource -EntryType $EntryType -EventId $EventId -Message $Message
    } catch { }
    Write-Output "[$EntryType] $Message"
}

function Test-ServiceState {
    $svcNames = @("Winmgmt","RpcSs","DcomLaunch")
    $bad = @()
    foreach ($n in $svcNames) {
        $svc = Get-Service -Name $n -ErrorAction SilentlyContinue
        if (-not $svc -or $svc.Status -ne 'Running') { $bad += $n }
    }
    return $bad
}

function Test-WmiCoreClasses {
    $results = @()
    $errors  = @()
    $tests = @(
        @{ Name="Win32_OperatingSystem"; Script={ Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } },
        @{ Name="Win32_ComputerSystem";  Script={ Get-CimInstance Win32_ComputerSystem  -ErrorAction Stop } },
        @{ Name="Win32_Service";         Script={ Get-CimInstance Win32_Service -Filter "Name='Winmgmt'" -ErrorAction Stop } }
    )
    foreach ($t in $tests) {
        try { $null = & $t.Script; $results += $t.Name }
        catch { $errors += $t.Name }
    }
    [pscustomobject]@{ Success=$results; Failed=$errors }
}

function Get-WmiRepositoryStatus {
    try {
        $out = & winmgmt /verifyrepository 2>&1
        if ($out -match "inconsistent") { return "Inconsistent" }
        elseif ($out -match "consistent") { return "Consistent" }
        else { return "Unknown" }
    } catch { return "Unknown" }
}

# --- Event filter (updated to exclude harmless cancel events) ---
function Get-HarmfulWmiActivityEvents {
    # Only return events that are meaningful indicators of WMI corruption:
    # - "Invalid class" text OR ResultCode 0x80041010 (WBEM_E_INVALID_CLASS)
    # - Exclude ResultCode 0x80041032 (WBEM_E_CALL_CANCELLED)
    # - Exclude routine CreateInstanceEnum noise
    
    # Determine OS product type (1=Workstation, 2=DC, 3=Server)
    $productType = 0
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $productType = [int]$os.ProductType
    } catch {
        # If we can't detect, assume workstation for safety (less aggressive)
        $productType = 1
    }
    $isWorkstation = ($productType -eq 1)
    
    $log    = "Microsoft-Windows-WMI-Activity/Operational"
    $window = (Get-Date).AddMinutes(-1 * $MaxLogAgeMinutes)
    try {
        $events = Get-WinEvent -LogName $log -ErrorAction Stop |
                  Where-Object { $_.TimeCreated -ge $window -and $_.LevelDisplayName -eq 'Error' }

        $harmful = @()
        foreach ($e in $events) {
            $msg = $e.Message

            # Skip harmless cancel events and routine enumerations
            if ($msg -match '0x80041032') { continue }                  # WBEM_E_CALL_CANCELLED
            if ($msg -match 'CreateInstanceEnum') { continue }          # routine enumeration
            if ($msg -match '0x80041002') { continue }       # WBEM_E_NOT_FOUND (expected in MDM)
            if ($msg -match '0x80041002') { continue }       # WBEM_E_NOT_FOUND (expected in MDM)
            if ($msg -match 'ROOT\\cimv2\\mdm') { continue } # MDM provider noise
            
            
            # Conditionally ignore server-only class on workstations
            if ($isWorkstation -and ($msg -match 'Win32_ServerFeature')) { continue }
            
            # Keep invalid-class indicators
            $isInvalidClass = ($msg -match 'Invalid class' -or $msg -match '0x80041010') # WBEM_E_INVALID_CLASS
            if ($isInvalidClass) { $harmful += $e }
        }
        return $harmful
    } catch { return @() }
}

function Detect-InvalidClassOnce {
    # 1) systeminfo text
    try {
        $sys = & systeminfo 2>&1
        if ($sys -match [Regex]::Escape($ExpectedText)) { return $true }
    } catch { }

    # 2) CIM core probes
    $invalid = $false
    foreach ($name in @("Win32_OperatingSystem","Win32_ComputerSystem")) {
        try { $null = Get-CimInstance -ClassName $name -ErrorAction Stop }
        catch {
            $m = $_.Exception.Message
            if ($m -match "Invalid class") { $invalid = $true }
        }
    }

    # 3) WMIC fallback
    try {
        $wmic = & wmic os get caption 2>&1
        if ($wmic -match "Invalid class") { $invalid = $true }
    } catch { }

    return $invalid
}

# ---------------------------
# Main detection with retries
# ---------------------------
$invalidDetected = $false
for ($i=1; $i -le $MaxRetries; $i++) {
    if (Detect-InvalidClassOnce) { $invalidDetected = $true; break }
    Start-Sleep -Seconds 2
}

$badSvcs = Test-ServiceState
$probe   = Test-WmiCoreClasses
$repo    = Get-WmiRepositoryStatus
$harmfulEvents = Get-HarmfulWmiActivityEvents

if ($invalidDetected -or ($harmfulEvents.Count -gt 0)) {
    Write-Log "WMI Invalid Class detected (ExpectedText='$ExpectedText'). Services: $($badSvcs -join ', ') Repo: $repo HarmfulEvents: $($harmfulEvents.Count)." "Error" 1010
    write-host '<-Start Result->'
    write-host "RESULT=WMI Invalid Class detected (ExpectedText='$ExpectedText'). Services: $($badSvcs -join ', ') Repo: $repo HarmfulEvents: $($harmfulEvents.Count)." "Error"
    write-host '<-End Result->'
    exit 1
}

# If not invalid class, decide health based on other signals
if ($badSvcs.Count -gt 0 -or $probe.Failed.Count -gt 0 -or $repo -eq "Inconsistent") {
    Write-Log "WMI unhealthy but not Invalid Class. Services:$($badSvcs -join ', ') Failed:$($probe.Failed -join ', ') Repo:$repo." "Error" 1011
    write-host '<-Start Result->'
    write-host "RESULT=WMI unhealthy but not Invalid Class. Services:$($badSvcs -join ', ') Failed:$($probe.Failed -join ', ') Repo:$repo." "Error"
    write-host '<-End Result->'
    exit 1
}

Write-Log "WMI healthy. Probes OK: $($probe.Success -join ', '). Repository: $repo." "Information" 1013
write-host '<-Start Result->'
write-host "RESULT=WMI healthy. Probes OK: $($probe.Success -join ', '). Repository: $repo." "Information"
write-host '<-End Result->'
exit 0 #Success

