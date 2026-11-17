# ============================================================
# Applies one or more registry settings to every real user SID
# under HKEY_USERS across a list of remote computers.
#
# - Reads computer list from C:\AdminTools\Input\in.txt
# - Skips well-known / built-in accounts.
# - Creates ps sessions with -NoMachineProfile
# - Shows a preview of every change
#
# TO CHANGE WHAT GETS SET: edit the $RegSettings block below.
# ============================================================

# --- Configuration ---
$inputFile = "C:\AdminTools\Input\in.txt"

# --- Registry settings to apply (edit these) ---------------
# Each entry is one value written under HKEY_USERS\<SID>\SubPath.
#   SubPath      : path relative to the user's hive root
#   ValueName    : the registry value name
#   Value        : the data to write
#   PropertyType : DWord | QWord | String (REG_SZ) | ExpandString | MultiString | Binary

$RegSettings = @(
    [PSCustomObject]@{
        SubPath      = "software\policies\Microsoft\office\common\clienttelemetry"
        ValueName    = "SendTelemetry"
        Value        = 3
        PropertyType = "DWord"
    }

    # [PSCustomObject]@{
    #     SubPath      = "Software\Microsoft\Windows\CurrentVersion\WinTrust\Trust Providers\Software Publishing"
    #     ValueName    = "State"
    #     Value        = 0x23C00
    #     PropertyType = "DWord"
    # }

)

# -----------------------------------------------------------

if (-not (Test-Path -Path $inputFile)) {
    Write-Error "Input file not found: $inputFile"
    return
}

$computers = Get-Content -Path $inputFile |
ForEach-Object { $_.Trim() } |
Where-Object { $_ -and ($_ -notlike '#*') }

if (-not $computers) {
    Write-Error "No computer names found in $inputFile"
    return
}

Write-Host "Loaded $($computers.Count) computer(s) from $inputFile" -ForegroundColor Green

function Format-RegValueForDisplay {
    param($Value, $PropertyType)

    if ($PropertyType -in @('DWord', 'QWord')) {
        return ("{0} (0x{1:X})" -f $Value, [int64]$Value)
    }
    return "$Value"
}

Write-Host ""
Write-Host "================ CHANGE PREVIEW ================" -ForegroundColor Yellow
Write-Host "The following will be applied to every real user SID under" -ForegroundColor Yellow
Write-Host "HKEY_USERS on $($computers.Count) computer(s):" -ForegroundColor Yellow
Write-Host ""

$RegSettings | ForEach-Object {
    [PSCustomObject]@{
        HivePath  = "HKEY_USERS\<SID>\$($_.SubPath)"
        ValueName = $_.ValueName
        Value     = Format-RegValueForDisplay -Value $_.Value -PropertyType $_.PropertyType
        Type      = $_.PropertyType
    }
} | Format-List

Write-Host "Target computers:" -ForegroundColor Yellow
$computers | ForEach-Object { Write-Host "  - $_" }
Write-Host ""
Write-Host "===============================================" -ForegroundColor Yellow

$confirmation = Read-Host "Type YES to apply these changes (anything else aborts)"
if ($confirmation -ne 'YES') {
    Write-Host "Aborted. No changes were made." -ForegroundColor Red
    return
}

$scriptBlock = {
    param($RegSettings)

    # deny-list of well-known SIDs to skip
    $wellKnownSids = @(
        ".DEFAULT",        # Default user profile hive
        "S-1-5-18",        # Local System
        "S-1-5-19",        # Local Service
        "S-1-5-20"         # Network Service
    )

    $results = @()

    # Enumerate every SID currently loaded in HKEY_USERS
    $sids = Get-ChildItem -Path "Registry::HKEY_USERS" -ErrorAction SilentlyContinue |
    Select-Object -ExpandProperty PSChildName

    foreach ($sid in $sids) {

        # --- Filtering ---

        # Skip the "_Classes" subhives (duplicate/COM hives)
        if ($sid -like "*_Classes") { continue }

        # Skip explicitly listed well-known accounts
        if ($wellKnownSids -contains $sid) { continue }

        # Only process domain/local user SIDs (S-1-5-21-...)
        if ($sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$' -and
            $sid -notmatch '^S-1-5-80-\d+-\d+-\d+-\d+-\d+$') { continue }

        # Apply each configured setting for this SID
        foreach ($setting in $RegSettings) {

            $fullPath = "Registry::HKEY_USERS\$sid\$($setting.SubPath)"

            try {
                if (-not (Test-Path -Path $fullPath)) {
                    New-Item -Path $fullPath -Force -ErrorAction Stop | Out-Null
                }

                New-ItemProperty -Path $fullPath `
                    -Name $setting.ValueName `
                    -Value $setting.Value `
                    -PropertyType $setting.PropertyType `
                    -Force `
                    -ErrorAction Stop | Out-Null

                $results += [PSCustomObject]@{
                    Computer  = $env:COMPUTERNAME
                    SID       = $sid
                    ValueName = $setting.ValueName
                    Status    = "Success"
                    Value     = $setting.Value
                }
            }
            catch {
                $results += [PSCustomObject]@{
                    Computer  = $env:COMPUTERNAME
                    SID       = $sid
                    ValueName = $setting.ValueName
                    Status    = "Failed: $($_.Exception.Message)"
                    Value     = $null
                }
            }
        }
    }

    return $results
}

$so = New-PSSessionOption -NoMachineProfile

$allResults = foreach ($computer in $computers) {

    Write-Host "Processing $computer..." -ForegroundColor Cyan

    $targetHostName = ($computer -split '\.')[0]
    $isLocalComputer = $computer -in @('.', 'localhost', '127.0.0.1', '::1') -or
    $targetHostName -ieq $env:COMPUTERNAME

    if (-not $isLocalComputer -and
        -not (Test-Connection -ComputerName $computer -Count 1 -Quiet)) {
        Write-Warning "$computer is unreachable. Skipping."
        [PSCustomObject]@{
            Computer  = $computer
            SID       = "N/A"
            ValueName = "N/A"
            Status    = "Unreachable"
            Value     = $null
        }
        continue
    }

    $session = $null
    try {
        if ($isLocalComputer) {
            & $scriptBlock -RegSettings $RegSettings
        }
        else {
            $session = New-PSSession -ComputerName $computer -SessionOption $so -ErrorAction Stop

            Invoke-Command -Session $session `
                -ScriptBlock $scriptBlock `
                -ArgumentList (, $RegSettings) `
                -ErrorAction Stop
        }
    }
    catch {
        Write-Warning "Failed on $computer : $($_.Exception.Message)"
        [PSCustomObject]@{
            Computer  = $computer
            SID       = "N/A"
            ValueName = "N/A"
            Status    = "Connection/Execution Error: $($_.Exception.Message)"
            Value     = $null
        }
    }
    finally {
        if ($session) {
            Remove-PSSession -Session $session -ErrorAction SilentlyContinue
        }
    }
}

# --- summary ---
$allResults | Format-Table -AutoSize

# export results to CSV
# $allResults | Export-Csv -Path "C:\Temp\HkcuRemediationResults.csv" -NoTypeInformation
