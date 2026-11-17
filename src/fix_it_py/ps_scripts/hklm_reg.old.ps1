# ============================================================
# Applies one or more registry settings to HKEY_LOCAL_MACHINE
# across a list of remote computers.
#
# - Reads computer list from C:\AdminTools\Input\in.txt
# - Creates ps sessions with -NoMachineProfile
# - Shows a preview of every change
#
# TO CHANGE WHAT GETS SET: edit the $RegSettings block below.
# ============================================================

# --- Configuration ---
$inputFile = "C:\AdminTools\Input\in.txt"

# --- Registry settings to apply ---------------
# Each entry is one value written under HKEY_LOCAL_MACHINE\SubPath.
#   SubPath      : path relative to the HKLM hive root
#   ValueName    : the registry value name
#   Value        : the data to write
#   PropertyType : DWord | QWord | String (REG_SZ) | ExpandString | MultiString | Binary

$RegSettings = @(

    [PSCustomObject]@{
        SubPath      = "SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        ValueName    = "ConsentPromptBehaviorUser"
        Value        = 0
        PropertyType = "DWord"
    }

    # [PSCustomObject]@{
    #     SubPath      = "Software\Policies\Microsoft\Windows Defender\Real-Time Protection"
    #     ValueName    = "DisableScriptScanning"
    #     Value        = 0
    #     PropertyType = "DWord"
    # }

    # [PSCustomObject]@{
    #     SubPath      = "Software\Policies\Microsoft\Windows Defender\Scan"
    #     ValueName    = "DisableHeuristics"
    #     Value        = 0
    #     PropertyType = "DWord"
    # }

    # [PSCustomObject]@{ # 1042235 (User control of proxy settings must be disabled)
    #     SubPath      = "Software\Policies\Microsoft\Edge"
    #     ValueName    = "ProxySettings"
    #     Value        = '{"ProxyMode": "pac_script", "ProxyPacMandatory": false, "ProxyPacUrl": "https://global.pac.menlosecurity.com/health-bf03575f22fb/DHA-default.dat"}'
    #     PropertyType = "String"
    # }

    # [PSCustomObject]@{ # Intune Key
    #     SubPath      = "SOFTWARE\Microsoft\Policies\PassportForWork\Biometrics"
    #     ValueName    = "FacialFeaturesUseEnhancedAntiSpoofing"
    #     Value        = 1
    #     PropertyType = "DWord"
    # }

    # [PSCustomObject]@{
    #     SubPath      = "SOFTWARE\Policies\Microsoft\Biometrics\FacialFeatures"
    #     ValueName    = "EnhancedAntiSpoofing"
    #     Value        = 1
    #     PropertyType = "DWord"
    # }

    # [PSCustomObject]@{
    #     SubPath      = "SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules"
    #     ValueName    = "d1e49aac-8f56-4280-b9ba-993a6d77406c"
    #     Value        = "2"
    #     PropertyType = "String"
    # }

    # [PSCustomObject]@{
    #     SubPath      = "SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules"
    #     ValueName    = "e6db77e5-3df2-4cf1-b95a-636979351e5b"
    #     Value        = "2"
    #     PropertyType = "String"
    # }

    # [PSCustomObject]@{
    #     SubPath      = "SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules"
    #     ValueName    = "01443614-cd74-433a-b99e-2ecdc07bfc25"
    #     Value        = "2"
    #     PropertyType = "String"
    # }

    # [PSCustomObject]@{
    #     SubPath      = "SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules"
    #     ValueName    = "26190899-1602-49e8-8b27-eb1d0a1ce869"
    #     Value        = "1"
    #     PropertyType = "String"
    # }

    # [PSCustomObject]@{
    #     SubPath      = "SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules"
    #     ValueName    = "56a863a9-875e-4185-98a7-b882c64b5ce5"
    #     Value        = "1"
    #     PropertyType = "String"
    # }

    # [PSCustomObject]@{
    #     SubPath      = "SOFTWARE\Policies\Microsoft\Edge"
    #     ValueName    = "ManagedSearchEngines"
    #     Value        = '[{"allow_search_engine_discovery":false},{"is_default":true,"name":"Microsoft Bing","keyword":"bing","search_url":"https://www.bing.com/search?q={searchTerms}"},{"name":"Google","keyword":"google","search_url":"https://www.google.com/search?q={searchTerms}"},{"name":"DuckDuckGo","keyword":"duck","search_url":"https://duckduckgo.com/?q={searchTerms}"}]'
    #     PropertyType = "String"
    # }

)

# -----------------------------------------------------------

# --- Read and validate the computer list ---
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
Write-Host "The following will be applied to HKEY_LOCAL_MACHINE on" -ForegroundColor Yellow
Write-Host "$($computers.Count) computer(s):" -ForegroundColor Yellow
Write-Host ""

$RegSettings | ForEach-Object {
    [PSCustomObject]@{
        HivePath  = "HKEY_LOCAL_MACHINE\$($_.SubPath)"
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

# --- executed on each remote machine ---
$scriptBlock = {
    param($RegSettings)

    $results = @()

    foreach ($setting in $RegSettings) {

        $fullPath = "Registry::HKEY_LOCAL_MACHINE\$($setting.SubPath)"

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
                ValueName = $setting.ValueName
                Status    = "Success"
                Value     = $setting.Value
            }
        }
        catch {
            $results += [PSCustomObject]@{
                Computer  = $env:COMPUTERNAME
                ValueName = $setting.ValueName
                Status    = "Failed: $($_.Exception.Message)"
                Value     = $null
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
# $allResults | Export-Csv -Path "C:\Temp\HklmRemediationResults.csv" -NoTypeInformation