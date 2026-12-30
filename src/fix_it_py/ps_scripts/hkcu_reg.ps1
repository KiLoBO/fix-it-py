<#
.SYNOPSIS
    Applies one or more registry settings to every real user and service SID
    currently loaded under HKEY_USERS across local or remote computers, and
    outputs structured JSON results.
#>
[CmdletBinding(DefaultParameterSetName = 'Single')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Single')]
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName,

    [Parameter(Mandatory = $true, ParameterSetName = 'Single')]
    [ValidateNotNullOrEmpty()]
    [string]$SubPath,

    [Parameter(Mandatory = $true, ParameterSetName = 'Single')]
    [ValidateNotNullOrEmpty()]
    [string]$ValueName,

    [Parameter(Mandatory = $true, ParameterSetName = 'Single')]
    [AllowEmptyString()]
    [object]$Value,

    [Parameter(Mandatory = $true, ParameterSetName = 'Single')]
    [ValidateSet('DWord', 'QWord', 'String', 'ExpandString', 'MultiString', 'Binary')]
    [string]$PropertyType,

    [Parameter(Mandatory = $false, ParameterSetName = 'Single')]
    [AllowNull()]
    [string]$RuleId = $null,

    [Parameter(Mandatory = $true, ParameterSetName = 'BatchJson')]
    [ValidateNotNullOrEmpty()]
    [string]$PayloadJson,

    [Parameter(Mandatory = $true, ParameterSetName = 'BatchStdin')]
    [switch]$UseStdin
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$ValidPropertyTypes = @('DWord', 'QWord', 'String', 'ExpandString', 'MultiString', 'Binary')

function Write-JsonResponse {
    param(
        [bool]$Ok,
        [AllowNull()][string]$ErrorMessage = $null,
        [object[]]$Results = @()
    )

    $total = @($Results).Count
    $succeeded = @($Results | Where-Object { $_.status -eq 'success' }).Count
    $failed = @($Results | Where-Object { $_.status -in @('failed', 'connection_error') }).Count
    $unreachable = @($Results | Where-Object { $_.status -eq 'unreachable' }).Count
    $skipped = @($Results | Where-Object { $_.status -eq 'skipped' }).Count

    $normalizedError = if ([string]::IsNullOrEmpty($ErrorMessage)) { $null } else { $ErrorMessage }

    $payload = [ordered]@{
        hive    = 'HKCU'
        ok      = $Ok
        error   = $normalizedError
        summary = [ordered]@{
            total       = $total
            succeeded   = $succeeded
            failed      = $failed
            unreachable = $unreachable
            skipped     = $skipped
        }
        results = @($Results)
    }

    $json = ConvertTo-Json -InputObject $payload -Depth 8 -Compress
    [Console]::Out.WriteLine($json)
}

function Get-ObjProp {
    param(
        [Parameter(Mandatory = $true)]$Object,
        [Parameter(Mandatory = $true)][string[]]$Names
    )

    foreach ($name in $Names) {
        if ($Object -is [System.Collections.IDictionary]) {
            foreach ($key in $Object.Keys) {
                if ([string]$key -ieq $name) {
                    return $Object[$key]
                }
            }
        }
        else {
            $prop = $Object.PSObject.Properties[$name]
            if ($null -ne $prop) {
                return $prop.Value
            }
        }
    }
    return $null
}

function Test-ObjHasProp {
    param(
        [Parameter(Mandatory = $true)]$Object,
        [Parameter(Mandatory = $true)][string[]]$Names
    )

    foreach ($name in $Names) {
        if ($Object -is [System.Collections.IDictionary]) {
            foreach ($key in $Object.Keys) {
                if ([string]$key -ieq $name) {
                    return $true
                }
            }
        }
        else {
            if ($null -ne $Object.PSObject.Properties[$name]) {
                return $true
            }
        }
    }
    return $false
}

function Convert-RegistryValue {
    param(
        [AllowNull()]$RawValue,
        [Parameter(Mandatory = $true)][string]$Type
    )

    switch ($Type) {
        'DWord' {
            if ($RawValue -is [string]) {
                $trimmed = $RawValue.Trim()
                if ($trimmed -match '^0x[0-9a-fA-F]+$') {
                    $u32 = [Convert]::ToUInt32($trimmed.Substring(2), 16)
                    return [BitConverter]::ToInt32([BitConverter]::GetBytes($u32), 0)
                }
                $i64 = [int64]$trimmed
            }
            else {
                $i64 = [int64]$RawValue
            }

            if ($i64 -lt [int32]::MinValue -or $i64 -gt [uint32]::MaxValue) {
                throw "Value '$RawValue' is out of range for DWord."
            }
            if ($i64 -gt [int32]::MaxValue) {
                $u32 = [uint32]$i64
                return [BitConverter]::ToInt32([BitConverter]::GetBytes($u32), 0)
            }
            return [int32]$i64
        }
        'QWord' {
            if ($RawValue -is [string]) {
                $trimmed = $RawValue.Trim()
                if ($trimmed -match '^0x[0-9a-fA-F]+$') {
                    $u64 = [Convert]::ToUInt64($trimmed.Substring(2), 16)
                    return [BitConverter]::ToInt64([BitConverter]::GetBytes($u64), 0)
                }
                if ($trimmed -match '^\d+$') {
                    $u64 = [uint64]$trimmed
                    return [BitConverter]::ToInt64([BitConverter]::GetBytes($u64), 0)
                }
                return [int64]$trimmed
            }
            if ($RawValue -is [uint64]) {
                return [BitConverter]::ToInt64([BitConverter]::GetBytes($RawValue), 0)
            }
            return [int64]$RawValue
        }
        'String' {
            if ($null -eq $RawValue) { return '' }
            return [string]$RawValue
        }
        'ExpandString' {
            if ($null -eq $RawValue) { return '' }
            return [string]$RawValue
        }
        'MultiString' {
            if ($null -eq $RawValue) { return [string[]]@() }
            if ($RawValue -is [string]) { return [string[]]@($RawValue) }
            return [string[]]@($RawValue | ForEach-Object { [string]$_ })
        }
        'Binary' {
            if ($RawValue -is [byte[]]) { return $RawValue }
            if ($RawValue -is [string]) {
                $hex = ($RawValue -replace '[^0-9a-fA-F]', '')
                if (($hex.Length % 2) -ne 0) {
                    throw "Binary hex string '$RawValue' must have an even number of hex digits."
                }
                $bytes = New-Object byte[] ($hex.Length / 2)
                for ($i = 0; $i -lt $hex.Length; $i += 2) {
                    $bytes[$i / 2] = [Convert]::ToByte($hex.Substring($i, 2), 16)
                }
                return [byte[]]$bytes
            }
            if ($RawValue -is [System.Collections.IEnumerable]) {
                return [byte[]]@($RawValue | ForEach-Object { [byte][int]$_ })
            }
            throw "Unsupported Binary value format."
        }
        default {
            throw "Unsupported PropertyType '$Type'."
        }
    }
}

function Normalize-Setting {
    param([Parameter(Mandatory = $true)]$SettingObj)

    $subPathVal = Get-ObjProp -Object $SettingObj -Names @('sub_path', 'SubPath', 'path', 'Path')
    $valueNameVal = Get-ObjProp -Object $SettingObj -Names @('value_name', 'ValueName')
    $propTypeVal = Get-ObjProp -Object $SettingObj -Names @('property_type', 'PropertyType', 'value_type', 'ValueType')
    $ruleIdVal = Get-ObjProp -Object $SettingObj -Names @('rule_id', 'RuleId')

    if (-not (Test-ObjHasProp -Object $SettingObj -Names @('value', 'Value'))) {
        throw "Registry setting is missing required 'value' field."
    }
    $rawVal = Get-ObjProp -Object $SettingObj -Names @('value', 'Value')

    if ([string]::IsNullOrWhiteSpace([string]$subPathVal)) {
        throw "Registry setting 'sub_path' cannot be empty."
    }
    if ([string]::IsNullOrWhiteSpace([string]$valueNameVal)) {
        throw "Registry setting 'value_name' cannot be empty."
    }

    $matchedType = $ValidPropertyTypes | Where-Object { $_ -ieq [string]$propTypeVal } | Select-Object -First 1
    if (-not $matchedType) {
        throw "Invalid property_type '$propTypeVal'. Must be one of: $($ValidPropertyTypes -join ', ')."
    }

    $cleanSubPath = ([string]$subPathVal).Trim().Trim('\')
    if ([string]::IsNullOrWhiteSpace($cleanSubPath)) {
        throw "Registry setting 'sub_path' resolved to empty after trimming backslashes."
    }

    $coercedValue = Convert-RegistryValue -RawValue $rawVal -Type $matchedType
    $parsedRuleId = if ($null -ne $ruleIdVal -and -not [string]::IsNullOrWhiteSpace([string]$ruleIdVal)) { ([string]$ruleIdVal).Trim() } else { $null }

    return [PSCustomObject]@{
        RuleId       = $parsedRuleId
        SubPath      = $cleanSubPath
        ValueName    = [string]$valueNameVal
        Value        = $coercedValue
        DisplayValue = $rawVal
        PropertyType = [string]$matchedType
    }
}

function Build-HostSettingMap {
    $hostMap = [ordered]@{}

    function Add-TargetGroup {
        param(
            [object[]]$ComputersList,
            [object[]]$SettingsList
        )

        if (-not $ComputersList -or @($ComputersList).Count -eq 0) {
            throw "Target entry must specify at least one computer."
        }
        if (-not $SettingsList -or @($SettingsList).Count -eq 0) {
            throw "Target entry must specify at least one registry setting."
        }

        $normalizedSettings = @(foreach ($s in $SettingsList) { Normalize-Setting -SettingObj $s })

        foreach ($rawComp in $ComputersList) {
            $comp = ([string]$rawComp).Trim()
            if ([string]::IsNullOrWhiteSpace($comp)) { continue }

            if (-not $hostMap.Contains($comp)) {
                $hostMap[$comp] = New-Object System.Collections.ArrayList
            }
            foreach ($ns in $normalizedSettings) {
                [void]$hostMap[$comp].Add($ns)
            }
        }
    }

    if ($PSCmdlet.ParameterSetName -eq 'Single') {
        $singleSetting = @{
            rule_id       = $RuleId
            sub_path      = $SubPath
            value_name    = $ValueName
            value         = $Value
            property_type = $PropertyType
        }
        Add-TargetGroup -ComputersList $ComputerName -SettingsList @($singleSetting)
        return $hostMap
    }

    $rawJson = if ($PSCmdlet.ParameterSetName -eq 'BatchStdin') {
        [Console]::In.ReadToEnd()
    }
    else {
        $PayloadJson
    }

    if ([string]::IsNullOrWhiteSpace($rawJson)) {
        throw "Empty JSON payload provided."
    }

    $parsed = ConvertFrom-Json -InputObject $rawJson

    $targets = Get-ObjProp -Object $parsed -Names @('targets', 'Targets')
    if ($null -ne $targets) {
        foreach ($t in @($targets)) {
            $comps = @(Get-ObjProp -Object $t -Names @('computers', 'Computers', 'computer_name', 'ComputerName'))
            $sets = @(Get-ObjProp -Object $t -Names @('settings', 'Settings'))
            Add-TargetGroup -ComputersList $comps -SettingsList $sets
        }
    }
    else {
        $comps = @(Get-ObjProp -Object $parsed -Names @('computers', 'Computers', 'computer_name', 'ComputerName'))
        $sets = @(Get-ObjProp -Object $parsed -Names @('settings', 'Settings'))
        Add-TargetGroup -ComputersList $comps -SettingsList $sets
    }

    if ($hostMap.Count -eq 0) {
        throw "No valid target computers found in payload."
    }

    return $hostMap
}

$scriptBlock = {
    param(
        [object[]]$RegSettings,
        [string]$RequestedComputer
    )

    # Deny-list of well-known SIDs to skip
    $wellKnownSids = @(
        '.DEFAULT',        # Default user profile hive
        'S-1-5-18',        # Local System
        'S-1-5-19',        # Local Service
        'S-1-5-20'         # Network Service
    )

    $results = @()

    # Enumerate every SID currently loaded in HKEY_USERS
    $sids = @(
        Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty PSChildName
    )

    $matchedSids = @(
        foreach ($sid in $sids) {
            # Skip the "_Classes" subhives (duplicate/COM hives)
            if ($sid -like '*_Classes') { continue }

            # Skip explicitly listed well-known accounts
            if ($wellKnownSids -contains $sid) { continue }

            # Only process domain/local user SIDs (S-1-5-21-...) and service SIDs (S-1-5-80-...)
            if ($sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$' -and
                $sid -notmatch '^S-1-5-80-\d+-\d+-\d+-\d+-\d+$') { continue }

            $sid
        }
    )

    if ($matchedSids.Count -eq 0) {
        foreach ($setting in $RegSettings) {
            $results += [PSCustomObject]@{
                rule_id            = $setting.RuleId
                requested_computer = $RequestedComputer
                computer           = $env:COMPUTERNAME
                hive               = 'HKCU'
                sid                = $null
                sub_path           = $setting.SubPath
                value_name         = $setting.ValueName
                property_type      = $setting.PropertyType
                value              = $setting.DisplayValue
                status             = 'skipped'
                error              = 'No matching user or service hives currently loaded in HKEY_USERS.'
            }
        }
        return $results
    }

    foreach ($sid in $matchedSids) {
        foreach ($setting in $RegSettings) {
            $fullPath = "Registry::HKEY_USERS\$sid\$($setting.SubPath)"

            try {
                if (-not (Test-Path -LiteralPath $fullPath)) {
                    New-Item -Path $fullPath -Force -ErrorAction Stop | Out-Null
                }

                New-ItemProperty -LiteralPath $fullPath `
                    -Name $setting.ValueName `
                    -Value $setting.Value `
                    -PropertyType $setting.PropertyType `
                    -Force `
                    -ErrorAction Stop | Out-Null

                $results += [PSCustomObject]@{
                    rule_id            = $setting.RuleId
                    requested_computer = $RequestedComputer
                    computer           = $env:COMPUTERNAME
                    hive               = 'HKCU'
                    sid                = $sid
                    sub_path           = $setting.SubPath
                    value_name         = $setting.ValueName
                    property_type      = $setting.PropertyType
                    value              = $setting.DisplayValue
                    status             = 'success'
                    error              = $null
                }
            }
            catch {
                $results += [PSCustomObject]@{
                    rule_id            = $setting.RuleId
                    requested_computer = $RequestedComputer
                    computer           = $env:COMPUTERNAME
                    hive               = 'HKCU'
                    sid                = $sid
                    sub_path           = $setting.SubPath
                    value_name         = $setting.ValueName
                    property_type      = $setting.PropertyType
                    value              = $setting.DisplayValue
                    status             = 'failed'
                    error              = $_.Exception.Message
                }
            }
        }
    }

    return $results
}

try {
    $hostSettingsMap = Build-HostSettingMap
    $so = New-PSSessionOption -NoMachineProfile
    $allResults = New-Object System.Collections.ArrayList

    foreach ($computer in $hostSettingsMap.Keys) {
        $settingsForHost = @($hostSettingsMap[$computer])

        $targetHostName = ($computer -split '\.')[0]
        $isLocalComputer = $computer -in @('.', 'localhost', '127.0.0.1', '::1') -or
            ($targetHostName -ieq $env:COMPUTERNAME)

        if (-not $isLocalComputer -and
            -not (Test-Connection -ComputerName $computer -Count 1 -Quiet -ErrorAction SilentlyContinue)) {
            foreach ($setting in $settingsForHost) {
                [void]$allResults.Add([ordered]@{
                    rule_id            = $setting.RuleId
                    requested_computer = $computer
                    computer           = $computer
                    hive               = 'HKCU'
                    sid                = $null
                    sub_path           = $setting.SubPath
                    value_name         = $setting.ValueName
                    property_type      = $setting.PropertyType
                    value              = $setting.DisplayValue
                    status             = 'unreachable'
                    error              = "Host '$computer' did not respond to ping."
                })
            }
            continue
        }

        $session = $null
        try {
            if ($isLocalComputer) {
                $hostResults = & $scriptBlock -RegSettings $settingsForHost -RequestedComputer $computer
            }
            else {
                $session = New-PSSession -ComputerName $computer -SessionOption $so -ErrorAction Stop
                $hostResults = Invoke-Command -Session $session `
                    -ScriptBlock $scriptBlock `
                    -ArgumentList @([object[]]$settingsForHost, [string]$computer) `
                    -ErrorAction Stop
            }

            foreach ($item in @($hostResults)) {
                if ($null -eq $item) { continue }
                [void]$allResults.Add([ordered]@{
                    rule_id            = $item.rule_id
                    requested_computer = $item.requested_computer
                    computer           = $item.computer
                    hive               = $item.hive
                    sid                = $item.sid
                    sub_path           = $item.sub_path
                    value_name         = $item.value_name
                    property_type      = $item.property_type
                    value              = $item.value
                    status             = $item.status
                    error              = $item.error
                })
            }
        }
        catch {
            $errMsg = $_.Exception.Message
            foreach ($setting in $settingsForHost) {
                [void]$allResults.Add([ordered]@{
                    rule_id            = $setting.RuleId
                    requested_computer = $computer
                    computer           = $computer
                    hive               = 'HKCU'
                    sid                = $null
                    sub_path           = $setting.SubPath
                    value_name         = $setting.ValueName
                    property_type      = $setting.PropertyType
                    value              = $setting.DisplayValue
                    status             = 'connection_error'
                    error              = $errMsg
                })
            }
        }
        finally {
            if ($session) {
                Remove-PSSession -Session $session -ErrorAction SilentlyContinue
            }
        }
    }

    $hasFailures = @($allResults | Where-Object { $_.status -in @('failed', 'connection_error', 'unreachable') }).Count -gt 0
    Write-JsonResponse -Ok (-not $hasFailures) -ErrorMessage $null -Results $allResults.ToArray()
    exit 0
}
catch {
    Write-JsonResponse -Ok $false -ErrorMessage $_.Exception.Message -Results @()
    exit 1
}
