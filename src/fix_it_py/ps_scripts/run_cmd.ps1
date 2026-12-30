<#
.SYNOPSIS
    Executes one or more PowerShell / shell commands across local or remote
    computers using WinRM PSSessions (-NoMachineProfile), and outputs
    structured JSON results.
#>
[CmdletBinding(DefaultParameterSetName = 'Single')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Single')]
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName,

    [Parameter(Mandatory = $true, ParameterSetName = 'Single')]
    [ValidateNotNullOrEmpty()]
    [string[]]$Command,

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

function Normalize-CommandItem {
    param(
        [Parameter(Mandatory = $true)]$CmdObj,
        [int]$DefaultStepIndex = 1
    )

    if ($CmdObj -is [string]) {
        $rawCmd = $CmdObj
        $ruleIdVal = $null
        $stepVal = $DefaultStepIndex
    }
    else {
        $rawCmd = Get-ObjProp -Object $CmdObj -Names @('command', 'Command', 'cmd', 'Cmd')
        $ruleIdVal = Get-ObjProp -Object $CmdObj -Names @('rule_id', 'RuleId')
        $stepVal = Get-ObjProp -Object $CmdObj -Names @('step_index', 'StepIndex', 'step', 'Step')
        if ($null -eq $stepVal) {
            $stepVal = $DefaultStepIndex
        }
    }

    if ([string]::IsNullOrWhiteSpace([string]$rawCmd)) {
        throw "Command entry 'cmd' cannot be empty."
    }

    $parsedRuleId = if ($null -ne $ruleIdVal -and -not [string]::IsNullOrWhiteSpace([string]$ruleIdVal)) {
        ([string]$ruleIdVal).Trim()
    }
    else {
        $null
    }

    return [PSCustomObject]@{
        RuleId    = $parsedRuleId
        StepIndex = [int]$stepVal
        Command   = ([string]$rawCmd).Trim()
    }
}

function Build-HostCommandMap {
    $hostMap = [ordered]@{}

    function Add-TargetGroup {
        param(
            [object[]]$ComputersList,
            [object[]]$CommandsList
        )

        if (-not $ComputersList -or @($ComputersList).Count -eq 0) {
            throw "Target entry must specify at least one computer."
        }
        if (-not $CommandsList -or @($CommandsList).Count -eq 0) {
            throw "Target entry must specify at least one command."
        }

        $idx = 0
        $normalizedCommands = @(
            foreach ($c in $CommandsList) {
                $idx++
                Normalize-CommandItem -CmdObj $c -DefaultStepIndex $idx
            }
        )

        foreach ($rawComp in $ComputersList) {
            $comp = ([string]$rawComp).Trim()
            if ([string]::IsNullOrWhiteSpace($comp)) { continue }

            if (-not $hostMap.Contains($comp)) {
                $hostMap[$comp] = New-Object System.Collections.ArrayList
            }
            foreach ($nc in $normalizedCommands) {
                [void]$hostMap[$comp].Add($nc)
            }
        }
    }

    if ($PSCmdlet.ParameterSetName -eq 'Single') {
        $idx = 0
        $singleItems = @(
            foreach ($cmdText in $Command) {
                $idx++
                @{
                    rule_id    = $RuleId
                    step_index = $idx
                    cmd        = $cmdText
                }
            }
        )
        Add-TargetGroup -ComputersList $ComputerName -CommandsList $singleItems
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
            $cmds = @(Get-ObjProp -Object $t -Names @('commands', 'Commands'))
            Add-TargetGroup -ComputersList $comps -CommandsList $cmds
        }
    }
    else {
        $comps = @(Get-ObjProp -Object $parsed -Names @('computers', 'Computers', 'computer_name', 'ComputerName'))
        $cmds = @(Get-ObjProp -Object $parsed -Names @('commands', 'Commands'))
        Add-TargetGroup -ComputersList $comps -CommandsList $cmds
    }

    if ($hostMap.Count -eq 0) {
        throw "No valid target computers found in payload."
    }

    return $hostMap
}

$scriptBlock = {
    param(
        [object[]]$CmdItems,
        [string]$RequestedComputer
    )

    $results = @()
    $failedRuleIds = @{}

    foreach ($item in $CmdItems) {
        $ruleKey = if ($null -ne $item.RuleId) { ([string]$item.RuleId).ToUpperInvariant() } else { $null }

        if ($null -ne $ruleKey -and $failedRuleIds.ContainsKey($ruleKey)) {
            $results += [PSCustomObject]@{
                rule_id            = $item.RuleId
                requested_computer = $RequestedComputer
                computer           = $env:COMPUTERNAME
                step_index         = [int]$item.StepIndex
                command            = $item.Command
                exit_code          = $null
                output             = $null
                status             = 'skipped'
                error              = "Skipped because an earlier command step for rule '$($item.RuleId)' failed."
            }
            continue
        }

        $exitCode = 0
        $capturedOutput = $null

        try {
            $global:LASTEXITCODE = 0
            $sb = [scriptblock]::Create($item.Command)
            $rawOut = & {
                $ErrorActionPreference = 'Stop'
                & $sb
            } *>&1

            if ($null -ne $global:LASTEXITCODE -and ($global:LASTEXITCODE -is [int])) {
                $exitCode = [int]$global:LASTEXITCODE
            }

            if ($null -ne $rawOut) {
                $outText = (@($rawOut) | Out-String).Trim()
                if (-not [string]::IsNullOrEmpty($outText)) {
                    $capturedOutput = $outText
                }
            }

            if ($exitCode -ne 0) {
                if ($null -ne $ruleKey) {
                    $failedRuleIds[$ruleKey] = $true
                }
                $errDetail = "Command exited with non-zero code $exitCode."
                if ($null -ne $capturedOutput) {
                    $errDetail = "$errDetail Output: $capturedOutput"
                }
                $results += [PSCustomObject]@{
                    rule_id            = $item.RuleId
                    requested_computer = $RequestedComputer
                    computer           = $env:COMPUTERNAME
                    step_index         = [int]$item.StepIndex
                    command            = $item.Command
                    exit_code          = $exitCode
                    output             = $capturedOutput
                    status             = 'failed'
                    error              = $errDetail
                }
            }
            else {
                $results += [PSCustomObject]@{
                    rule_id            = $item.RuleId
                    requested_computer = $RequestedComputer
                    computer           = $env:COMPUTERNAME
                    step_index         = [int]$item.StepIndex
                    command            = $item.Command
                    exit_code          = $exitCode
                    output             = $capturedOutput
                    status             = 'success'
                    error              = $null
                }
            }
        }
        catch {
            if ($null -ne $ruleKey) {
                $failedRuleIds[$ruleKey] = $true
            }
            $caughtExit = if ($null -ne $global:LASTEXITCODE -and ($global:LASTEXITCODE -is [int]) -and $global:LASTEXITCODE -ne 0) {
                [int]$global:LASTEXITCODE
            }
            else {
                1
            }
            $results += [PSCustomObject]@{
                rule_id            = $item.RuleId
                requested_computer = $RequestedComputer
                computer           = $env:COMPUTERNAME
                step_index         = [int]$item.StepIndex
                command            = $item.Command
                exit_code          = $caughtExit
                output             = $capturedOutput
                status             = 'failed'
                error              = $_.Exception.Message
            }
        }
    }

    return $results
}

try {
    $hostCommandsMap = Build-HostCommandMap
    $so = New-PSSessionOption -NoMachineProfile
    $allResults = New-Object System.Collections.ArrayList

    foreach ($computer in $hostCommandsMap.Keys) {
        $commandsForHost = @($hostCommandsMap[$computer])

        $targetHostName = ($computer -split '\.')[0]
        $isLocalComputer = $computer -in @('.', 'localhost', '127.0.0.1', '::1') -or
            ($targetHostName -ieq $env:COMPUTERNAME)

        if (-not $isLocalComputer -and
            -not (Test-Connection -ComputerName $computer -Count 1 -Quiet -ErrorAction SilentlyContinue)) {
            foreach ($cmdItem in $commandsForHost) {
                [void]$allResults.Add([ordered]@{
                    rule_id            = $cmdItem.RuleId
                    requested_computer = $computer
                    computer           = $computer
                    step_index         = [int]$cmdItem.StepIndex
                    command            = $cmdItem.Command
                    exit_code          = $null
                    output             = $null
                    status             = 'unreachable'
                    error              = "Host '$computer' did not respond to ping."
                })
            }
            continue
        }

        $session = $null
        try {
            if ($isLocalComputer) {
                $hostResults = & $scriptBlock -CmdItems $commandsForHost -RequestedComputer $computer
            }
            else {
                $session = New-PSSession -ComputerName $computer -SessionOption $so -ErrorAction Stop
                $hostResults = Invoke-Command -Session $session `
                    -ScriptBlock $scriptBlock `
                    -ArgumentList @([object[]]$commandsForHost, [string]$computer) `
                    -ErrorAction Stop
            }

            foreach ($item in @($hostResults)) {
                if ($null -eq $item) { continue }
                [void]$allResults.Add([ordered]@{
                    rule_id            = $item.rule_id
                    requested_computer = $item.requested_computer
                    computer           = $item.computer
                    step_index         = [int]$item.step_index
                    command            = $item.command
                    exit_code          = $item.exit_code
                    output             = $item.output
                    status             = $item.status
                    error              = $item.error
                })
            }
        }
        catch {
            $errMsg = $_.Exception.Message
            foreach ($cmdItem in $commandsForHost) {
                [void]$allResults.Add([ordered]@{
                    rule_id            = $cmdItem.RuleId
                    requested_computer = $computer
                    computer           = $computer
                    step_index         = [int]$cmdItem.StepIndex
                    command            = $cmdItem.Command
                    exit_code          = $null
                    output             = $null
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
