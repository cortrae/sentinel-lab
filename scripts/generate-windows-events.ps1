# Personal Microsoft Sentinel lab. Run once on vm-win-lab through Azure Run Command.
# Creates a dedicated local account; does not change labadmin or any existing account.
# Passwords are generated in memory and are never printed or saved.
$ErrorActionPreference = 'Stop'

if ($env:COMPUTERNAME -ine 'vm-win-lab') {
    throw 'Run this script only on vm-win-lab.'
}

function Write-LabLog([string]$Message) {
    $ct = [TimeZoneInfo]::ConvertTimeBySystemTimeZoneId([DateTime]::UtcNow, 'Central Standard Time')
    Write-Output ('{0} CT | {1}' -f $ct.ToString('yyyy-MM-dd HH:mm:ss'), $Message)
}

function New-LabSecret {
    $bytes = New-Object byte[] 24
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return ('Aa1!' + [Convert]::ToBase64String($bytes))
}

$existing = @(Get-LocalUser | Where-Object { $_.Name -eq 'labtest' })
if ($existing.Count -gt 0) {
    throw 'Local user labtest already exists. No changes were made.'
}

$policy = (net.exe accounts | Out-String)
if ($policy -match 'Lockout threshold:\s*(\d+)') {
    $threshold = [int]$Matches[1]
    if ($threshold -gt 0 -and $threshold -le 9) {
        throw "Account lockout threshold is $threshold. No changes were made; the policy was not changed."
    }
} elseif ($policy -notmatch 'Lockout threshold:\s*Never') {
    throw 'Could not read the account lockout threshold. No changes were made.'
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class SentinelLabLogon {
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool LogonUser(
        string username, string domain, string password,
        int logonType, int logonProvider, out IntPtr token);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr handle);
}
'@

function Invoke-LabLogon([string]$Password) {
    $token = [IntPtr]::Zero
    # LOGON32_LOGON_NETWORK = 3. This is a local simulation, not an RDP session.
    $ok = [SentinelLabLogon]::LogonUser('labtest', $env:COMPUTERNAME, $Password, 3, 0, [ref]$token)
    $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($token -ne [IntPtr]::Zero) {
        [void][SentinelLabLogon]::CloseHandle($token)
    }
    return [pscustomobject]@{ Success = $ok; Error = $(if ($ok) { 0 } else { $code }) }
}

$start = Get-Date
$secret = $null
$wrong = $null
try {
    $secret = New-LabSecret
    do { $wrong = New-LabSecret } while ($wrong -eq $secret)
    $secure = ConvertTo-SecureString $secret -AsPlainText -Force
    $user = New-LocalUser -Name 'labtest' -Password $secure -Description 'Microsoft Sentinel personal lab account'
    Write-LabLog 'Created local user labtest.'

    for ($i = 1; $i -le 9; $i++) {
        $result = Invoke-LabLogon $wrong
        Write-LabLog ("Wrong-password attempt {0}: success={1}; error={2}" -f $i, $result.Success, $result.Error)
        if ($result.Success) { throw 'Unexpected success with the wrong password.' }
        if ($result.Error -ne 1326) { throw "Unexpected logon error $($result.Error). Stopping." }
        Start-Sleep -Milliseconds 300
    }

    $result = Invoke-LabLogon $secret
    Write-LabLog ("Correct-password attempt: success={0}; error={1}" -f $result.Success, $result.Error)
    if (-not $result.Success) { throw 'The successful logon test failed.' }

    $admins = Get-LocalGroup -SID 'S-1-5-32-544'
    Add-LocalGroupMember -Group $admins -Member $user
    Write-LabLog 'Added labtest to local Administrators.'
}
finally {
    $secret = $null
    $wrong = $null
    $secure = $null

    $labUser = @(Get-LocalUser | Where-Object { $_.Name -eq 'labtest' })
    if ($labUser.Count -gt 0) {
        $sid = $labUser[0].SID.Value
        $events = @(Get-WinEvent -FilterHashtable @{
            LogName = 'Security'
            Id = 4624, 4625, 4720, 4732
            StartTime = $start
        } -ErrorAction SilentlyContinue | Sort-Object TimeCreated)

        foreach ($event in $events) {
            $data = @{}
            foreach ($node in ([xml]$event.ToXml()).Event.EventData.Data) {
                $data[[string]$node.Name] = [string]$node.'#text'
            }
            if ($data['TargetUserName'] -eq 'labtest' -or
                ($event.Id -eq 4732 -and $data['MemberSid'] -eq $sid)) {
                $ct = [TimeZoneInfo]::ConvertTimeBySystemTimeZoneId($event.TimeCreated.ToUniversalTime(), 'Central Standard Time')
                Write-Output ('{0} CT | EventID={1} | RecordId={2} | LogonType={3} | Target={4}' -f
                    $ct.ToString('yyyy-MM-dd HH:mm:ss'), $event.Id, $event.RecordId,
                    $data['LogonType'], $data['TargetUserName'])
            }
        }
    }
}
