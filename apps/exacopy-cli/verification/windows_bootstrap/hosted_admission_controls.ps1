Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'hosted_admission.ps1')

$actor = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-123-456-789-1001')
$root = 'D:\'
foreach ($owner in @($actor.Value, 'S-1-5-18', 'S-1-5-32-544')) {
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new("O:${owner}D:(A;;FA;;;SY)")
    $state = [ordered]@{}
    Assert-BootstrapUpperDescriptor $root $actor $state $raw
    if ($state.Contains('owner_rejection')) { throw 'A permitted owner produced a refusal receipt.' }
}

$foreign = 'S-1-5-21-555-666-777-1002'
foreach ($case in @(
    @{ Sid = $foreign; Descriptor = "O:${foreign}D:(A;;FA;;;SY)"; Error = 'has an owner outside the allowed principals.' },
    @{ Sid = $null; Descriptor = 'D:(A;;FA;;;SY)'; Error = 'has no owner in its security descriptor.' }
)) {
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($case.Descriptor)
    $state = [ordered]@{}
    $message = $null
    try {
        Assert-BootstrapUpperDescriptor $root $actor $state $raw
    } catch {
        $message = $_.Exception.Message
    }
    if ($message -cne "Hosted bootstrap data-volume ancestor '$root' $($case.Error)") {
        throw 'Owner rejection did not retain the original failure cause.'
    }
    $receipt = ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $state -Depth 8) -AsHashtable
    $rejection = $receipt.owner_rejection
    $roles = $rejection.allowed_owner_sids
    if ($rejection.Count -ne 3 -or $rejection.checked_ancestor -cne $root -or
        $rejection.observed_owner_sid -cne $case.Sid -or $roles.Count -ne 3 -or
        $roles.actor -cne $actor.Value -or $roles.local_system -cne 'S-1-5-18' -or
        $roles.builtin_administrators -cne 'S-1-5-32-544') {
        throw 'Owner refusal receipt did not preserve only the normalized owner and admitted roles.'
    }
}

$raw = [Security.AccessControl.RawSecurityDescriptor]::new("O:SYD:(A;;FA;;;$foreign)")
$state = [ordered]@{}
$message = $null
try {
    Assert-BootstrapUpperDescriptor $root $actor $state $raw
} catch {
    $message = $_.Exception.Message
}
if ($message -cne "Hosted bootstrap data-volume ancestor '$root' permits competing non-actor access." -or
    $state.Contains('owner_rejection')) {
    throw 'An allowed owner must still pass the DACL predicate.'
}
Write-Output 'Hosted bootstrap owner refusal receipt controls passed.'
