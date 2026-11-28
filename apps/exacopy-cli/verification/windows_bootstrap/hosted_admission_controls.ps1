Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'hosted_admission.ps1')

$actor = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-123-456-789-1001')
$root = 'D:\'
foreach ($owner in @($actor.Value, 'S-1-5-18', 'S-1-5-32-544')) {
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new("O:${owner}D:(A;;FA;;;SY)")
    $state = [ordered]@{}
    Assert-BootstrapUpperDescriptor $root $actor $state $raw
    if ($state.Count -ne 0) { throw 'A permitted descriptor produced a refusal receipt.' }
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
    if ($receipt.Count -ne 1) { throw 'An owner refusal must have only owner diagnostics.' }
    $rejection = $receipt.owner_rejection
    $roles = $rejection.allowed_owner_sids
    if ($rejection.Count -ne 3 -or $rejection.checked_ancestor -cne $root -or
        $rejection.observed_owner_sid -cne $case.Sid -or $roles.Count -ne 3 -or
        $roles.actor -cne $actor.Value -or $roles.local_system -cne 'S-1-5-18' -or
        $roles.builtin_administrators -cne 'S-1-5-32-544') {
        throw 'Owner refusal receipt did not preserve only the normalized owner and admitted roles.'
    }
}

# Denied, inherited-only, trusted and bounded non-actor entries do not produce this diagnostic.
$safeDacl = "(D;;FA;;;$foreign)(A;OIIO;FA;;;$foreign)(A;;FA;;;BA)(A;;0x80000000;;;$foreign)"
$raw = [Security.AccessControl.RawSecurityDescriptor]::new("O:SYD:$safeDacl")
$state = [ordered]@{}
Assert-BootstrapUpperDescriptor $root $actor $state $raw
if ($state.Count -ne 0) { throw 'A permitted DACL produced a refusal receipt.' }

# A later competing entry must not appear in the first refusal receipt.
$laterTrustee = 'S-1-5-32-545'
$raw = [Security.AccessControl.RawSecurityDescriptor]::new(
    "O:SYD:$safeDacl(A;CI;0x80000040;;;$foreign)(A;;FA;;;$laterTrustee)")
$sections = [Security.AccessControl.AccessControlSections]::All
$original = $raw.GetSddlForm($sections)
$state = [ordered]@{}
$message = $null
try {
    Assert-BootstrapUpperDescriptor $root $actor $state $raw
} catch {
    $message = $_.Exception.Message
}
if ($message -cne "Hosted bootstrap data-volume ancestor '$root' permits competing non-actor access." -or
    $raw.GetSddlForm($sections) -cne $original) {
    throw 'The DACL diagnostic must preserve the refusal cause and original descriptor.'
}
$json = ConvertTo-Json -InputObject $state -Depth 8
$receipt = ConvertFrom-Json -InputObject $json -AsHashtable
$rejection = $receipt.acl_rejection
if ($receipt.Count -ne 1 -or $rejection.Count -ne 8 -or $rejection.checked_ancestor -cne $root -or
    $rejection.owner_role -cne 'local_system' -or $rejection.trustee_sid -cne $foreign -or
    $rejection.access_mask -cne '0x80000040' -or $rejection.allowed_non_actor_mask -cne '0xA01200AF' -or
    $rejection.excess_mask -cne '0x00000040' -or $rejection.ace_flags -cne '0x02' -or
    $rejection.ace_qualifier -cne 'AccessAllowed' -or $json.Contains($laterTrustee)) {
    throw 'The DACL receipt must contain only the first competing entry and its bounded context.'
}

$raw = [Security.AccessControl.RawSecurityDescriptor]::new('O:SYD:(A;;FA;;;SY)')
$raw.DiscretionaryAcl.InsertAce(0, [Security.AccessControl.CommonAce]::new(
    [Security.AccessControl.AceFlags]::None, [Security.AccessControl.AceQualifier]::AccessAllowed,
    0x40, [Security.Principal.SecurityIdentifier]::new($foreign), $true, $null))
$state = [ordered]@{}
$message = $null
try {
    Assert-BootstrapUpperDescriptor $root $actor $state $raw
} catch {
    $message = $_.Exception.Message
}
if ($message -cne "Hosted bootstrap data-volume ancestor '$root' has an unsupported discretionary access entry." -or
    $state.Count -ne 0) {
    throw 'An unsupported DACL entry must remain distinct from a known competing access mask.'
}
Write-Output 'Hosted bootstrap owner and DACL refusal receipt controls passed.'
