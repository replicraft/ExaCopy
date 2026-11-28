# Native component fixture. Only CI-owned profiles and synthetic HTTP responses.
function Invoke-OnlineControllerCase {
    param(
        $Context, [byte[]] $Index, [byte[]] $Archive,
        [string] $ExpectedRefusal, [switch] $DryRun, [switch] $BeforeRequest
    )

    $handler = [ExaCopyFixtureHttpHandler]::new()
    $factoryState = [pscustomobject]@{ Calls = 0 }
    $createClient = {
        $factoryState.Calls = $factoryState.Calls + 1
        return [Net.Http.HttpClient]::new($handler)
    }
    try {
        $expected = @()
        if (!$BeforeRequest) {
            $base = "$ExaCopyGitHubRepository/releases"
            $name = "exacopy-cli-$($Context.Target).zip"
            $cdn = 'https://release-assets.githubusercontent.com/private/fixture?signature=inert'
            $handler.Responses.Enqueue((New-OnlineFixtureResponse 302 "$base/tag/v1.2.3"))
            $handler.Responses.Enqueue((New-OnlineFixtureResponse 200 '' $Index))
            $handler.Responses.Enqueue((New-OnlineFixtureResponse 302 $cdn))
            $handler.Responses.Enqueue((New-OnlineFixtureResponse 200 '' $Archive))
            $expected = @("HEAD $base/latest", "GET $base/download/v1.2.3/SHA256SUMS.txt",
                "GET $base/download/v1.2.3/$name", "GET $cdn")
        }
        $refusal = $null
        $result = $null
        try { $result = Invoke-ExaCopyLatestVersion $Context -CreateClient $createClient -DryRun:$DryRun }
        catch { $refusal = $_ }
        $expectedClients = if ($BeforeRequest) { 0 } else { 1 }
        if ($factoryState.Calls -ne $expectedClients -or $handler.DisposeCalls -ne $expectedClients) {
            throw 'The online controller did not own exactly the expected HTTP client lifetime.'
        }
        if ($handler.Responses.Count -ne 0 -or ($handler.Requests -join [char]10) -cne ($expected -join [char]10)) {
            throw 'The online controller did not consume the exact bounded pinned-tag request sequence.'
        }
        if ($ExpectedRefusal) {
            if ($null -eq $refusal -or $refusal.Exception.Message -cne $ExpectedRefusal) {
                throw "The online controller did not report the expected refusal: $ExpectedRefusal"
            }
            return
        }
        if ($null -ne $refusal) { throw $refusal }
        return $result
    }
    finally {
        while ($handler.Responses.Count -ne 0) { $handler.Responses.Dequeue().Dispose() }
        if ($handler.DisposeCalls -eq 0) { $handler.Dispose() }
    }
}

function Get-OnlineFixtureInstalledHashes {
    param($Context)

    $root = $Context.Root
    $versions = Join-Path $root 'versions'
    $version = Join-Path $versions $Context.Version
    $bin = Join-Path $root 'bin'
    foreach ($directory in @($root, $versions, $version, $bin)) {
        Confirm-ExaCopyOwnerAcl $directory $Context.Owner
        Assert-ExaCopyNoNamedStreams $directory
    }
    Assert-ExaCopyExactEntries $root @('owner.marker', 'release.manifest', 'release.sig', 'versions', 'bin')
    Assert-ExaCopyExactEntries $versions @($Context.Version)
    Assert-ExaCopyExactEntries $version @('owner.marker', 'exacopy.exe')
    Assert-ExaCopyExactEntries $bin $ExaCopyLauncherNames
    $entries = [ordered]@{
        'owner.marker' = $ExaCopyOwnerLimit
        'release.manifest' = $ExaCopyManifestLimit
        'release.sig' = $ExaCopySignatureLimit
        "versions\$($Context.Version)\owner.marker" = $ExaCopyOwnerLimit
        "versions\$($Context.Version)\exacopy.exe" = 32MB
        'bin\owner.marker' = $ExaCopyLauncherReceiptLimit
        'bin\selected' = $ExaCopyLauncherSelectionLimit
        'bin\exacopy.ps1' = $ExaCopyLauncherScriptLimit
    }
    $observed = [ordered]@{}
    foreach ($name in $entries.Keys) {
        $path = Join-Path $root $name
        Assert-ExaCopyNoNamedStreams $path
        $observed[$name] = Get-ExaCopySha256 (Read-ExaCopyBoundedBytes $path $entries[$name])
    }
    return [pscustomobject]$observed
}

function Test-ExaCopyLatestController {
    param([string] $Artifact)

    $target = Get-ExaCopyTarget
    $payload = Read-ExaCopyBoundedBytes (Resolve-ExaCopyWindowsPath $Artifact) 32MB
    $payloadHash = Get-ExaCopySha256 $payload
    $now = [DateTimeOffset]::UtcNow
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $fixtureOwner = $identity.User }
    finally { $identity.Dispose() }
    $fixtureAnchor = Resolve-ExaCopyWindowsPath ([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData))
    $fixtureAncestry = Open-ExaCopyProductAncestry $fixtureAnchor $fixtureOwner
    $publisher = $null
    $foreign = $null
    try {
        Assert-ExaCopyInstallAncestors $fixtureAnchor $fixtureOwner $fixtureAncestry
        $fixtureLocal = New-ExaCopyPrivateStage $fixtureAnchor $fixtureOwner
        Write-Output "Disposable Windows latest-controller fixture: $fixtureLocal"
        $fixturePrograms = Join-Path $fixtureLocal 'Programs'
        $fixtureRoot = Join-Path $fixturePrograms 'ExaCopy'
        $certificate = Join-Path $fixtureLocal 'publisher.der'
        $sentinel = Join-Path $fixtureLocal 'unrelated.txt'
        [void][IO.Directory]::CreateDirectory($fixturePrograms)
        $publisher = New-FixturePublisher $now
        $foreign = New-FixturePublisher $now
        $pin = Get-ExaCopySha256 $publisher.Certificate
        Write-ExaCopyNewBytes $certificate $publisher.Certificate
        $unrelated = [Text.Encoding]::ASCII.GetBytes('untouched neighboring fixture')
        Write-ExaCopyNewBytes $sentinel $unrelated
        $epoch = $now.ToUnixTimeSeconds()
        $manifest = New-FixtureManifest $pin $payloadHash $epoch $payload.Length $target 3600
        $algorithm = [Security.Cryptography.HashAlgorithmName]::SHA256
        $padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
        $members = @{
            'release.manifest' = $manifest
            'release.sig' = $publisher.SigningKey.SignData($manifest, $algorithm, $padding)
            'exacopy.exe' = $payload
        }
        $archive = New-OnlineFixtureArchive $ExaCopyReleaseFiles -Members $members
        $members['release.sig'] = $foreign.SigningKey.SignData($manifest, $algorithm, $padding)
        $foreignArchive = New-OnlineFixtureArchive $ExaCopyReleaseFiles -Members $members
        $name = "exacopy-cli-$target.zip"
        $archiveHash = Get-ExaCopySha256 $archive
        $foreignHash = Get-ExaCopySha256 $foreignArchive
        if ($foreignHash -ceq $archiveHash) { throw 'The foreign publisher did not change the archive.' }
        $index = [Text.Encoding]::ASCII.GetBytes("$archiveHash  $name" + [char]10)
        $foreignIndex = [Text.Encoding]::ASCII.GetBytes("$foreignHash  $name" + [char]10)

        $fixtureScope = [object]::new()
        $fixture = [pscustomobject]@{
            Local = $fixtureLocal; Programs = $fixturePrograms; Root = $fixtureRoot; Owner = $fixtureOwner; Target = $target
            CertificatePath = $certificate; PublisherSha256 = $pin; Version = ''
            LatestFixtureScope = $fixtureScope
        }
        # The canonical known-folder handle admits the parent of this disposable
        # private root. As in the existing withdrawal fixture, the test-local
        # check lends only its exact two mutation parents.
        $fixtureAssertAncestors = ${function:Assert-ExaCopyContextAncestors}
        function Assert-ExaCopyContextAncestors {
            param($Context, [string] $Path)
            $selected = $Context.PSObject.Properties['LatestFixtureScope']
            if ($null -eq $selected -or ![object]::ReferenceEquals($selected.Value, $fixtureScope)) {
                & $fixtureAssertAncestors $Context $Path
                return
            }
            if ($Context.Local -cne $fixtureLocal -or $Context.Programs -cne $fixturePrograms -or
                $Context.Root -cne $fixtureRoot -or $Context.Owner.Value -cne $fixtureOwner.Value -or
                ($Path -cne $fixtureLocal -and $Path -cne $fixturePrograms)) {
                throw 'Unexpected mutation parent in the private latest controller fixture.'
            }
            Assert-ExaCopyInstallAncestors $fixtureAnchor $fixtureOwner $fixtureAncestry
            Confirm-ExaCopyOwnerAcl $fixtureLocal $fixtureOwner -Root
            Confirm-ExaCopyOwnerAcl $fixturePrograms $fixtureOwner
        }

        $fixture.PublisherSha256 = '0' * 64
        try {
            Invoke-OnlineControllerCase $fixture $index $archive -BeforeRequest -ExpectedRefusal (
                'Publisher certificate does not match the independently supplied pin.')
        }
        finally { $fixture.PublisherSha256 = $pin }
        if ($fixture.Version -cne '') { throw 'Publisher refusal selected a release.' }

        $dry = Invoke-OnlineControllerCase $fixture $index $archive -DryRun
        $expectedExecutable = Join-Path $fixtureRoot 'versions\1.2.3\exacopy.exe'
        if ($dry.status -cne 'would_install' -or $dry.path -cne $expectedExecutable -or $fixture.Version -cne '1.2.3') {
            throw 'Latest dry run did not authenticate the exact selected version.'
        }
        Assert-ExaCopyExactEntries $fixturePrograms @()
        Assert-ExaCopyExactEntries $fixtureLocal @('Programs', 'publisher.der', 'unrelated.txt')

        $installed = Invoke-OnlineControllerCase $fixture $index $archive
        if ($installed.status -cne 'installed' -or $installed.path -cne $expectedExecutable -or
            $installed.launcher -cne (Join-Path $fixtureRoot 'bin\exacopy.ps1')) {
            throw 'Latest install did not publish the selected version and launcher.'
        }
        $before = Get-OnlineFixtureInstalledHashes $fixture
        if ($before.'versions\1.2.3\exacopy.exe' -cne $payloadHash -or
            $before.'release.manifest' -cne (Get-ExaCopySha256 $manifest) -or
            $before.'bin\selected' -cne (Get-ExaCopySha256 (Get-ExaCopyLauncherSelection '1.2.3' $before.'release.manifest'))) {
            throw 'Latest installation differs from the exact selected signed bytes.'
        }

        $originalInstalled = $before | ConvertTo-Json -Compress
        foreach ($refused in @(
            @{ Index = $index; ExpectedRefusal = 'Release ZIP SHA-256 differs from the pinned-tag checksum.' }
            @{ Index = $foreignIndex; ExpectedRefusal = 'Detached release signature verification failed.' }
        )) {
            Invoke-OnlineControllerCase $fixture -Archive $foreignArchive @refused
            $after = Get-OnlineFixtureInstalledHashes $fixture
            if (($after | ConvertTo-Json -Compress) -cne $originalInstalled) {
                throw 'Latest refusal changed the owned installation.'
            }
            Assert-ExaCopySameBytes $unrelated (Read-ExaCopyBoundedBytes $sentinel 1024)
            Assert-ExaCopySameBytes $publisher.Certificate (Read-ExaCopyBoundedBytes $certificate $ExaCopyCertLimit)
            Assert-ExaCopyExactEntries $fixtureLocal @('Programs', 'publisher.der', 'unrelated.txt')
            Assert-ExaCopyExactEntries $fixturePrograms @('ExaCopy')
        }
        if ((Get-ExaCopySha256 (Read-ExaCopyBoundedBytes (Resolve-ExaCopyWindowsPath $Artifact) 32MB)) -cne $payloadHash) {
            throw 'Latest controller changed the separate source input.'
        }

        if ((Uninstall-ExaCopySignedVersion $fixture -Quiesced).status -cne 'uninstalled') {
            throw 'The private latest-controller fixture could not withdraw the installed version.'
        }
        Assert-ExaCopyContextAncestors $fixture $fixturePrograms
        $versions = Join-Path $fixtureRoot 'versions'
        Confirm-ExaCopyOwnerAcl $fixtureRoot $fixtureOwner -Root
        Confirm-ExaCopyOwnerAcl $versions $fixtureOwner
        Assert-ExaCopyExactEntries $fixtureLocal @('Programs', 'publisher.der', 'unrelated.txt')
        Assert-ExaCopyExactEntries $fixturePrograms @('ExaCopy')
        Assert-ExaCopyExactEntries $fixtureRoot @('owner.marker', 'release.manifest', 'release.sig', 'versions')
        Assert-ExaCopyExactEntries $versions @()
        foreach ($directory in @($versions, $fixtureRoot, $fixturePrograms, $fixtureLocal)) { Assert-ExaCopyNoNamedStreams $directory }
        foreach ($name in @('owner.marker', 'release.manifest', 'release.sig')) {
            $limit = if ($name -ceq 'owner.marker') { $ExaCopyOwnerLimit }
                     elseif ($name -ceq 'release.manifest') { $ExaCopyManifestLimit }
                     else { $ExaCopySignatureLimit }
            $retained = Read-ExaCopyBoundedBytes (Join-Path $fixtureRoot $name) $limit
            if ((Get-ExaCopySha256 $retained) -cne $before.$name) {
                throw 'Withdrawal changed retained fixture provenance.'
            }
        }
        Assert-ExaCopySameBytes $unrelated (Read-ExaCopyBoundedBytes $sentinel 1024)
        Assert-ExaCopySameBytes $publisher.Certificate (Read-ExaCopyBoundedBytes $certificate $ExaCopyCertLimit)
        $ownedFiles = @($certificate, $sentinel, (Join-Path $fixtureRoot 'owner.marker'),
            (Join-Path $fixtureRoot 'release.manifest'), (Join-Path $fixtureRoot 'release.sig'))
        foreach ($file in $ownedFiles) {
            [void](Confirm-ExaCopyPath $file -File)
            Assert-ExaCopyNoNamedStreams $file
        }
        foreach ($file in $ownedFiles) { [IO.File]::Delete($file) }
        foreach ($directory in @($versions, $fixtureRoot, $fixturePrograms, $fixtureLocal)) { [IO.Directory]::Delete($directory, $false) }
        if (Get-ExaCopyNodeExists $fixtureLocal) { throw 'Owned latest-controller fixture still exists after cleanup.' }
        Write-Output "Windows latest controller used exact fixture executable SHA-256 $payloadHash."
        Write-Output 'windows_latest_controller=passed controls=5 cleanup=verified'
    }
    finally {
        if ($null -ne $foreign) { $foreign.SigningKey.Dispose() }
        if ($null -ne $publisher) { $publisher.SigningKey.Dispose() }
        $fixtureAncestry.Dispose()
    }
}
