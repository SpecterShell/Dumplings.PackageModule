# SPDX-License-Identifier: Apache-2.0
. (Join-Path $PSScriptRoot '..\Support\TestBootstrap.ps1')

BeforeAll {
  . (Join-Path $PSScriptRoot '..\..\Index.ps1')

  function New-TestPendingContent {
    param ([string]$Version = '1.0', [string]$Identifier = 'Vendor.Package')
    $Common = "PackageIdentifier: ${Identifier}`nPackageVersion: '${Version}'`n"
    $Header = "# Created with YamlCreate.ps1 Dumplings Mod`n# yaml-language-server: `$schema=https://aka.ms/winget-manifest."
    return [ordered]@{
      Version   = "${Header}version.1.12.0.schema.json`n${Common}DefaultLocale: en-US`nManifestType: version`nManifestVersion: 1.12.0`n"
      Installer = "${Header}installer.1.12.0.schema.json`n${Common}InstallerType: nullsoft`nInstallers:`n- Architecture: x64`n  InstallerUrl: https://example.test/setup.exe`n  InstallerSha256: $('A' * 64)`nManifestType: installer`nManifestVersion: 1.12.0`n"
      Locale    = [ordered]@{ 'en-US' = "${Header}defaultLocale.1.12.0.schema.json`n${Common}PackageLocale: en-US`nPublisher: Vendor`nPackageName: Package`nLicense: MIT`nShortDescription: Test package.`nManifestType: defaultLocale`nManifestVersion: 1.12.0`n" }
    }
  }

  function New-TestPendingPullRequest {
    param ([int]$Number = 42, [string]$Version = '1.0', [string]$Author = 'TrustedBot')
    [pscustomobject]@{
      number = $Number; state = 'open'; draft = $false; merged = $false
      title = "New package: Vendor.Package version ${Version}"
      html_url = "https://github.com/microsoft/winget-pkgs/pull/${Number}"
      updated_at = '2026-10-15T00:00:00Z'; changed_files = 3
      user = [pscustomobject]@{ login = $Author }
      base = [pscustomobject]@{ ref = 'master'; repo = [pscustomobject]@{ full_name = 'microsoft/winget-pkgs' } }
      head = [pscustomobject]@{
        sha = $Number.ToString('x40'); ref = 'pending-package'
        repo = [pscustomobject]@{ full_name = "${Author}/winget-pkgs"; default_branch = 'master' }
      }
    }
  }

  function New-TestPendingFiles {
    param ([string]$Version = '1.0')
    foreach ($Name in @('Vendor.Package.yaml', 'Vendor.Package.installer.yaml', 'Vendor.Package.locale.en-US.yaml')) {
      [pscustomobject]@{ filename = "manifests/v/Vendor/Package/${Version}/${Name}"; status = 'added' }
    }
  }

  function New-TestPendingTask {
    $Task = [pscustomobject]@{ Logs = [Collections.Generic.List[object]]::new() }
    $Task | Add-Member ScriptMethod Log { param($Message, $Level) $this.Logs.Add([pscustomobject]@{ Message = $Message; Level = $Level }) }
    return $Task
  }

  function New-TestBranchCommit {
    param (
      [parameter(position = 0, Mandatory)] [string]$Sha,
      [parameter(position = 1, Mandatory)] [string]$Tree,
      [parameter(position = 2, Mandatory)] [string]$Parent,
      [parameter(position = 3, Mandatory)] [string]$Message
    )
    [pscustomobject]@{
      sha     = $Sha
      commit  = [pscustomobject]@{
        message = $Message
        tree    = [pscustomobject]@{ sha = $Tree }
      }
      parents = @([pscustomobject]@{ sha = $Parent })
    }
  }

  function New-TestPendingReplacementFiles {
    param ([string]$Version = '2.0', [string]$PreviousVersion = '1.0', [int]$RenameCount = 2)
    $Added = @(New-TestPendingFiles -Version $Version)
    $Removed = @(New-TestPendingFiles -Version $PreviousVersion)
    for ($Index = 0; $Index -lt $Added.Count; $Index++) {
      if ($Index -lt $RenameCount) {
        $Added[$Index].status = 'renamed'
        $Added[$Index] | Add-Member NoteProperty previous_filename $Removed[$Index].filename
      } else {
        $Removed[$Index].status = 'removed'
        $Removed[$Index]
      }
      $Added[$Index]
    }
  }
}

Describe 'Trusted pending-package reference selection' -Tag Unit {
  BeforeEach {
    $Script:Task = New-TestPendingTask
    $Script:PullRequests = @{ 42 = New-TestPendingPullRequest }
    $Script:Versions = @{ 42 = '1.0' }
    $Script:Files = @{ 42 = @(New-TestPendingFiles) }
    $Script:Parameters = @{ Task = $Script:Task; PackageIdentifier = 'Vendor.Package'; TrustedUser = @('TrustedBot'); RepoOwner = 'microsoft'; RepoName = 'winget-pkgs'; RepoBranch = 'master'; RootPath = 'manifests' }
    Mock Find-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage {
      @{ items = @($Script:PullRequests.Values); incomplete_results = $false; total_count = $Script:PullRequests.Count }
    }
    Mock Get-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage { $Script:PullRequests[[int]$PullRequestNumber] }
    Mock Get-WinGetGitHubPullRequestFile -ModuleName WinGetPendingPackage { $Script:Files[[int]$PullRequestNumber] }
    Mock Read-WinGetGitHubManifests -ModuleName WinGetPendingPackage {
      $Number = $Script:PullRequests.Keys.Where({ $Script:PullRequests[$_].head.sha -ceq $RepoBranch })[0]
      New-TestPendingContent -Version $Script:Versions[$Number]
    }
  }

  It 'selects a valid addition and reads content at its immutable head SHA' {
    try { $Result = Get-WinGetPendingPackageReference @Script:Parameters }
    catch { throw "$_ Candidate diagnostics: $($Script:Task.Logs.Message -join '; ')" }
    $Result.PackageVersion | Should -Be '1.0'
    $Result.Manifest.PackageIdentifier | Should -BeExactly 'Vendor.Package'
    $Result.Paths | Should -HaveCount 3
    Should -Invoke Find-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $Query -like '*is:open*' }
    Should -Invoke Read-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $RepoBranch -ceq (42).ToString('x40') -and $RepoOwner -eq 'TrustedBot' }
  }

  It 'accepts trusted PR manifests containing hexadecimal InstallShield HRESULTs' {
    Mock Read-WinGetGitHubManifests -ModuleName WinGetPendingPackage {
      $Content = New-TestPendingContent
      $Content.Installer = $Content.Installer.Replace('Installers:', "ExpectedReturnCodes:`n- InstallerReturnCode: 0x8004070b`n  ReturnResponse: invalidParameter`n- InstallerReturnCode: 0x80040711`n  ReturnResponse: installInProgress`nInstallers:")
      $Content
    }
    $Reference = Get-WinGetPendingPackageReference @Script:Parameters
    $Reference.PullRequest.number | Should -Be 42
    $Reference.Manifest.Installers[0].ExpectedReturnCodes.InstallerReturnCode | Should -Be @(2147747595L, 2147747601L)
    $Script:Task.Logs | Should -BeNullOrEmpty
  }

  It 'ignores higher versions in closed or merged PRs' {
    foreach ($Number in 43, 44) {
      $Script:PullRequests[$Number] = New-TestPendingPullRequest -Number $Number -Version '10.0'
      $Script:Versions[$Number] = '10.0'
      $Script:Files[$Number] = @(New-TestPendingFiles -Version '10.0')
    }
    $Script:PullRequests[43].state = 'closed'
    $Script:PullRequests[44].merged = $true
    (Get-WinGetPendingPackageReference @Script:Parameters).PullRequest.number | Should -Be 42
    Should -Invoke Read-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1
  }

  It 'chooses the highest manifest version rather than title or update time' {
    $Script:PullRequests[43] = New-TestPendingPullRequest -Number 43 -Version '10.0'
    $Script:PullRequests[42].title = 'New package: Vendor.Package version 999.0'
    $Script:PullRequests[42].updated_at = '2026-10-15T01:00:00Z'
    $Script:Versions[42] = '9.0'; $Script:Files[42] = @(New-TestPendingFiles -Version '9.0')
    $Script:Versions[43] = '10.0'
    $Script:Files[43] = @(New-TestPendingFiles -Version '10.0')
    (Get-WinGetPendingPackageReference @Script:Parameters).PullRequest.number | Should -Be 43
  }

  It 'uses recent update time and then PR number to break equal-version ties' {
    $Script:PullRequests[43] = New-TestPendingPullRequest -Number 43
    $Script:Versions[43] = '1.0'; $Script:Files[43] = @(New-TestPendingFiles)
    (Get-WinGetPendingPackageReference @Script:Parameters).PullRequest.number | Should -Be 43
    $Script:PullRequests[42].updated_at = '2026-10-15T01:00:00Z'
    (Get-WinGetPendingPackageReference @Script:Parameters).PullRequest.number | Should -Be 42
  }

  It 'rejects unsafe PRs: <_>' -ForEach @('untrusted', 'closed', 'draft', 'merged', 'wrong-base', 'wrong-repo', 'modified', 'removed', 'unrelated', 'multiple-versions', 'truncated', 'bad-content', 'invalid-schema') {
    switch ($_) {
      untrusted { $Script:PullRequests[42].user.login = 'OtherBot' }
      closed { $Script:PullRequests[42].state = 'closed' }
      draft { $Script:PullRequests[42].draft = $true }
      merged { $Script:PullRequests[42].merged = $true }
      wrong-base { $Script:PullRequests[42].base.ref = 'other' }
      wrong-repo { $Script:PullRequests[42].base.repo.full_name = 'other/winget-pkgs' }
      modified { $Script:Files[42][0].status = 'modified' }
      removed { $Script:Files[42][0].status = 'removed' }
      unrelated { $Script:Files[42][0].filename = 'README.md' }
      multiple-versions { $Script:Files[42][0].filename = 'manifests/v/Vendor/Package/2.0/Vendor.Package.yaml' }
      truncated { $Script:PullRequests[42].changed_files = 4 }
      bad-content { Mock Read-WinGetGitHubManifests -ModuleName WinGetPendingPackage { New-TestPendingContent -Identifier 'Other.Package' } }
      invalid-schema { Mock Read-WinGetGitHubManifests -ModuleName WinGetPendingPackage { $Content = New-TestPendingContent; $Content.Installer = $Content.Installer -replace 'Architecture: x64', 'Architecture: invalid'; $Content } }
    }
    { Get-WinGetPendingPackageReference @Script:Parameters } | Should -Throw '*No trusted open PR*'
  }

  It 'rejects query injection in the trusted-user allowlist before searching' {
    $Script:Parameters.TrustedUser = @('TrustedBot author:Untrusted')
    { Get-WinGetPendingPackageReference @Script:Parameters } | Should -Throw '*Invalid trusted GitHub*'
    Should -Invoke Find-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage -Exactly 0
  }

  It 'allows normal submission when no newer existing-package PR is eligible' {
    $Script:Parameters.PublishedPackageVersion = '1.0'
    $Script:Parameters.AllowMissing = $true
    Get-WinGetPendingPackageReference @Script:Parameters | Should -BeNullOrEmpty
    Should -Invoke Read-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
  }

  It 'selects only versions newer than the published package' {
    $Script:Parameters.PublishedPackageVersion = '1.0'
    $Script:PullRequests[43] = New-TestPendingPullRequest -Number 43 -Version '2.0'
    $Script:Versions[43] = '2.0'
    $Script:Files[43] = @(New-TestPendingFiles -Version '2.0')
    (Get-WinGetPendingPackageReference @Script:Parameters).PullRequest.number | Should -Be 43
  }

  It 'selects the PR that adds the submitted version even when it sorts below the published one' {
    # A build the publisher no longer serves is delivered beside the versions that followed it, so
    # the PR that already adds it is the one the submission rewrites in place.
    $Script:Parameters.PublishedPackageVersion = '4.280.1.1002'
    $Script:Parameters.SubmittedPackageVersion = '4.80.0.1060'
    $Script:Versions[42] = '4.80.0.1060'
    $Script:Files[42] = @(New-TestPendingFiles -Version '4.80.0.1060')

    (Get-WinGetPendingPackageReference @Script:Parameters).PullRequest.number | Should -Be 42
  }

  It 'keeps the published-version gate when the submission names no version' {
    $Script:Parameters.PublishedPackageVersion = '4.280.1.1002'
    $Script:Parameters.AllowMissing = $true
    $Script:Versions[42] = '4.80.0.1060'
    $Script:Files[42] = @(New-TestPendingFiles -Version '4.80.0.1060')

    Get-WinGetPendingPackageReference @Script:Parameters | Should -BeNullOrEmpty
    $Script:Task.Logs.Where({ $_.Level -eq 'Warning' }).Message | Should -BeLike '*4.80.0.1060*does not sort above*4.280.1.1002*'
  }

  It 'prefers the submitted version over a higher pending version another PR states' {
    $Script:Parameters.PublishedPackageVersion = '4.280.1.1002'
    $Script:Parameters.SubmittedPackageVersion = '4.80.0.1060'
    $Script:Versions[42] = '4.80.0.1060'
    $Script:Files[42] = @(New-TestPendingFiles -Version '4.80.0.1060')
    $Script:PullRequests[43] = New-TestPendingPullRequest -Number 43 -Version '5.22.0.1102'
    $Script:Versions[43] = '5.22.0.1102'
    $Script:Files[43] = @(New-TestPendingFiles -Version '5.22.0.1102')

    (Get-WinGetPendingPackageReference @Script:Parameters).PullRequest.number | Should -Be 42
  }

  It 'explains when a changed version scheme sorts below the published version' {
    $Script:Parameters.PublishedPackageVersion = '4.0.0.0-nightly20260509'
    $Script:Parameters.AllowMissing = $true
    $Script:Files[42] = @(New-TestPendingFiles -Version '4.0.0-nightly.20261102')
    Get-WinGetPendingPackageReference @Script:Parameters | Should -BeNullOrEmpty
    $Script:Task.Logs.Where({ $_.Level -eq 'Warning' }).Message | Should -BeLike '*4.0.0-nightly.20261102*does not sort above*4.0.0.0-nightly20260509*'
    Should -Invoke Read-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
  }

  It 'accepts one added version and one complete older-version removal' {
    $Script:Parameters.PublishedPackageVersion = '1.0'
    $Script:Versions[42] = '2.0'
    $Script:PullRequests[42].base | Add-Member NoteProperty sha ('a' * 40)
    $Script:PullRequests[42].changed_files = 6
    $Removed = @(New-TestPendingFiles | ForEach-Object { $_.status = 'removed'; $_ })
    $Script:Files[42] = @(New-TestPendingFiles -Version '2.0') + $Removed
    Mock Get-WinGetGitHubManifests -ModuleName WinGetPendingPackage {
      New-TestPendingFiles | ForEach-Object { [pscustomobject]@{ path = Split-Path $_.filename -Leaf } }
    }
    $Reference = Get-WinGetPendingPackageReference @Script:Parameters
    $Reference.PackageVersion | Should -Be '2.0'
    $Reference.Paths | Should -HaveCount 3
    $Reference.RemovedPaths | Should -HaveCount 3
    $Reference.RemovedPackageVersion | Should -Be '1.0'
    Should -Invoke Get-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $RepoBranch -ceq ('a' * 40) -and $PackageVersion -eq '1.0' }
  }

  It 'accepts a complete version replacement with <RenameCount> GitHub renames and extra locale=<ExtraLocale>' -ForEach @(@{ RenameCount = 2; ExtraLocale = $true }, @{ RenameCount = 3; ExtraLocale = $false }) {
    $Script:Parameters.PublishedPackageVersion = '1.0'
    $Script:Versions[42] = '2.0'
    $Script:PullRequests[42].base | Add-Member NoteProperty sha ('a' * 40)
    $Script:Files[42] = @(New-TestPendingReplacementFiles -RenameCount $RenameCount)
    if ($ExtraLocale) {
      # PR #468783 adds a localization while GitHub labels two moved files as renames.
      $Script:Files[42] += [pscustomobject]@{ filename = 'manifests/v/Vendor/Package/2.0/Vendor.Package.locale.zh-CN.yaml'; status = 'added' }
      Mock Read-WinGetGitHubManifests -ModuleName WinGetPendingPackage {
        $Content = New-TestPendingContent -Version '2.0'
        $Content.Locale['zh-CN'] = $Content.Locale['en-US'].Replace('defaultLocale', 'locale').Replace('PackageLocale: en-US', 'PackageLocale: zh-CN')
        $Content
      }
    }
    $Script:PullRequests[42].changed_files = $Script:Files[42].Count
    Mock Get-WinGetGitHubManifests -ModuleName WinGetPendingPackage {
      New-TestPendingFiles | ForEach-Object { [pscustomobject]@{ path = Split-Path $_.filename -Leaf } }
    }
    $Reference = Get-WinGetPendingPackageReference @Script:Parameters
    $Reference.PackageVersion | Should -Be '2.0'
    $Reference.Paths | Should -HaveCount (3 + [int]$ExtraLocale)
    $Reference.RemovedPaths | Should -HaveCount 3
    $Reference.RemovedPackageVersion | Should -Be '1.0'
    $Reference.Paths | Should -Contain 'manifests/v/Vendor/Package/2.0/Vendor.Package.yaml'
    $Reference.RemovedPaths | Should -Contain 'manifests/v/Vendor/Package/1.0/Vendor.Package.yaml'
    $Script:Task.Logs | Should -BeNullOrEmpty
    Should -Invoke Get-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $RepoBranch -ceq ('a' * 40) }
  }

  It 'rejects unsafe rename-based replacements: <_>' -ForEach @('missing-source', 'unrelated-source', 'other-package', 'same-path', 'same-version', 'partial-removal', 'multiple-removals', 'duplicate-addition', 'duplicate-removal', 'missing-package') {
    $Script:Parameters.PublishedPackageVersion = '1.0'
    $Script:Versions[42] = '2.0'
    $Script:PullRequests[42].base | Add-Member NoteProperty sha ('a' * 40)
    $Script:Files[42] = @(New-TestPendingReplacementFiles -RenameCount 3)
    switch ($_) {
      missing-source { $Script:Files[42][0].previous_filename = '' }
      unrelated-source { $Script:Files[42][0].previous_filename = 'README.md' }
      other-package { $Script:Files[42][0].previous_filename = 'manifests/o/Other/Package/1.0/Other.Package.yaml' }
      same-path { $Script:Files[42][0].previous_filename = $Script:Files[42][0].filename }
      same-version { for ($Index = 0; $Index -lt 3; $Index++) { $Script:Files[42][$Index].previous_filename = $Script:Files[42][($Index + 1) % 3].filename } }
      partial-removal { $Script:Files[42][0].status = 'added' }
      multiple-removals { $Script:Files[42][0].previous_filename = $Script:Files[42][0].previous_filename.Replace('/1.0/', '/0.9/') }
      duplicate-addition { $Script:Files[42] += $Script:Files[42][0] }
      duplicate-removal { $Script:Files[42][1].previous_filename = $Script:Files[42][0].previous_filename }
      missing-package { $Script:Parameters.Remove('PublishedPackageVersion') }
    }
    $Script:PullRequests[42].changed_files = $Script:Files[42].Count
    Mock Get-WinGetGitHubManifests -ModuleName WinGetPendingPackage {
      New-TestPendingFiles | ForEach-Object { [pscustomobject]@{ path = Split-Path $_.filename -Leaf } }
    }
    { Get-WinGetPendingPackageReference @Script:Parameters } | Should -Throw '*No trusted open PR*'
    Should -Invoke Read-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
  }

  It 'rejects invalid existing-package removals: <_>' -ForEach @('partial', 'two-versions', 'unpublished', 'modified', 'renamed') {
    $Script:Parameters.PublishedPackageVersion = '1.0'
    $Script:Versions[42] = '2.0'
    $Script:PullRequests[42].base | Add-Member NoteProperty sha ('a' * 40)
    $Removed = @(New-TestPendingFiles | ForEach-Object { $_.status = 'removed'; $_ })
    switch ($_) {
      partial { $Removed = @($Removed | Select-Object -First 2) }
      two-versions { $Removed[0].filename = $Removed[0].filename.Replace('/1.0/', '/0.9/') }
      unpublished { foreach ($File in $Removed) { $File.filename = $File.filename.Replace('/1.0/', '/1.5/') } }
      modified { $Removed[0].status = 'modified' }
      renamed { $Removed[0].status = 'renamed' }
    }
    $Script:Files[42] = @(New-TestPendingFiles -Version '2.0') + $Removed
    $Script:PullRequests[42].changed_files = $Script:Files[42].Count
    Mock Get-WinGetGitHubManifests -ModuleName WinGetPendingPackage {
      New-TestPendingFiles | ForEach-Object { [pscustomobject]@{ path = Split-Path $_.filename -Leaf } }
    }
    { Get-WinGetPendingPackageReference @Script:Parameters } | Should -Throw '*No trusted open PR*'
  }

  It 'does not treat incomplete or failed search results as an absent package' {
    Mock Find-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage { @{ incomplete_results = $true } }
    { Get-WinGetPendingPackageReference @Script:Parameters } | Should -Throw '*incomplete*'
    Mock Find-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage { throw 'HTTP 429' }
    { Get-WinGetPendingPackageReference @Script:Parameters } | Should -Throw '*429*'
  }

  It 'warns when recent search results are limited' {
    Mock Find-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage { @{ items = @($Script:PullRequests[42]); incomplete_results = $false; total_count = 31 } }
    $null = Get-WinGetPendingPackageReference @Script:Parameters
    $Script:Task.Logs.Where({ $_.Level -eq 'Warning' }).Message | Should -BeLike '*limited to the 30*'
  }

  It 'refuses a PR that moves between metadata and file-list reads' {
    $Script:MetadataReads = 0
    Mock Get-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage {
      $Script:MetadataReads++
      $Result = New-TestPendingPullRequest
      if ($Script:MetadataReads -gt 1) { $Result.head.sha = 'f' * 40 }
      $Result
    }
    { Get-WinGetPendingPackageReference @Script:Parameters } | Should -Throw '*No trusted open PR*'
    Should -Invoke Read-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
  }

  It 'rejects a PR that becomes <_> during discovery' -ForEach @('closed', 'merged') {
    $Script:MetadataReads = 0
    $Script:ChangedState = $_
    Mock Get-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage {
      $Script:MetadataReads++
      $Result = New-TestPendingPullRequest
      if ($Script:MetadataReads -gt 1) {
        if ($Script:ChangedState -eq 'closed') { $Result.state = 'closed' } else { $Result.merged = $true }
      }
      $Result
    }
    { Get-WinGetPendingPackageReference @Script:Parameters } | Should -Throw '*No trusted open PR*'
    Should -Invoke Read-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
  }
}

Describe 'Pending PR updates and exact-content comparison' -Tag Unit {
  BeforeAll {
    $Variable = Get-Variable -Name DumplingsSecret -Scope Global -ErrorAction SilentlyContinue
    $Script:HadDumplingsSecret = $null -ne $Variable
    $Script:OriginalDumplingsSecret = $Variable ? $Variable.Value : $null
  }

  AfterAll {
    if ($Script:HadDumplingsSecret) { $Global:DumplingsSecret = $Script:OriginalDumplingsSecret }
    else { Remove-Variable -Name DumplingsSecret -Scope Global -ErrorAction SilentlyContinue }
  }

  BeforeEach {
    # All credential tests use in-memory fake secrets; never load Secret.yaml.
    $Global:DumplingsSecret = [ordered]@{}
    $Script:Task = New-TestPendingTask
    $Script:Content = New-TestPendingContent
    $Script:Reference = [pscustomobject]@{
      PullRequest = New-TestPendingPullRequest; PackageVersion = '1.0'
      RepoOwner = 'TrustedBot'; RepoName = 'winget-pkgs'; RepoBranch = 'pending-package'; HeadSha = (42).ToString('x40')
      Content = $Script:Content; Manifest = ConvertFrom-WinGetManifestYaml -Content $Script:Content
      Paths = @(New-TestPendingFiles).filename
    }
    $Script:Parameters = @{ Task = $Script:Task; Reference = $Script:Reference; Content = (New-TestPendingContent -Version '2.0'); PackageVersion = '2.0'; Title = 'New package: Vendor.Package version 2.0'; RepoOwner = 'microsoft'; RepoName = 'winget-pkgs'; RootPath = 'manifests' }
    Mock Get-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage { New-TestPendingPullRequest }
    Mock Get-WinGetGitHubPullRequestFile -ModuleName WinGetPendingPackage { New-TestPendingFiles }
    Mock Invoke-GitHubApi -ModuleName WinGetPendingPackage { @{ permissions = @{ push = $true } } }
    Mock Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage { 'c' * 40 }
    Mock Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage {}
    Mock Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage { throw 'Unexpected author-token probe.' }
  }

  It 'reports identical documents as unchanged even when the locales are enumerated in another order' {
    # A published set is stored alphabetically while a generated one states the default locale first, so
    # the comparison has to order by path. A dictionary offers no property for the pipeline to sort by,
    # and an unsorted comparison reported every identical set as changed, which committed empty changes.
    function New-TestTwoLocaleBundle {
      param ([string[]]$Order)
      $Default = (New-TestPendingContent -Version '1.0').Locale['en-US']
      $Bundle = [ordered]@{ Version = $Script:Content.Version; Installer = $Script:Content.Installer; Locale = [ordered]@{} }
      $Documents = [ordered]@{ 'en-US' = $Default; 'zh-CN' = $Default.Replace('PackageLocale: en-US', 'PackageLocale: zh-CN').Replace('ManifestType: defaultLocale', 'ManifestType: locale') }
      $Order | ForEach-Object { $Bundle.Locale[$_] = $Documents[$_] }
      return $Bundle
    }

    $ReferenceContent = New-TestTwoLocaleBundle -Order @('en-US', 'zh-CN')
    $Reference = [pscustomobject]@{ Content = $ReferenceContent; PackageVersion = '1.0'; Manifest = (ConvertFrom-WinGetManifestYaml -Content $ReferenceContent) }

    Test-WinGetPendingPackageContentEquality -Reference $Reference -Content (New-TestTwoLocaleBundle -Order @('en-US', 'zh-CN')) -PackageVersion '1.0' -RootPath 'manifests' | Should -BeTrue
    Test-WinGetPendingPackageContentEquality -Reference $Reference -Content (New-TestTwoLocaleBundle -Order @('zh-CN', 'en-US')) -PackageVersion '1.0' -RootPath 'manifests' | Should -BeTrue -Because 'the order of the locale documents is not a change'

    $Changed = New-TestTwoLocaleBundle -Order @('zh-CN', 'en-US')
    $Changed.Locale['en-US'] = $Changed.Locale['en-US'].Replace('ShortDescription: Test package.', 'ShortDescription: Changed package.')
    Test-WinGetPendingPackageContentEquality -Reference $Reference -Content $Changed -PackageVersion '1.0' -RootPath 'manifests' | Should -BeFalse -Because 'a real change must still be reported'
  }

  It 'rewinds the branch to the first commit that changed it before deciding what to write' {
    # A run that had nothing to change used to leave a commit behind that repeats the branch content, so
    # the request gained a review step that reviewed nothing. The branch is rewound to the first commit
    # that changed it, which keeps every file exactly as it was.
    $Global:TestPendingHistory = @(
      [pscustomobject]@{ sha = 'c' * 40; commit = [pscustomobject]@{ tree = [pscustomobject]@{ sha = 't1' }; message = 'Add version (pending PR #42; 1)' }; parents = @([pscustomobject]@{ sha = 'b' * 40 }) }
      [pscustomobject]@{ sha = 'b' * 40; commit = [pscustomobject]@{ tree = [pscustomobject]@{ sha = 't1' }; message = 'Add version'; parents = @([pscustomobject]@{ sha = 'a' * 40 }) } }
    )
    Mock Invoke-GitHubApi -ModuleName WinGetPendingPackage {
      if ($Method -eq 'Patch') { return $null }
      if ($Uri -match '/commits\?') { return @($Global:TestPendingHistory) }
      return @{ permissions = @{ push = $true } }
    }
    Mock Get-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage {
      $PullRequest = New-TestPendingPullRequest
      $PullRequest.head.sha = ('b' * 40)
      $PullRequest
    }
    $Script:Reference.HeadSha = ('c' * 40)

    Update-WinGetPendingPackagePullRequest @Script:Parameters

    Should -Invoke Invoke-GitHubApi -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $Method -eq 'Patch' -and $Body.sha -eq ('b' * 40) -and $Body.force }
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $RepoSha -eq ('b' * 40) }
    ($Script:Task.Logs | ForEach-Object { $_.Message }) -join "`n" | Should -BeLike "*Dropped the commits of PR #42*"
  }

  It 'leaves a repeated commit a person wrote alone' {
    $Global:TestPendingHistory = @(
      [pscustomobject]@{ sha = 'c' * 40; commit = [pscustomobject]@{ tree = [pscustomobject]@{ sha = 't0' }; message = 'Rerun the checks'; parents = @([pscustomobject]@{ sha = 'b' * 40 }) } }
      [pscustomobject]@{ sha = 'b' * 40; commit = [pscustomobject]@{ tree = [pscustomobject]@{ sha = 't0' }; message = 'Add version'; parents = @([pscustomobject]@{ sha = 'a' * 40 }) } }
    )
    Mock Invoke-GitHubApi -ModuleName WinGetPendingPackage {
      if ($Method -eq 'Patch') { return $null }
      if ($Uri -match '/commits\?') { return @($Global:TestPendingHistory) }
      return @{ permissions = @{ push = $true } }
    }

    Update-WinGetPendingPackagePullRequest @Script:Parameters

    Should -Invoke Invoke-GitHubApi -ModuleName WinGetPendingPackage -Exactly 0 -ParameterFilter { $Method -eq 'Patch' }
  }

  It 'leaves the branch alone when it moved since the head was captured' {
    $Global:TestPendingHistory = @(
      [pscustomobject]@{ sha = 'c' * 40; commit = [pscustomobject]@{ tree = [pscustomobject]@{ sha = 't1' }; message = 'Add version (pending PR #42; 1)'; parents = @([pscustomobject]@{ sha = 'b' * 40 }) } }
      [pscustomobject]@{ sha = 'b' * 40; commit = [pscustomobject]@{ tree = [pscustomobject]@{ sha = 't0' }; message = 'Add version'; parents = @([pscustomobject]@{ sha = 'a' * 40 }) } }
    )
    Mock Invoke-GitHubApi -ModuleName WinGetPendingPackage {
      if ($Method -eq 'Patch') { return $null }
      if ($Uri -match '/commits\?') { return @($Global:TestPendingHistory) }
      return @{ permissions = @{ push = $true } }
    }
    $Script:Reference.HeadSha = ('e' * 40)

    { Update-WinGetPendingPackagePullRequest @Script:Parameters } | Should -Throw '*changed or closed*'
    Should -Invoke Invoke-GitHubApi -ModuleName WinGetPendingPackage -Exactly 0 -ParameterFilter { $Method -eq 'Patch' }
  }
  It 'atomically adds the new version and removes only the captured pending paths' {
    Update-WinGetPendingPackagePullRequest @Script:Parameters
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter {
      $RequireUnchangedHead -and $RepoSha -ceq (42).ToString('x40') -and $RepoOwner -eq 'TrustedBot' -and $RemovePath.Count -eq 3 -and $PackageVersion -eq '2.0'
    }
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter {
      $PullRequestNumber -eq 42 -and $Title -ceq 'New package: Vendor.Package version 2.0' -and $RepoOwner -eq 'microsoft' -and $RepoName -eq 'winget-pkgs'
    }
  }

  It 'rejects a changed or closed PR before any mutation: <_>' -ForEach @('advanced', 'closed', 'merged', 'default-branch', 'no-permission', 'changed-delta') {
    switch ($_) {
      advanced { Mock Get-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage { $Result = New-TestPendingPullRequest; $Result.head.sha = 'f' * 40; $Result } }
      closed { Mock Get-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage { $Result = New-TestPendingPullRequest; $Result.state = 'closed'; $Result } }
      merged { Mock Get-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage { $Result = New-TestPendingPullRequest; $Result.merged = $true; $Result } }
      default-branch { $Script:Reference.RepoBranch = 'master'; Mock Get-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage { $Result = New-TestPendingPullRequest; $Result.head.ref = 'master'; $Result } }
      no-permission { Mock Invoke-GitHubApi -ModuleName WinGetPendingPackage { @{ permissions = @{ push = $false } } } }
      changed-delta { Mock Get-WinGetGitHubPullRequestFile -ModuleName WinGetPendingPackage { $Files = @(New-TestPendingFiles); $Files[0].status = 'modified'; $Files } }
    }
    { Update-WinGetPendingPackagePullRequest @Script:Parameters } | Should -Throw
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 0
  }

  It 'reports partial success when title editing fails after the manifest commit succeeds' {
    Mock Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage { throw 'Title permission denied' }
    { Update-WinGetPendingPackagePullRequest @Script:Parameters } | Should -Throw '*contains the requested manifests*updating its title failed*'
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1
  }

  It 'preserves captured published-version removals without deleting absent files again' {
    $Removed = @(New-TestPendingFiles -Version '0.5' | ForEach-Object { $_.status = 'removed'; $_ })
    $Script:Reference | Add-Member NoteProperty RemovedPaths $Removed.filename
    $Script:Reference | Add-Member NoteProperty RemovedPackageVersion '0.5'
    $Script:CapturedRemoved = $Removed
    Mock Get-WinGetGitHubPullRequestFile -ModuleName WinGetPendingPackage { @(New-TestPendingFiles) + $Script:CapturedRemoved }
    Update-WinGetPendingPackagePullRequest @Script:Parameters -RemovePackageVersion '0.5'
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $RemovePath.Count -eq 3 -and @($RemovePath | Where-Object { $_ -like '*/0.5/*' }).Count -eq 0 }
  }

  It 'rechecks rename-based deltas and preserves their already absent source files' {
    $Script:Reference | Add-Member NoteProperty RemovedPaths @(New-TestPendingFiles -Version '0.5').filename
    $Script:Reference | Add-Member NoteProperty RemovedPackageVersion '0.5'
    Mock Get-WinGetGitHubPullRequestFile -ModuleName WinGetPendingPackage { New-TestPendingReplacementFiles -Version '1.0' -PreviousVersion '0.5' }
    Update-WinGetPendingPackagePullRequest @Script:Parameters -RemovePackageVersion '0.5'
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter {
      $RequireUnchangedHead -and $RemovePath.Count -eq 3 -and @($RemovePath | Where-Object { $_ -like '*/0.5/*' }).Count -eq 0
    }
  }

  It 'rejects a rename whose source no longer matches the captured removal' {
    $Script:Reference | Add-Member NoteProperty RemovedPaths @(New-TestPendingFiles -Version '0.5').filename
    $Script:Reference | Add-Member NoteProperty RemovedPackageVersion '0.5'
    Mock Get-WinGetGitHubPullRequestFile -ModuleName WinGetPendingPackage { New-TestPendingReplacementFiles -Version '1.0' -PreviousVersion '0.4' }
    { Update-WinGetPendingPackagePullRequest @Script:Parameters } | Should -Throw '*captured addition/removal file delta*'
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 0
  }

  It 'adds an explicit published removal to the same atomic update' {
    Mock Get-WinGetGitHubManifests -ModuleName WinGetPendingPackage {
      New-TestPendingFiles -Version '0.5' | ForEach-Object { [pscustomobject]@{ path = Split-Path $_.filename -Leaf } }
    }
    Update-WinGetPendingPackagePullRequest @Script:Parameters -RemovePackageVersion '0.5'
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $RequireUnchangedHead -and $RemovePath.Count -eq 6 -and @($RemovePath | Where-Object { $_ -like '*/0.5/*' }).Count -eq 3 }
    Should -Invoke Get-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $RepoBranch -ceq (42).ToString('x40') -and $RepoOwner -eq 'TrustedBot' }
  }

  It 'commits a newly requested removal even when the pending manifest content is identical' {
    $Script:Parameters.Content = $Script:Content
    $Script:Parameters.PackageVersion = '1.0'
    Mock Get-WinGetGitHubManifests -ModuleName WinGetPendingPackage { [pscustomobject]@{ path = 'Vendor.Package.yaml' } }
    Update-WinGetPendingPackagePullRequest @Script:Parameters -RemovePackageVersion '0.5'
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $RemovePath.Count -eq 1 -and $RemovePath[0] -like '*/0.5/*' }
  }

  It 'rejects a second published-version removal unless it is only inferred' {
    $Removed = @(New-TestPendingFiles -Version '0.5' | ForEach-Object { $_.status = 'removed'; $_ })
    $Script:Reference | Add-Member NoteProperty RemovedPaths $Removed.filename
    $Script:Reference | Add-Member NoteProperty RemovedPackageVersion '0.5'
    $Script:CapturedRemoved = $Removed
    Mock Get-WinGetGitHubPullRequestFile -ModuleName WinGetPendingPackage { @(New-TestPendingFiles) + $Script:CapturedRemoved }
    { Update-WinGetPendingPackagePullRequest @Script:Parameters -RemovePackageVersion '0.6' } | Should -Throw '*cannot also remove*'
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
    Update-WinGetPendingPackagePullRequest @Script:Parameters -RemovePackageVersion '0.6' -WarnOnRemovalFailure
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $RemovePath.Count -eq 3 }
    $Script:Task.Logs.Level | Should -Contain Warning
  }

  It 'warns for an inferred removal read failure but still updates the manifests' {
    Mock Get-WinGetGitHubManifests -ModuleName WinGetPendingPackage { throw 'HTTP 500' }
    Update-WinGetPendingPackagePullRequest @Script:Parameters -RemovePackageVersion '0.5' -WarnOnRemovalFailure
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $RemovePath.Count -eq 3 }
    $Script:Task.Logs.Level | Should -Contain Warning
  }

  It 'fails before writes when an explicit removal cannot be read' {
    Mock Get-WinGetGitHubManifests -ModuleName WinGetPendingPackage { throw 'HTTP 500' }
    { Update-WinGetPendingPackagePullRequest @Script:Parameters -RemovePackageVersion '0.5' } | Should -Throw '*HTTP 500*'
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
  }

  It 'retains the normal credential when no author mapping exists: <_>' -ForEach @('standalone', 'null-storage', 'empty-map', 'other-author') {
    switch ($_) {
      standalone { Remove-Variable -Name DumplingsSecret -Scope Global }
      null-storage { $Global:DumplingsSecret = $null }
      empty-map { $Global:DumplingsSecret.GitHubPullRequestAuthorTokens = @{} }
      other-author { $Global:DumplingsSecret.GitHubPullRequestAuthorTokens = @{ OtherAuthor = 'unused-author-token' } }
    }
    Update-WinGetPendingPackagePullRequest @Script:Parameters
    Should -Invoke Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $null -eq $Token }
  }

  It 'selects the author token case-insensitively and verifies it before committing' {
    $Global:DumplingsSecret.GitHubPullRequestAuthorTokens = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $Global:DumplingsSecret.GitHubPullRequestAuthorTokens.Add('trustedbot', 'test-author-token')
    $Global:DumplingsSecret.GitHubPullRequestAuthorTokens.Add('OtherAuthor', 'unused-author-token')
    $Script:CredentialEvents = [Collections.Generic.List[string]]::new()
    Mock Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage { $Script:CredentialEvents.Add('identity'); @{ login = 'TRUSTEDBOT' } }
    Mock Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage { $Script:CredentialEvents.Add('commit'); 'c' * 40 }
    Mock Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage { $Script:CredentialEvents.Add('title') }
    Update-WinGetPendingPackagePullRequest @Script:Parameters
    $Script:CredentialEvents | Should -Be @('identity', 'commit', 'title')
    Should -Invoke Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $Token -ceq 'test-author-token' }
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $Token -ceq 'test-author-token' }
    Should -Invoke Invoke-GitHubApi -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $null -eq $Token -and "$Uri" -eq 'https://api.github.com/repos/TrustedBot/winget-pkgs' }
  }

  It 'accepts a SecureString author credential without converting it to plain text' {
    $Script:AuthorToken = [securestring]::new()
    $Script:AuthorToken.AppendChar('x')
    $Script:AuthorToken.MakeReadOnly()
    $Global:DumplingsSecret.GitHubPullRequestAuthorTokens = @{ TrustedBot = $Script:AuthorToken }
    Mock Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage { @{ login = 'TrustedBot' } }
    Update-WinGetPendingPackagePullRequest @Script:Parameters
    Should -Invoke Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { [object]::ReferenceEquals($Token, $Script:AuthorToken) }
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { [object]::ReferenceEquals($Token, $Script:AuthorToken) }
  }

  It 'does not change the shared default credential' {
    $OldToken = $env:GH_DUMPLINGS_TOKEN
    try {
      $env:GH_DUMPLINGS_TOKEN = 'test-normal-bot-token'
      $Global:DumplingsSecret.GitHubPullRequestAuthorTokens = @{ TrustedBot = 'test-author-token' }
      Mock Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage { @{ login = 'TrustedBot' } }
      Update-WinGetPendingPackagePullRequest @Script:Parameters
      $env:GH_DUMPLINGS_TOKEN | Should -BeExactly 'test-normal-bot-token'
    } finally { $env:GH_DUMPLINGS_TOKEN = $OldToken }
  }

  It 'rejects a malformed token map before either write: <_>' -ForEach @('string', 'array', 'null') {
    $Map = switch ($_) { string { 'test-malformed-secret' }; array { , @('test-malformed-secret') }; null { $null } }
    $Global:DumplingsSecret.GitHubPullRequestAuthorTokens = $Map
    { Update-WinGetPendingPackagePullRequest @Script:Parameters } | Should -Throw '*must be a dictionary*'
    Should -Invoke Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 0
  }

  It 'rejects an invalid author token before either write: <_>' -ForEach @('null', 'empty', 'whitespace', 'number', 'array', 'dictionary', 'empty-secure-string') {
    $Value = switch ($_) {
      null { $null }; empty { '' }; whitespace { ' ' }; number { 42 }
      array { , @('test-author-token') }; dictionary { @{ token = 'test-author-token' } }
      empty-secure-string { [securestring]::new() }
    }
    $Global:DumplingsSecret.GitHubPullRequestAuthorTokens = @{ TrustedBot = $Value }
    { Update-WinGetPendingPackagePullRequest @Script:Parameters } | Should -Throw '*must be a nonempty*'
    Should -Invoke Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 0
  }

  It 'rejects ambiguous differently cased author keys' {
    $Map = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
    $Map.Add('TrustedBot', 'test-first-token')
    $Map.Add('trustedbot', 'test-second-token')
    $Global:DumplingsSecret.GitHubPullRequestAuthorTokens = $Map
    { Update-WinGetPendingPackagePullRequest @Script:Parameters } | Should -Throw '*ambiguous entries*'
    Should -Invoke Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 0
  }

  It 'rejects the wrong authenticated account before either write' {
    $Global:DumplingsSecret.GitHubPullRequestAuthorTokens = @{ TrustedBot = 'test-wrong-account-token' }
    Mock Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage { @{ login = 'OtherAuthor' } }
    { Update-WinGetPendingPackagePullRequest @Script:Parameters } | Should -Throw '*authenticates as a different account*'
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 0
  }

  It 'redacts a failed identity probe and does not fall back to the bot' {
    $Global:DumplingsSecret.GitHubPullRequestAuthorTokens = @{ TrustedBot = 'test-sensitive-author-token' }
    Mock Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage { throw 'Identity failed: test-sensitive-author-token' }
    $Failure = try { Update-WinGetPendingPackagePullRequest @Script:Parameters } catch { $_ }
    $Failure.Exception.Message | Should -BeLike '*Could not validate*No changes were made*'
    $Failure.Exception.Message | Should -Not -Match 'test-sensitive-author-token'
    $Script:Task.Logs | Should -BeNullOrEmpty
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 0
  }

  It 'redacts mapped-token title failures and preserves the partial-success outcome' {
    $Global:DumplingsSecret.GitHubPullRequestAuthorTokens = @{ TrustedBot = 'test-sensitive-author-token' }
    Mock Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage { @{ login = 'TrustedBot' } }
    Mock Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage { throw 'Title failed: test-sensitive-author-token' }
    $Failure = try { Update-WinGetPendingPackagePullRequest @Script:Parameters } catch { $_ }
    $Failure.Exception.Message | Should -BeLike '*contains the requested manifests*updating its title failed*'
    $Failure.Exception.Message | Should -Not -Match 'test-sensitive-author-token'
    $Script:Task.Logs | Should -BeNullOrEmpty
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 1
  }

  It 'reconciles a stale title with the author credential without another commit' {
    $Global:DumplingsSecret.GitHubPullRequestAuthorTokens = @{ TrustedBot = 'test-author-token' }
    Mock Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage { @{ login = 'TrustedBot' } }
    $Script:Parameters.Content = New-TestPendingContent
    $Script:Parameters.PackageVersion = '1.0'
    Update-WinGetPendingPackagePullRequest @Script:Parameters
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $Token -ceq 'test-author-token' }
  }

  It 'ignores author credentials when the title is already current' {
    $Global:DumplingsSecret.GitHubPullRequestAuthorTokens = 'unused-malformed-map'
    Mock Get-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage { New-TestPendingPullRequest -Version '2.0' }
    Update-WinGetPendingPackagePullRequest @Script:Parameters
    Should -Invoke Get-WinGetGitHubApiTokenUser -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 1
  }

  It 'repairs a stale title without another manifest commit or push-permission check' {
    $Script:Parameters.Content = New-TestPendingContent
    $Script:Parameters.PackageVersion = '1.0'
    $Script:Parameters.Title = 'New package: Vendor.Package version 1.0'
    Mock Get-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage { $Result = New-TestPendingPullRequest; $Result.title = 'Old title'; $Result }
    Update-WinGetPendingPackagePullRequest @Script:Parameters
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Invoke-GitHubApi -ModuleName WinGetPendingPackage -Exactly 0 -ParameterFilter { "$Uri" -notmatch '/commits\?' }
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 1 -ParameterFilter { $Title -ceq 'New package: Vendor.Package version 1.0' }
  }

  It 'does not mutate when both manifests and title match' {
    $Script:Parameters.Content = New-TestPendingContent
    $Script:Parameters.PackageVersion = '1.0'
    $Script:Parameters.Title = 'New package: Vendor.Package version 1.0'
    Update-WinGetPendingPackagePullRequest @Script:Parameters
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
    Should -Invoke Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage -Exactly 0
  }

  It 'propagates title-only failures without committing or claiming completion' {
    $Script:Parameters.Content = New-TestPendingContent
    $Script:Parameters.PackageVersion = '1.0'
    Mock Set-WinGetGitHubPullRequestTitle -ModuleName WinGetPendingPackage { throw 'Title permission denied' }
    { Update-WinGetPendingPackagePullRequest @Script:Parameters } | Should -Throw '*retry the title without another manifest commit*'
    Should -Invoke Add-WinGetGitHubManifests -ModuleName WinGetPendingPackage -Exactly 0
    $Script:Task.Logs | Should -BeNullOrEmpty
  }

  It 'ignores only line-ending differences and detects changed versions or content' {
    $SameContent = New-TestPendingContent
    $SameContent.Version = $SameContent.Version.ReplaceLineEndings("`r`n")
    Test-WinGetPendingPackageContentEquality -Reference $Script:Reference -Content $SameContent -PackageVersion '1.0' -RootPath manifests | Should -BeTrue
    Test-WinGetPendingPackageContentEquality -Reference $Script:Reference -Content $SameContent -PackageVersion '2.0' -RootPath manifests | Should -BeFalse
    $SameContent.Locale['en-US'] = $SameContent.Locale['en-US'] -replace 'Test package.', 'Changed package.'
    Test-WinGetPendingPackageContentEquality -Reference $Script:Reference -Content $SameContent -PackageVersion '1.0' -RootPath manifests | Should -BeFalse
  }

  Context 'empty commits that repeat the branch content' {
    BeforeEach {
      $Script:ReferencePatches = [System.Collections.Generic.List[object]]::new()
      $Script:HeadSha = $Script:Reference.HeadSha
      $Script:CommitHistory = @(New-TestBranchCommit -Sha $Script:HeadSha -Tree 'tree-1' -Parent (43).ToString('x40') -Message 'New package: Vendor.Package version 2.0 (pending PR #42; 0000)')
      # The commit history is the only read the caller makes before the permission and file checks.
      Mock Invoke-GitHubApi -ModuleName WinGetPendingPackage {
        if ("$Uri" -match '/commits\?') {
          return $Script:CommitHistory
        }
        if ($Method -eq 'Patch') {
          $Script:ReferencePatches.Add([pscustomobject]@{ Uri = "$Uri"; Body = $Body })
          return $null
        }
        return @{ permissions = @{ push = $true } }
      }
    }

    It 'drops the trailing automation commits that repeat the branch content' {
      # The head repeats its parent tree and carries the marker, so the branch is moved back to the
      # commit that last changed a file and the update then works from that head.
      $ChangedSha = $Script:CommitHistory[0].parents[0].sha
      $Script:CommitHistory = @(
        New-TestBranchCommit -Sha $Script:HeadSha -Tree 'tree-1' -Parent $ChangedSha -Message 'New package: Vendor.Package version 2.0 (pending PR #42; 1111)'
        New-TestBranchCommit -Sha $ChangedSha -Tree 'tree-1' -Parent (44).ToString('x40') -Message 'New package: Vendor.Package version 2.0 (pending PR #42; 2222)'
        New-TestBranchCommit -Sha (44).ToString('x40') -Tree 'tree-0' -Parent (45).ToString('x40') -Message 'New package: Vendor.Package version 1.0'
      )
      # The moved reference is what the pull request reports once the branch points at it.
      Mock Get-WinGetGitHubPullRequest -ModuleName WinGetPendingPackage { $Result = New-TestPendingPullRequest; $Result.head.sha = $ChangedSha; $Result }

      Update-WinGetPendingPackagePullRequest @Script:Parameters

      $Script:ReferencePatches | Should -HaveCount 1
      $Script:ReferencePatches[0].Body.sha | Should -BeExactly $ChangedSha
      $Script:ReferencePatches[0].Body.force | Should -BeTrue
      $Script:Reference.HeadSha | Should -BeExactly $ChangedSha
      $Script:Task.Logs.Message | Should -Contain "Dropped the commits of PR #42 that repeated the branch content, from $($Script:HeadSha) to ${ChangedSha}"
    }

    It 'keeps an empty commit a person made on purpose' {
      $ParentSha = $Script:CommitHistory[0].parents[0].sha
      $Script:CommitHistory = @(
        New-TestBranchCommit -Sha $Script:HeadSha -Tree 'tree-1' -Parent $ParentSha -Message 'Re-run the review'
        New-TestBranchCommit -Sha $ParentSha -Tree 'tree-1' -Parent (44).ToString('x40') -Message 'New package: Vendor.Package version 2.0'
        New-TestBranchCommit -Sha (44).ToString('x40') -Tree 'tree-0' -Parent (45).ToString('x40') -Message 'New package: Vendor.Package version 1.0'
      )

      Update-WinGetPendingPackagePullRequest @Script:Parameters

      $Script:ReferencePatches | Should -HaveCount 0
      $Script:Reference.HeadSha | Should -BeExactly $Script:HeadSha
    }

    It 'drops nothing when the branch moved since the head was read' {
      $Script:CommitHistory = @(
        New-TestBranchCommit -Sha (99).ToString('x40') -Tree 'tree-1' -Parent $Script:HeadSha -Message 'New package: Vendor.Package version 2.0 (pending PR #42; 1111)'
        New-TestBranchCommit -Sha $Script:HeadSha -Tree 'tree-1' -Parent (44).ToString('x40') -Message 'New package: Vendor.Package version 2.0 (pending PR #42; 2222)'
      )

      Update-WinGetPendingPackagePullRequest @Script:Parameters

      $Script:ReferencePatches | Should -HaveCount 0
    }

    It 'drops nothing while the first reviewed commit already changed a file' {
      $ParentSha = $Script:CommitHistory[0].parents[0].sha
      $Script:CommitHistory = @(
        New-TestBranchCommit -Sha $Script:HeadSha -Tree 'tree-1' -Parent $ParentSha -Message 'New package: Vendor.Package version 2.0 (pending PR #42; 1111)'
        New-TestBranchCommit -Sha $ParentSha -Tree 'tree-0' -Parent (44).ToString('x40') -Message 'New package: Vendor.Package version 1.0'
      )

      Update-WinGetPendingPackagePullRequest @Script:Parameters

      $Script:ReferencePatches | Should -HaveCount 0
    }
  }
}
