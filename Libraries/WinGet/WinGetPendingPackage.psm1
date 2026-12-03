#Requires -Version 7.4
# SPDX-License-Identifier: Apache-2.0
# Trusted references to unmerged package versions. The complete PR delta must
# prove one added version, optionally removing one older published version.
# API reference: https://docs.github.com/en/rest/pulls/pulls

function ConvertTo-WinGetPendingPackageFileChange {
  <#
  .SYNOPSIS
    Expand GitHub rename records into their added and removed paths.
  .DESCRIPTION
    GitHub can report a version replacement as renames based on file similarity.
    Normalize discovery and pre-write reads alike. Callers still validate both
    paths against the permitted package, versions, and complete manifest sets.
  .PARAMETER File
    Complete changed-file records returned by the GitHub PR files endpoint.
  .OUTPUTS
    File records with filename and status. Each rename emits two records.
  #>
  param ([Parameter(Mandatory)][object[]]$File)

  foreach ($Change in $File) {
    if ($Change.status -ceq 'renamed') {
      if ([string]::IsNullOrWhiteSpace($Change.previous_filename) -or $Change.previous_filename -ceq $Change.filename) {
        throw "The renamed file '$($Change.filename)' does not identify a distinct source path."
      }
      [pscustomobject]@{ filename = $Change.filename; status = 'added' }
      [pscustomobject]@{ filename = $Change.previous_filename; status = 'removed' }
    } else {
      $Change
    }
  }
}

function Get-WinGetPendingPackageReference {
  <#
  .SYNOPSIS
    Select the highest added manifest version from recent trusted, open PRs.
  .DESCRIPTION
    Reads one added version of one package, pinned to a captured SHA and
    validated locally. Existing-package references may also remove one older
    published version. Search titles never supply the identity or version.
  .PARAMETER Task
    Task used to log rejected candidates and bounded-search warnings.
  .PARAMETER PackageIdentifier
    Exact package identifier whose unmerged manifests are being selected.
  .PARAMETER TrustedUser
    Explicit GitHub author allowlist. Empty lists are rejected.
  .PARAMETER RepoOwner
    Upstream repository owner.
  .PARAMETER RepoName
    Upstream repository name.
  .PARAMETER RepoBranch
    Required upstream base branch.
  .PARAMETER RootPath
    Repository-relative manifest root.
  .PARAMETER SearchLimit
    Recent search results examined per trusted account, from 1 through 100.
  .PARAMETER PublishedPackageVersion
    Latest published version for existing-package updates. Candidates must be
    newer. A complete removal of one older published version is allowed.
  .PARAMETER SubmittedPackageVersion
    Version this submission writes. A PR that adds exactly this version is a
    candidate even when it sorts below the published version, because adding a
    build the publisher no longer serves is a delivery of its own, and the PR
    that already delivers it is the one the submission updates in place.
  .PARAMETER AllowMissing
    Return no reference when no eligible PR exists, preserving normal submission.
  .OUTPUTS
    Detached reference containing the PR, pinned content/model, version, and exact changed paths.
  #>
  param (
    [Parameter(Mandatory)]$Task,
    [Parameter(Mandatory)][string]$PackageIdentifier,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string[]]$TrustedUser,
    [Parameter(Mandatory)][string]$RepoOwner,
    [Parameter(Mandatory)][string]$RepoName,
    [Parameter(Mandatory)][string]$RepoBranch,
    [Parameter(Mandatory)][string]$RootPath,
    [ValidateRange(1, 100)][int]$SearchLimit = 30,
    [string]$PublishedPackageVersion,
    [string]$SubmittedPackageVersion,
    [switch]$AllowMissing
  )

  $TrustedAuthors = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach ($User in $TrustedUser) {
    if ($User -notmatch '^[A-Za-z0-9][A-Za-z0-9-]{0,38}$') { throw "Invalid trusted GitHub account: '$User'" }
    $null = $TrustedAuthors.Add($User)
  }
  $Prefix = Get-WinGetGitHubPackagePath -PackageIdentifier $PackageIdentifier -RootPath $RootPath
  $FilePattern = '^' + [regex]::Escape($Prefix) + '/(?<Version>[^/]+)/' + [regex]::Escape($PackageIdentifier) + '(?:\.installer|\.locale\.[A-Za-z0-9-]+)?\.yaml$'
  $Seen = [Collections.Generic.HashSet[int]]::new()
  $Best = $null
  $BestSubmitted = $null

  foreach ($User in $TrustedAuthors) {
    $Search = Find-WinGetGitHubPullRequest -Query "is:pr is:open repo:${RepoOwner}/${RepoName} author:${User} `"${PackageIdentifier}`" in:title sort:updated-desc" -MaximumResults $SearchLimit
    if ($Search.incomplete_results) { throw 'GitHub returned incomplete PR-reference search results. Retry before selecting a reference.' }
    if ($Search.total_count -gt $SearchLimit) {
      $Task.Log("PR-reference search for ${User} is limited to the ${SearchLimit} most recently updated PRs. Increase the configured package search limit to inspect more candidates.", 'Warning')
    }

    foreach ($Item in @($Search.items)) {
      if (-not $Seen.Add([int]$Item.number)) { continue }
      try {
        $PullRequest = Get-WinGetGitHubPullRequest -PullRequestNumber $Item.number -RepoOwner $RepoOwner -RepoName $RepoName
        if ($PullRequest.state -ne 'open' -or $PullRequest.draft -or $PullRequest.merged -or -not $TrustedAuthors.Contains([string]$PullRequest.user.login)) { continue }
        if ($PullRequest.base.ref -cne $RepoBranch -or $PullRequest.base.repo.full_name -ine "${RepoOwner}/${RepoName}") { continue }
        if (-not $PullRequest.head.repo -or $PullRequest.head.sha -notmatch '^[a-fA-F0-9]{40}$' -or $PullRequest.head.repo.full_name -notmatch '^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$') { continue }

        # Preserve published-file edits by declining those PRs as templates.
        # Only a complete older-version removal may accompany the addition.
        # Count raw API records before expanding renames into two path changes.
        $Files = @(Get-WinGetGitHubPullRequestFile -PullRequestNumber $Item.number -RepoOwner $RepoOwner -RepoName $RepoName)
        if ($Files.Count -lt 3 -or $Files.Count -ne $PullRequest.changed_files) { throw 'The complete multi-file addition could not be established.' }
        $Version = $null
        $Paths = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $RemovedPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $RemovedVersion = $null
        foreach ($File in (ConvertTo-WinGetPendingPackageFileChange -File $Files)) {
          $Match = [regex]::Match([string]$File.filename, $FilePattern)
          if (-not $Match.Success) { throw 'The PR contains unrelated or unrecognized files.' }
          $FileVersion = $Match.Groups['Version'].Value
          if ($FileVersion -in @('.', '..')) { throw 'The version path is invalid.' }
          if ($File.status -ceq 'added') {
            if (-not $Paths.Add([string]$File.filename)) { throw 'The file list contains duplicate additions.' }
            if ($Version -and $Version -cne $FileVersion) { throw 'The PR adds more than one package version.' }
            $Version = $FileVersion
          } elseif ($PublishedPackageVersion -and $File.status -ceq 'removed') {
            if (-not $RemovedPaths.Add([string]$File.filename)) { throw 'The file list contains duplicate removals.' }
            if ($RemovedVersion -and $RemovedVersion -cne $FileVersion) { throw 'The PR removes more than one package version.' }
            $RemovedVersion = $FileVersion
          } else { throw 'The PR is not a supported single-package manifest addition.' }
        }
        if ($Paths.Count -lt 3) { throw 'The PR does not add a complete manifest set.' }
        # A PR that adds the version this submission writes is the PR being rewritten, so it stays a
        # candidate even when that version sorts below the published one, which is how a build the
        # publisher no longer serves is delivered beside the versions that followed it.
        $IsSubmittedVersion = $SubmittedPackageVersion -and ([WinGetVersion]$Version).CompareTo([WinGetVersion]$SubmittedPackageVersion) -eq 0
        if ($PublishedPackageVersion -and -not $IsSubmittedVersion) {
          if ([WinGetVersion]$Version -le [WinGetVersion]$PublishedPackageVersion) {
            $Task.Log("Skipping PR reference #$($Item.number): Version '${Version}' does not sort above published version '${PublishedPackageVersion}' under WinGet version ordering.", 'Warning')
            continue
          }
        }
        if ($RemovedPaths.Count) {
          if ([WinGetVersion]$RemovedVersion -gt [WinGetVersion]$PublishedPackageVersion -or [WinGetVersion]$RemovedVersion -ge [WinGetVersion]$Version) { throw 'The removed version is not an older published version.' }
          # Compare with the base tree, including every localization. Removing
          # only some files would leave an invalid published version behind.
          if ($PullRequest.base.sha -notmatch '^[a-fA-F0-9]{40}$') { throw 'The PR base did not provide an immutable revision for removal validation.' }
          $RemovedPrefix = Get-WinGetGitHubPackagePath -PackageIdentifier $PackageIdentifier -PackageVersion $RemovedVersion -RootPath $RootPath
          $BaseFiles = @(Get-WinGetGitHubManifests -PackageIdentifier $PackageIdentifier -PackageVersion $RemovedVersion -RepoOwner $RepoOwner -RepoName $RepoName -RepoBranch $PullRequest.base.sha -RootPath $RootPath)
          if (-not $BaseFiles.Count -or $BaseFiles.Count -ne $RemovedPaths.Count -or @($BaseFiles | Where-Object { -not $RemovedPaths.Contains("${RemovedPrefix}/$($_.path)") }).Count) { throw 'The PR does not remove the complete older manifest set.' }
        }

        # File-list endpoints are live. A second read detects movement before
        # the manifest fetch, which uses the original SHA rather than a branch name.
        $Current = Get-WinGetGitHubPullRequest -PullRequestNumber $Item.number -RepoOwner $RepoOwner -RepoName $RepoName
        if ($Current.state -ne 'open' -or $Current.draft -or $Current.merged -or $Current.head.sha -cne $PullRequest.head.sha -or $Current.base.ref -cne $PullRequest.base.ref -or $Current.base.repo.full_name -ine $PullRequest.base.repo.full_name -or $Current.changed_files -ne $Files.Count) { throw 'The PR changed during reference discovery.' }
        $HeadOwner, $HeadRepo = $PullRequest.head.repo.full_name.Split('/')
        $Content = Read-WinGetGitHubManifests -PackageIdentifier $PackageIdentifier -PackageVersion $Version -RepoOwner $HeadOwner -RepoName $HeadRepo -RepoBranch $PullRequest.head.sha -RootPath $RootPath
        $Manifest = ConvertFrom-WinGetManifestYaml -Content $Content
        if ($Manifest.PackageIdentifier -cne $PackageIdentifier -or $Manifest.PackageVersion -cne $Version -or $Manifest.SourceFormat -eq 'singleton') { throw "Manifest '$($Manifest.PackageIdentifier)' version '$($Manifest.PackageVersion)' format '$($Manifest.SourceFormat)' does not match the PR addition for '${PackageIdentifier}' version '${Version}'." }
        $Validation = Get-WinGetManifestValidationResult -Manifest $Manifest
        if ($Validation.HasErrors) { throw "Reference manifest validation failed: $($Validation.Diagnostics.Where({ $_.Severity -eq 'Error' }).Message -join '; ')" }

        $Reference = [pscustomobject]@{
          PullRequest           = $PullRequest
          PackageVersion        = $Version
          RepoOwner             = $HeadOwner
          RepoName              = $HeadRepo
          RepoBranch            = [string]$PullRequest.head.ref
          HeadSha               = [string]$PullRequest.head.sha
          Content               = $Content
          Manifest              = $Manifest
          Paths                 = [string[]]@($Paths)
          RemovedPaths          = [string[]]@($RemovedPaths)
          RemovedPackageVersion = $RemovedVersion
        }
        # The PR that adds the version this submission writes is the one to rewrite, so it wins over a
        # higher pending version another PR may state.
        if ($IsSubmittedVersion) { $BestSubmitted = $Reference }
        $Comparison = if ($Best) { ([WinGetVersion]$Version).CompareTo([WinGetVersion]$Best.PackageVersion) } else { 1 }
        if ($Comparison -gt 0 -or ($Comparison -eq 0 -and ([datetimeoffset]$PullRequest.updated_at -gt [datetimeoffset]$Best.PullRequest.updated_at -or ($PullRequest.updated_at -eq $Best.PullRequest.updated_at -and $PullRequest.number -gt $Best.PullRequest.number)))) {
          $Best = $Reference
        }
      } catch {
        $Task.Log("Skipping PR reference #$($Item.number): $_", 'Warning')
      }
    }
  }
  if ($BestSubmitted) { $Best = $BestSubmitted }
  if (-not $Best -and -not $AllowMissing) { throw "No trusted open PR provides a valid single-version addition for ${PackageIdentifier}." }
  return $Best
}

function Test-WinGetPendingPackageContentEquality {
  <#
  .SYNOPSIS
    Compare generated YAML with the captured PR files using exact LF-normalized bytes.
  .PARAMETER Reference
    Captured unmerged-version reference.
  .PARAMETER Content
    Generated raw manifest bundle.
  .PARAMETER PackageVersion
    Generated package version, used in the physical paths.
  .PARAMETER RootPath
    Repository-relative manifest root.
  .OUTPUTS
    True when no file path or content changes are needed.
  #>
  [OutputType([bool])]
  param (
    [Parameter(Mandatory)]$Reference,
    [Parameter(Mandatory)][System.Collections.IDictionary]$Content,
    [Parameter(Mandatory)][string]$PackageVersion,
    [Parameter(Mandatory)][string]$RootPath
  )
  $Identifier = $Reference.Manifest.PackageIdentifier
  # The documents are compared by path, because the two bundles enumerate their locales in a
  # different order: a published set is stored alphabetically while a generated one states the default
  # locale first. A dictionary has no property for the pipeline to sort by, so the key is read through
  # a script block; sorting by a missing property would silently compare the bundles in their own
  # order and report every identical pair as a change.
  return Test-ObjectValueEqual -Left @(@(ConvertTo-WinGetGitHubManifestFileAddition -Manifest $Reference.Content -PackageIdentifier $Identifier -Prefix (Get-WinGetGitHubPackagePath -PackageIdentifier $Identifier -PackageVersion $Reference.PackageVersion -RootPath $RootPath)) | Sort-Object -Property { $_.path }) -Right @(@(ConvertTo-WinGetGitHubManifestFileAddition -Manifest $Content -PackageIdentifier $Identifier -Prefix (Get-WinGetGitHubPackagePath -PackageIdentifier $Identifier -PackageVersion $PackageVersion -RootPath $RootPath)) | Sort-Object -Property { $_.path })
}

function Get-WinGetPendingPackageAuthorToken {
  <#
  .SYNOPSIS
    Resolve and verify an optional credential for a pending PR author.
  .DESCRIPTION
    Reads only Core's loaded GitHubPullRequestAuthorTokens secret map. It never
    opens Secret.yaml or changes the default API credential. No mapping returns
    no output. Configured credentials must authenticate as the requested author.
  .PARAMETER Author
    Login from the rechecked upstream PR, matched case-insensitively.
  .OUTPUTS
    The configured string or SecureString token, or no output when unconfigured.
    Callers must pass this value directly to the API and never log it.
  #>
  param ([Parameter(Mandatory)][string]$Author)

  # Independent PackageModule callers may have no Core secret storage.
  $SecretVariable = Get-Variable -Name DumplingsSecret -Scope Global -ErrorAction SilentlyContinue
  if (-not $SecretVariable -or $null -eq $SecretVariable.Value) { return }
  $Secrets = $SecretVariable.Value
  if ($Secrets -isnot [System.Collections.IDictionary]) { throw 'DumplingsSecret must be a dictionary.' }
  if ('GitHubPullRequestAuthorTokens' -notin $Secrets.Keys) { return }
  $Tokens = $Secrets['GitHubPullRequestAuthorTokens']
  if ($Tokens -isnot [System.Collections.IDictionary]) { throw 'GitHubPullRequestAuthorTokens must be a dictionary of GitHub logins to tokens.' }

  # Do not rely on the dictionary's comparer. Standalone callers may supply a
  # case-sensitive map, including ambiguous keys that differ only by casing.
  $Keys = @($Tokens.Keys | Where-Object { $_ -is [string] -and $_ -ieq $Author })
  if (-not $Keys.Count) { return }
  if ($Keys.Count -ne 1) { throw "GitHubPullRequestAuthorTokens has ambiguous entries for '${Author}'." }
  $Token = $Tokens[$Keys[0]]
  if (($Token -isnot [string] -and $Token -isnot [securestring]) -or ($Token -is [string] -and [string]::IsNullOrWhiteSpace($Token)) -or ($Token -is [securestring] -and $Token.Length -eq 0)) {
    throw "The GitHub PR author token for '${Author}' must be a nonempty string or SecureString."
  }

  # Validate identity before any branch commit. Replace probe failures with a
  # safe message because an underlying exception could include the credential.
  try {
    $User = Get-WinGetGitHubApiTokenUser -Token $Token -ErrorAction Stop
  } catch {
    throw "Could not validate the configured GitHub PR author token for '${Author}'. Check the credential and GitHub API access. No changes were made."
  }
  if ([string]$User.login -ine $Author) {
    throw "The configured GitHub PR author token for '${Author}' authenticates as a different account. No changes were made."
  }
  return $Token
}

function Update-WinGetPendingPackagePullRequest {
  <#
  .SYNOPSIS
    Replace a pending version on its existing PR branch and update its title.
  .DESCRIPTION
    Rechecks state and the pinned head, verifies push permission, and combines
    new manifests, obsolete pending paths, and requested published removals
    in one commit. Captured published removals are preserved. Concurrent human
    changes are never rebased over. Identical manifests skip the commit but can
    repair a stale title. Title failures throw after reporting that the manifests
    are already present. Optional author credentials apply only to title edits
    and are verified before committing. No PR is created or closed.
  .PARAMETER Task
    Task used to log completed updates and unchanged manifests.
  .PARAMETER Reference
    Trusted reference selected by Get-WinGetPendingPackageReference.
  .PARAMETER Content
    Validated generated raw manifest bundle.
  .PARAMETER PackageVersion
    New manifest version.
  .PARAMETER Title
    New PR title and commit headline.
  .PARAMETER RepoOwner
    Upstream PR repository owner.
  .PARAMETER RepoName
    Upstream PR repository name.
  .PARAMETER RootPath
    Repository-relative manifest root.
  .PARAMETER RemovePackageVersion
    Published version to remove along with the update. Existing captured
    removals are preserved, and a second distinct removal is rejected.
  .PARAMETER WarnOnRemovalFailure
    Warn and keep the existing removal plan when an inferred removal cannot
    be applied, matching normal unchanged-URL submission behavior.
  #>
  param (
    [Parameter(Mandatory)]$Task,
    [Parameter(Mandatory)]$Reference,
    [Parameter(Mandatory)][System.Collections.IDictionary]$Content,
    [Parameter(Mandatory)][string]$PackageVersion,
    [Parameter(Mandatory)][string]$Title,
    [Parameter(Mandatory)][string]$RepoOwner,
    [Parameter(Mandatory)][string]$RepoName,
    [Parameter(Mandatory)][string]$RootPath,
    [string]$RemovePackageVersion,
    [switch]$WarnOnRemovalFailure
  )

  $Number = $Reference.PullRequest.number
  # A run that had nothing to change used to leave a commit behind that repeats the branch content, which
  # adds a review step that reviews nothing. Those trailing commits are dropped before the update, so the
  # request keeps one commit per real change; the tree is untouched, so this never alters a manifest.
  # GitHub cannot rewrite a commit, but a trailing commit that repeats its parent tree can be dropped by
  # moving the branch reference back to the last commit that changed one, which leaves every file exactly
  # as it was. Only a commit this automation wrote is dropped, recognised by the marker its message
  # carries, so an empty commit a person made on purpose stays. Nothing is dropped when the branch moved
  # since the caller read it, because the commits examined would not be the ones that were read.
  $CleanedHead = $Reference.HeadSha
  $EmptyCommitMarker = "(pending PR #${Number};"
  # The pull request states its own commits, oldest first: that is exactly the set a reviewer sees, and it
  # is a cheaper read than the whole branch history. They are collected newest first here.
  $EmptyCommitHistory = [System.Collections.Generic.List[object]]::new()
  for ($EmptyCommitPage = 1; $EmptyCommitPage -le 30; $EmptyCommitPage++) {
    # A JSON array arrives as one pipeline object, so wrapping the call in @() would nest it and make the
    # whole page look like a single commit without a tree. Assignment keeps the array itself, which
    # foreach enumerates once for a one-commit and a many-commit answer alike.
    $EmptyCommitResponse = Invoke-GitHubApi -Uri "https://api.github.com/repos/${RepoOwner}/${RepoName}/pulls/${Number}/commits?per_page=100&page=${EmptyCommitPage}" -ErrorAction Stop
    $EmptyCommitResponse | ForEach-Object { $EmptyCommitHistory.Insert(0, $_) }
    if ($EmptyCommitResponse.Count -lt 100) { break }
  }
  if ($EmptyCommitHistory.Count -ge 2 -and [string]$EmptyCommitHistory[0].sha -ceq $Reference.HeadSha) {
    # A commit changes nothing when it carries the tree of the commit before it, so the history is walked
    # once from its tip and the count stops at the first commit that does change the branch, which is
    # where the reference has to point to drop the repeats without touching a file.
    $EmptyCommitDropped = 0
    $EmptyCommitPosition = 0
    while ($EmptyCommitPosition -lt ($EmptyCommitHistory.Count - 1)) {
      $EmptyCommitStep = $EmptyCommitHistory[$EmptyCommitPosition]
      $EmptyCommitParent = $EmptyCommitHistory[$EmptyCommitPosition + 1]
      if (
        -not (
          [string]$EmptyCommitStep.commit.tree.sha -ceq [string]$EmptyCommitParent.commit.tree.sha -and
          [string]$EmptyCommitStep.parents[0].sha -ceq [string]$EmptyCommitParent.sha -and
          [string]$EmptyCommitStep.commit.message -match [regex]::Escape($EmptyCommitMarker)
        )
      ) { break }
      $EmptyCommitDropped = $EmptyCommitPosition + 1
      $EmptyCommitPosition++
    }
    if ($EmptyCommitDropped -gt 0) {
      $EmptyCommitTarget = [string]$EmptyCommitHistory[$EmptyCommitDropped].sha
      $null = Invoke-GitHubApi -Uri "https://api.github.com/repos/$($Reference.RepoOwner)/$($Reference.RepoName)/git/refs/heads/$([Uri]::EscapeDataString($Reference.RepoBranch))" -Method Patch -Body @{
        sha   = $EmptyCommitTarget
        force = $true
      } -ErrorAction Stop
      $CleanedHead = $EmptyCommitTarget
    }
  }
  $PreviousHead = $Reference.HeadSha
  $Reference.HeadSha = $CleanedHead
  $Current = Get-WinGetGitHubPullRequest -PullRequestNumber $Number -RepoOwner $RepoOwner -RepoName $RepoName
  # A moved reference is reported by the pull request endpoint with a short delay, so the state read waits
  # for the request to describe the commit the branch now points at instead of failing the run.
  for ($HeadWaitCount = 0; $CleanedHead -cne $PreviousHead -and $Current.head.sha -cne $Reference.HeadSha -and $HeadWaitCount -lt 10; $HeadWaitCount++) {
    Start-Sleep -Seconds 3
    $Current = Get-WinGetGitHubPullRequest -PullRequestNumber $Number -RepoOwner $RepoOwner -RepoName $RepoName
  }
  if ($CleanedHead -cne $PreviousHead) {
    $Task.Log("Dropped the commits of PR #${Number} that repeated the branch content, from ${PreviousHead} to ${CleanedHead}", 'Info')
  }
  if ($Current.state -ne 'open' -or $Current.merged -or $Current.draft -or $Current.head.sha -cne $Reference.HeadSha -or $Current.head.ref -cne $Reference.RepoBranch -or $Current.head.repo.full_name -ine "$($Reference.RepoOwner)/$($Reference.RepoName)" -or $Current.user.login -ine $Reference.PullRequest.user.login -or $Current.base.ref -cne $Reference.PullRequest.base.ref -or $Current.base.repo.full_name -ine $Reference.PullRequest.base.repo.full_name) {
    throw "Referenced PR #${Number} changed or closed. Rerun before updating it."
  }
  $Files = @(Get-WinGetGitHubPullRequestFile -PullRequestNumber $Number -RepoOwner $RepoOwner -RepoName $RepoName)
  $CurrentFiles = @(ConvertTo-WinGetPendingPackageFileChange -File $Files)
  $RemovedPaths = @($Reference.RemovedPaths | Where-Object { $_ })
  if ($CurrentFiles.Count -ne $Reference.Paths.Count + $RemovedPaths.Count -or $CurrentFiles.Where({ -not (($_.status -ceq 'added' -and $_.filename -cin $Reference.Paths) -or ($_.status -ceq 'removed' -and $_.filename -cin $RemovedPaths)) }).Count) {
    throw "PR #${Number} no longer has the captured addition/removal file delta. Rerun before updating it."
  }
  $AdditionalRemovals = @()
  if ($RemovePackageVersion) {
    try {
      if ($RemovedPaths.Count) {
        if ($Reference.RemovedPackageVersion -cne $RemovePackageVersion) { throw "The referenced PR already removes version '$($Reference.RemovedPackageVersion)'; it cannot also remove '${RemovePackageVersion}'." }
      } else {
        if ([WinGetVersion]$RemovePackageVersion -ge [WinGetVersion]$PackageVersion) { throw 'The published removal must be older than the submitted version.' }
        $RemovalPrefix = Get-WinGetGitHubPackagePath -PackageIdentifier $Reference.Manifest.PackageIdentifier -PackageVersion $RemovePackageVersion -RootPath $RootPath
        $RemovalFiles = @(Get-WinGetGitHubManifests -PackageIdentifier $Reference.Manifest.PackageIdentifier -PackageVersion $RemovePackageVersion -RepoOwner $Reference.RepoOwner -RepoName $Reference.RepoName -RepoBranch $Reference.HeadSha -RootPath $RootPath)
        if (-not $RemovalFiles.Count) { throw 'The published version is not available on the referenced PR branch; update that branch before retrying.' }
        $AdditionalRemovals = @($RemovalFiles | ForEach-Object { "${RemovalPrefix}/$($_.path)" })
      }
    } catch {
      if (-not $WarnOnRemovalFailure) { throw }
      $Task.Log("Could not add the inferred published-version removal to PR #${Number}; its existing removal plan is preserved: $_", 'Warning')
    }
  }
  $NeedsTitleUpdate = $Current.title -cne $Title
  $TitleArguments = @{}
  if ($NeedsTitleUpdate) {
    $AuthorToken = Get-WinGetPendingPackageAuthorToken -Author $Current.user.login
    if ($null -ne $AuthorToken) { $TitleArguments.Token = $AuthorToken }
  }
  # Content and title are separate GitHub writes. A retry after a title failure
  # must repair that title without committing the same manifests again.
  $NeedsManifestCommit = $AdditionalRemovals.Count -gt 0 -or -not (Test-WinGetPendingPackageContentEquality -Reference $Reference -Content $Content -PackageVersion $PackageVersion -RootPath $RootPath)
  if ($NeedsManifestCommit) {
    if ($Reference.RepoBranch -ceq $Current.head.repo.default_branch) { throw 'Refusing to update a pending PR on its repository default branch. Use NewPullRequest instead.' }
    $Repository = Invoke-GitHubApi -Uri "https://api.github.com/repos/$($Reference.RepoOwner)/$($Reference.RepoName)" -ErrorAction Stop
    if (-not $Repository.permissions.push) { throw "The token cannot push to $($Reference.RepoOwner)/$($Reference.RepoName). Use NewPullRequest or grant explicit branch write access." }

    $Identifier = $Reference.Manifest.PackageIdentifier
    $Prefix = Get-WinGetGitHubPackagePath -PackageIdentifier $Identifier -PackageVersion $PackageVersion -RootPath $RootPath
    $Additions = @(ConvertTo-WinGetGitHubManifestFileAddition -Manifest $Content -PackageIdentifier $Identifier -Prefix $Prefix)
    # Previously removed published files are already absent from the head.
    # Keep them absent instead of sending invalid duplicate deletions to GitHub.
    $RemovePaths = @($Reference.Paths | Where-Object { $_ -cnotin $Additions.path }) + $AdditionalRemovals
    # A unique headline distinguishes our own recovered mutation from a
    # concurrent author's commit when an HTTP response is lost.
    $CommitMessage = "${Title} (pending PR #${Number}; $([guid]::NewGuid()))"
    $null = Add-WinGetGitHubManifests -PackageIdentifier $Identifier -PackageVersion $PackageVersion -RepoOwner $Reference.RepoOwner -RepoName $Reference.RepoName -RepoBranch $Reference.RepoBranch -RepoSha $Reference.HeadSha -RootPath $RootPath -Manifest $Content -RemovePath $RemovePaths -RequireUnchangedHead -CommitMessage $CommitMessage
  }
  if ($NeedsTitleUpdate) {
    try {
      $null = Set-WinGetGitHubPullRequestTitle -PullRequestNumber $Number -Title $Title -RepoOwner $RepoOwner -RepoName $RepoName @TitleArguments -ErrorAction Stop
    } catch {
      # Keep the committed manifests. Report the partial outcome so a rerun
      # retries only the title rather than treating the override as complete.
      $Details = $TitleArguments.ContainsKey('Token') ? 'Check the configured author token and its PR-edit permissions or GitHub API access' : [string]$_
      throw "PR #${Number} contains the requested manifests, but updating its title failed: ${Details}. Rerun to retry the title without another manifest commit."
    }
  }
  if ($NeedsManifestCommit) {
    $Task.Log("Updated referenced PR #${Number} to version ${PackageVersion}: $($Current.html_url)", 'Info')
  } else {
    $Task.Log("Pending PR #${Number} already contains these manifests. Its title is current, and no new commit or PR was needed: $($Current.html_url)", 'Info')
  }
}

Export-ModuleMember -Function Get-WinGetPendingPackageReference, Test-WinGetPendingPackageContentEquality, Update-WinGetPendingPackagePullRequest
