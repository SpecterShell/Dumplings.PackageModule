# Apply default function parameters
if ($DumplingsDefaultParameterValues) { $PSDefaultParameterValues = $DumplingsDefaultParameterValues }
# Force stop on error
$ErrorActionPreference = 'Stop'
# Force stop on undefined variables or properties
Set-StrictMode -Version 3

function Get-WinGetLocalRepoPath {
  <#
  .SYNOPSIS
    Get the location of local winget-pkgs repo
  .PARAMETER RepoName
    The name of the repo
  .PARAMETER RootPath
    The path to the folder containing the manifests
  #>
  [OutputType([string])]
  param (
    [Parameter(Position = 0, ValueFromPipeline, HelpMessage = 'The name of the repo')]
    [string]$RepoName = 'winget-pkgs',
    [Parameter(HelpMessage = 'The path to the folder containing the manifests')]
    [string]$RootPath
  )

  if ((Test-Path -Path 'Variable:\DumplingsPreference') -and -not [string]::IsNullOrWhiteSpace($Global:DumplingsPreference['LocalRepoPath']) -and (Test-Path -Path ($Path = Join-Path $Global:DumplingsPreference.LocalRepoPath $RootPath))) {
    return Resolve-Path -Path $Path
  } elseif ((Test-Path -Path 'Env:\GITHUB_WORKSPACE') -and (Test-Path -Path ($Path = Join-Path $Env:GITHUB_WORKSPACE $RepoName $RootPath))) {
    return Resolve-Path -Path $Path
  } elseif ((Test-Path -Path 'Variable:\DumplingsRoot') -and (Test-Path -Path ($Path = Join-Path $Global:DumplingsRoot '..' $RepoName $RootPath))) {
    return Resolve-Path -Path $Path
  } elseif (Test-Path -Path ($Path = Join-Path $PSScriptRoot '..' '..' '..' '..' '..' $RepoName $RootPath)) {
    return Resolve-Path -Path $Path
  } else {
    return
  }
}

$GitHubTokenUsername = $null

function Get-WinGetPullRequestConflictInfo {
  <#
  .SYNOPSIS
    Classify matching WinGet pull requests for duplicate-submission handling.
  .DESCRIPTION
    Pull requests created by the GitHub token owner are always classified as
    self-authored and never block submission. When a blocking-user list is in
    use, only other authors in that case-insensitive list block submission.
    Without a configured list, every other pull request blocks as before.
  .PARAMETER PullRequest
    Matching open pull request objects returned by the GitHub search API.
  .PARAMETER TokenUsername
    Login associated with the GitHub API token. Matching pull requests are
    excluded from blocking even if the login also appears in BlockingUsername.
  .PARAMETER BlockingUsername
    Optional GitHub logins whose pull requests should block submission.
  .PARAMETER UseConfiguredBlockingUsers
    Apply BlockingUsername as an allowlist of blocking authors. Without this
    switch, all authors other than TokenUsername are considered blocking.
  .OUTPUTS
    An object containing SelfPullRequests, BlockingPullRequests,
    IgnoredPullRequests, and the normalized configured usernames.
  #>
  [OutputType([pscustomobject])]
  param (
    [Parameter(ValueFromPipeline)]
    [AllowNull()]
    [object[]]$PullRequest,
    [AllowNull()]
    [string]$TokenUsername,
    [AllowNull()]
    [AllowEmptyCollection()]
    [object[]]$BlockingUsername,
    [switch]$UseConfiguredBlockingUsers
  )

  begin {
    # GitHub logins are case-insensitive, so normalize membership through an
    # ordinal-ignore-case set while retaining the API objects for diagnostics.
    $ConfiguredUsers = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($Username in @($BlockingUsername)) {
      if (-not [string]::IsNullOrWhiteSpace([string]$Username)) {
        $null = $ConfiguredUsers.Add(([string]$Username).Trim())
      }
    }
    $SelfPullRequests = [System.Collections.Generic.List[object]]::new()
    $BlockingPullRequests = [System.Collections.Generic.List[object]]::new()
    $IgnoredPullRequests = [System.Collections.Generic.List[object]]::new()
  }

  process {
    foreach ($Item in @($PullRequest)) {
      if ($null -eq $Item) { continue }
      $Author = [string]$Item.user.login

      # The token owner's PRs are managed after submission and never represent
      # a competing submission, regardless of the configured blocking list.
      if (-not [string]::IsNullOrWhiteSpace($TokenUsername) -and $Author -ieq $TokenUsername) {
        $SelfPullRequests.Add($Item)
      } elseif (-not $UseConfiguredBlockingUsers -or $ConfiguredUsers.Contains($Author)) {
        $BlockingPullRequests.Add($Item)
      } else {
        $IgnoredPullRequests.Add($Item)
      }
    }
  }

  end {
    [pscustomobject]@{
      SelfPullRequests        = $SelfPullRequests.ToArray()
      BlockingPullRequests    = $BlockingPullRequests.ToArray()
      IgnoredPullRequests     = $IgnoredPullRequests.ToArray()
      ConfiguredBlockingUsers = @($ConfiguredUsers | Sort-Object)
      UsesConfiguredUserList  = [bool]$UseConfiguredBlockingUsers
    }
  }
}

function ConvertTo-WinGetGitHubFileChangeFingerprint {
  <#
  .SYNOPSIS
    Convert GitHub changed-file objects into deterministic change identities.
  .DESCRIPTION
    Exact submission comparison needs more than filenames. Added, modified,
    copied, and renamed files include the resulting Git blob SHA; removals are
    identified by path and status because no resulting blob exists. Renames also
    retain the previous path. Input order does not affect the result.
  .PARAMETER FileChange
    File objects returned by the compare or pull-request files GitHub APIs.
  .OUTPUTS
    Ordinally sorted JSON identities suitable for exact sequence comparison.
  #>
  [OutputType([string[]])]
  param (
    [Parameter(ValueFromPipeline)]
    [AllowNull()]
    [object[]]$FileChange
  )

  begin {
    $Fingerprints = [System.Collections.Generic.List[string]]::new()
  }

  process {
    foreach ($Change in @($FileChange)) {
      if ($null -eq $Change) { continue }

      # GitHub responses are PSCustomObjects, while synthetic callers may use
      # dictionaries. Read both without relying on PowerShell's property adapter.
      $ReadValue = {
        param ($InputObject, [string]$Name)
        if ($InputObject -is [System.Collections.IDictionary]) {
          if ($InputObject.Contains($Name)) { return $InputObject[$Name] }
          return $null
        }
        $Property = $InputObject.PSObject.Properties[$Name]
        return $null -ne $Property ? $Property.Value : $null
      }

      $FileName = [string](& $ReadValue $Change 'filename')
      $Status = [string](& $ReadValue $Change 'status')
      if ([string]::IsNullOrWhiteSpace($FileName) -or [string]::IsNullOrWhiteSpace($Status)) {
        throw 'A GitHub file change is missing its filename or status and cannot be compared exactly.'
      }

      $NormalizedStatus = $Status.ToLowerInvariant()
      $BlobSha = $NormalizedStatus -eq 'removed' ? '' : [string](& $ReadValue $Change 'sha')
      if ($NormalizedStatus -ne 'removed' -and [string]::IsNullOrWhiteSpace($BlobSha)) {
        throw "GitHub did not return a resulting blob SHA for changed file '${FileName}'."
      }

      $Identity = [ordered]@{
        FileName         = $FileName
        Status           = $NormalizedStatus
        PreviousFileName = [string](& $ReadValue $Change 'previous_filename')
        BlobSha          = $BlobSha
      }
      $Fingerprints.Add(($Identity | ConvertTo-Json -Compress))
    }
  }

  end {
    [string[]]$Result = $Fingerprints.ToArray()
    [Array]::Sort($Result, [StringComparer]::Ordinal)
    return $Result
  }
}

function Get-WinGetSubmissionCandidateChange {
  <#
  .SYNOPSIS
    Compare the candidate commit with the upstream base branch, tolerating compare-endpoint lag
  .DESCRIPTION
    The GitHub compare endpoint can briefly lag behind a newly created commit
    and report an empty diff or an unknown reference. Comparing the exact
    commit SHA instead of the branch name avoids stale branch references, and
    an empty result is accepted only after every attempt reports it.
  .PARAMETER Base
    Base branch, tag, commit SHA, or owner-qualified Git reference.
  .PARAMETER Head
    Head commit SHA or owner-qualified Git reference.
  .PARAMETER RepoOwner
    Owner of the repository whose fork network contains both references.
  .PARAMETER RepoName
    Name of the repository whose fork network contains both references.
  .PARAMETER MaxAttempts
    Maximum number of compare attempts before accepting an empty diff or the last error.
  .PARAMETER MaxRetryDelaySeconds
    Maximum delay between attempts, in seconds.
  .OUTPUTS
    The changed-file objects reported by the compare endpoint.
  #>
  [OutputType([object[]])]
  param (
    [Parameter(Mandatory, HelpMessage = 'The base Git reference')]
    [string]$Base,
    [Parameter(Mandatory, HelpMessage = 'The head Git reference')]
    [string]$Head,
    [Parameter(Mandatory, HelpMessage = 'The owner of the repository')]
    [string]$RepoOwner,
    [Parameter(Mandatory, HelpMessage = 'The name of the repository')]
    [string]$RepoName,
    [Parameter(HelpMessage = 'The maximum number of compare attempts')]
    [int]$MaxAttempts = 6,
    [Parameter(HelpMessage = 'The maximum delay between attempts, in seconds')]
    [int]$MaxRetryDelaySeconds = 5
  )

  $LastError = $null
  foreach ($Attempt in 1..$MaxAttempts) {
    try {
      $Comparison = Get-WinGetGitHubComparison -Base $Base -Head $Head -RepoOwner $RepoOwner -RepoName $RepoName
      $Changes = @($Comparison.files)
      if ($Changes.Count -gt 0 -or $Attempt -eq $MaxAttempts) { return $Changes }
    } catch {
      $LastError = $_
    }
    if ($Attempt -lt $MaxAttempts) { Start-Sleep -Seconds ([Math]::Min($MaxRetryDelaySeconds, $Attempt)) }
  }

  throw "Failed to compare the candidate changes with ${RepoOwner}/${RepoName}:${Base}: $LastError"
}

function Test-WinGetGitHubFileChangeEquality {
  <#
  .SYNOPSIS
    Test whether two GitHub file-change collections describe the same change.
  .PARAMETER ReferenceChange
    Existing pull-request file changes.
  .PARAMETER DifferenceChange
    Candidate branch file changes.
  .OUTPUTS
    True only when paths, statuses, rename sources, and resulting blobs match.
  #>
  [OutputType([bool])]
  param (
    [AllowNull()]
    [object[]]$ReferenceChange,
    [AllowNull()]
    [object[]]$DifferenceChange
  )

  $ReferenceFingerprint = @(ConvertTo-WinGetGitHubFileChangeFingerprint -FileChange $ReferenceChange)
  $DifferenceFingerprint = @(ConvertTo-WinGetGitHubFileChangeFingerprint -FileChange $DifferenceChange)
  if ($ReferenceFingerprint.Count -ne $DifferenceFingerprint.Count) { return $false }

  for ($Index = 0; $Index -lt $ReferenceFingerprint.Count; $Index++) {
    if ($ReferenceFingerprint[$Index] -cne $DifferenceFingerprint[$Index]) { return $false }
  }
  return $true
}

function Select-WinGetPullRequestForClosure {
  <#
  .SYNOPSIS
    Select unique pull requests that have not already been closed in this run.
  .PARAMETER PullRequest
    Pull request objects to consider.
  .PARAMETER ExcludedNumber
    Pull request numbers that must not be selected, including newly created or
    already closed pull requests.
  .OUTPUTS
    Unique pull request objects in their original order.
  #>
  [OutputType([object[]])]
  param (
    [AllowNull()]
    [object[]]$PullRequest,
    [AllowNull()]
    [long[]]$ExcludedNumber
  )

  $Excluded = [System.Collections.Generic.HashSet[long]]::new()
  foreach ($Number in @($ExcludedNumber)) { $null = $Excluded.Add($Number) }
  $Selected = [System.Collections.Generic.List[object]]::new()
  $Seen = [System.Collections.Generic.HashSet[long]]::new()

  foreach ($Item in @($PullRequest)) {
    if ($null -eq $Item) { continue }
    $Number = [long]$Item.number
    if ($Number -gt 0 -and -not $Excluded.Contains($Number) -and $Seen.Add($Number)) {
      $Selected.Add($Item)
    }
  }

  return $Selected.ToArray()
}

function Invoke-WinGetSubmissionCandidateBranchCleanup {
  <#
  .SYNOPSIS
    Best-effort cleanup for a candidate branch that will not become a pull request.
  .PARAMETER Task
    Package task used for structured logging.
  .PARAMETER BranchName
    Candidate branch to remove.
  .PARAMETER RepoOwner
    Owner of the fork containing the candidate branch.
  .PARAMETER RepoName
    Name of the fork containing the candidate branch.
  #>
  param (
    [Parameter(Mandatory)]$Task,
    [Parameter(Mandatory)][string]$BranchName,
    [Parameter(Mandatory)][string]$RepoOwner,
    [Parameter(Mandatory)][string]$RepoName
  )

  try {
    $null = Remove-WinGetGitHubBranch -Name $BranchName -RepoOwner $RepoOwner -RepoName $RepoName
    $Task.Log("Removed unused candidate branch ${RepoOwner}:${BranchName}", 'Verbose')
  } catch {
    # Abort submission even if cleanup fails. Report the
    # orphaned branch without replacing the more important no-op decision.
    $Task.Log("Failed to remove unused candidate branch ${RepoOwner}:${BranchName}: ${_}", 'Warning')
  }
}

function Test-WinGetInstallerUrlIntersection {
  <#
  .SYNOPSIS
    Test whether two installer collections contain an identical installer URL.
  .DESCRIPTION
    Reads InstallerUrl explicitly from dictionary-backed or object-backed
    installer entries and performs an ordinal set comparison. Compare-Object's
    -Property adapter cannot read keys from OrderedDictionary instances and
    therefore incorrectly treats every missing adapted property as equal.
  .PARAMETER ReferenceInstaller
    Installer entries from the existing manifest version.
  .PARAMETER DifferenceInstaller
    Installer entries from the newly generated manifest version.
  .OUTPUTS
    True when at least one non-empty InstallerUrl occurs in both collections;
    otherwise false.
  #>
  [OutputType([bool])]
  param (
    [AllowNull()]
    [object[]]$ReferenceInstaller,
    [AllowNull()]
    [object[]]$DifferenceInstaller
  )

  # URL paths and query strings can be case-sensitive. Compare the authored
  # manifest values exactly instead of applying culture or URI normalization.
  $ReferenceUrls = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  foreach ($Installer in @($ReferenceInstaller)) {
    if ($null -eq $Installer) { continue }

    # Logical WinGet models normally use ordered dictionaries, while callers
    # and tests may provide PSCustomObject entries. Read both representations.
    $InstallerUrl = if ($Installer -is [System.Collections.IDictionary]) {
      if ($Installer.Contains('InstallerUrl')) { [string]$Installer['InstallerUrl'] }
    } else {
      $Property = $Installer.PSObject.Properties['InstallerUrl']
      if ($null -ne $Property) { [string]$Property.Value }
    }

    if (-not [string]::IsNullOrWhiteSpace($InstallerUrl)) {
      $null = $ReferenceUrls.Add($InstallerUrl)
    }
  }

  if ($ReferenceUrls.Count -eq 0) { return $false }

  foreach ($Installer in @($DifferenceInstaller)) {
    if ($null -eq $Installer) { continue }
    $InstallerUrl = if ($Installer -is [System.Collections.IDictionary]) {
      if ($Installer.Contains('InstallerUrl')) { [string]$Installer['InstallerUrl'] }
    } else {
      $Property = $Installer.PSObject.Properties['InstallerUrl']
      if ($null -ne $Property) { [string]$Property.Value }
    }

    if (-not [string]::IsNullOrWhiteSpace($InstallerUrl) -and $ReferenceUrls.Contains($InstallerUrl)) {
      return $true
    }
  }

  return $false
}

function Invoke-WinGetSubmissionManifestRemoval {
  <#
  .SYNOPSIS
    Remove a previous package version while applying the submission failure policy.
  .DESCRIPTION
    Explicitly configured removals are required and propagate failures. Automatically inferred
    removals caused by a reused installer URL are best-effort: a failure keeps the successful
    new-version commit and emits a warning instead of aborting submission.
  .PARAMETER Task
    Package task used to write warning diagnostics.
  .PARAMETER PackageIdentifier
    Identifier of the package version to remove.
  .PARAMETER PackageVersion
    Version whose manifest files should be removed.
  .PARAMETER RepoOwner
    Owner of the repository branch receiving the removal commit.
  .PARAMETER RepoName
    Name of the repository branch receiving the removal commit.
  .PARAMETER RepoBranch
    Branch that already contains the new-version commit.
  .PARAMETER RepoSha
    Current commit SHA. This is retained when a best-effort removal fails.
  .PARAMETER RootPath
    Manifest root path in the repository.
  .PARAMETER CommitMessage
    Headline for the removal commit.
  .PARAMETER WarnOnFailure
    Downgrade removal failures to warnings and return RepoSha unchanged.
  .OUTPUTS
    An object containing CommitSha, Succeeded, and ErrorMessage.
  #>
  [OutputType([pscustomobject])]
  param (
    [Parameter(Mandatory)]$Task,
    [Parameter(Mandatory)][string]$PackageIdentifier,
    [Parameter(Mandatory)][string]$PackageVersion,
    [Parameter(Mandatory)][string]$RepoOwner,
    [Parameter(Mandatory)][string]$RepoName,
    [Parameter(Mandatory)][string]$RepoBranch,
    [Parameter(Mandatory)][string]$RepoSha,
    [Parameter(Mandatory)][string]$RootPath,
    [Parameter(Mandatory)][string]$CommitMessage,
    [switch]$WarnOnFailure
  )

  try {
    $CommitSha = Remove-WinGetGitHubManifests -PackageIdentifier $PackageIdentifier -PackageVersion $PackageVersion -RepoOwner $RepoOwner -RepoName $RepoName -RepoBranch $RepoBranch -RepoSha $RepoSha -RootPath $RootPath -CommitMessage $CommitMessage
    return [pscustomobject]@{
      CommitSha    = $CommitSha
      Succeeded    = $true
      ErrorMessage = $null
    }
  } catch {
    if (-not $WarnOnFailure) { throw }

    $ErrorMessage = [string]$_.Exception.Message
    $Task.Log("Failed to remove the manifests of version ${PackageVersion}: ${ErrorMessage}. Continuing with the new-version commit only.", 'Warning')
    return [pscustomobject]@{
      CommitSha    = $RepoSha
      Succeeded    = $false
      ErrorMessage = $ErrorMessage
    }
  }
}

function Send-WinGetManifest {
  <#
  .SYNOPSIS
    Generate and submit WinGet package manifests
  .DESCRIPTION
    Generate WinGet package manifests, upload them to the origin repo and create a pull request in the upstream repo
    Specifically, it does the following:
    1. Check existing pull requests in upstream.
    2. Generate new manifests using the information from current state.
    3. Validate new manifests.
    4. Upload new manifests to origin.
    5. Create pull requests in upstream.
    The reference revision is the newest upstream commit the submission depends on, which is the latest
    commit of the version directory for an already published version, of the package directory for a new
    version, and of the containing folder for a new package. The candidate branch is created at that
    commit, so the pull request only carries the manifest changes even when the origin fork is behind
    upstream. Writing manifests with a newer manifest version than the reference forks at the newer of that
    commit and the commit that made the manifest version current.
  .PARAMETER Task
    The task object to be handled
  .PARAMETER SkipInstallerAnalysis
    Skip static installer parsing and family detection while retaining downloads, hashes, release-date handling, validation, and submission
  #>
  param (
    [Parameter(Position = 0, ValueFromPipeline, Mandatory, HelpMessage = 'The task object to be handled')]
    $Task,

    [Parameter(HelpMessage = 'Skip static installer parsing and family detection')]
    [switch]$SkipInstallerAnalysis
  )

  process {
    #region Parameters
    [string]$UpstreamRepoOwner = $Task.Config['WinGetUpstreamRepoOwner'] ?? $Global:DumplingsPreference['WinGetUpstreamRepoOwner'] ?? 'microsoft'
    [string]$UpstreamRepoName = $Task.Config['WinGetUpstreamRepoName'] ?? $Global:DumplingsPreference['WinGetUpstreamRepoName'] ?? 'winget-pkgs'
    [string]$UpstreamRepoBranch = $Task.Config['WinGetUpstreamRepoBranch'] ?? $Global:DumplingsPreference['WinGetUpstreamRepoBranch'] ?? 'master'
    [string]$OriginRepoOwner = $Task.Config['WinGetOriginRepoOwner'] ?? $Global:DumplingsPreference['WinGetOriginRepoOwner'] ?? $Env:GITHUB_REPOSITORY_OWNER ?? (throw 'The WinGet origin repo owner is unset')
    [string]$OriginRepoName = $Task.Config['WinGetOriginRepoName'] ?? $Global:DumplingsPreference['WinGetOriginRepoName'] ?? 'winget-pkgs'
    [string]$OriginRepoBranch = $Task.Config['WinGetOriginRepoBranch'] ?? $Global:DumplingsPreference['WinGetOriginRepoBranch'] ?? 'master'
    [string]$RootPath = $Task.Config['WinGetRootPath'] ?? $Global:DumplingsPreference['WinGetRootPath'] ?? 'manifests'
    $LocalRepoPath = Get-WinGetLocalRepoPath -RepoName $OriginRepoName -RootPath $RootPath -ErrorAction 'SilentlyContinue'

    [string]$RefPackageIdentifier = $Task.Config['WinGetPackageIdentifier'] ?? $Task.Config.WinGetIdentifier
    if (-not (Test-YamlObject -InputObject $RefPackageIdentifier -Schema (Get-WinGetManifestSchema -ManifestType version).properties.PackageIdentifier)) { throw "The PackageIdentifier `"${RefPackageIdentifier}`" is invalid" }
    [string]$NewPackageIdentifier = $Task.Config['WinGetNewPackageIdentifier'] ?? $Task.Config['WinGetNewIdentifier'] ?? $RefPackageIdentifier
    if (-not (Test-YamlObject -InputObject $NewPackageIdentifier -Schema (Get-WinGetManifestSchema -ManifestType version).properties.PackageIdentifier)) { throw "The PackageIdentifier `"${NewPackageIdentifier}`" is invalid" }
    [string]$NewPackageVersion = $Task.CurrentState.Contains('RealVersion') ? $Task.CurrentState.RealVersion : $Task.CurrentState.Version
    if (-not (Test-YamlObject -InputObject $NewPackageVersion -Schema (Get-WinGetManifestSchema -ManifestType version).properties.PackageVersion)) { throw "The PackageVersion `"${NewPackageVersion}`" is invalid" }
    $PendingFallbackSetting = $Task.Config['WinGetPendingPackageFallback'] ?? $Global:DumplingsPreference['WinGetPendingPackageFallback'] ?? $false
    if ($PendingFallbackSetting -isnot [bool]) { throw 'WinGetPendingPackageFallback must be a YAML boolean, not a quoted string or number.' }
    $PendingFallbackEnabled = $PendingFallbackSetting
    $PendingReference = $null
    $PendingAction = $null
    # Version discovery, document reads, and branch creation must describe the
    # same source revision. The revision is the newest upstream commit the
    # submission depends on: the version directory a published version is
    # rewritten from, the package directory a new version is modeled after, or
    # the folder that established a new package.
    $HasLocalRepo = $LocalRepoPath -and (Test-Path -Path $LocalRepoPath)
    $Reference = Resolve-WinGetSubmissionReference -Task $Task -PackageIdentifier $RefPackageIdentifier -PackageVersion $NewPackageVersion -UpstreamRepoOwner $UpstreamRepoOwner -UpstreamRepoName $UpstreamRepoName -UpstreamRepoBranch $UpstreamRepoBranch -OriginRepoOwner $OriginRepoOwner -OriginRepoName $OriginRepoName -OriginRepoBranch $OriginRepoBranch -RootPath $RootPath -LocalRepository:$HasLocalRepo
    $ReferenceRevision = $Reference.Sha
    $ReferenceVersions = if ($HasLocalRepo) {
      $PackagePath = Get-WinGetLocalPackagePath -PackageIdentifier $RefPackageIdentifier -RootPath $LocalRepoPath
      if (-not $PendingFallbackEnabled -or (Test-Path -LiteralPath $PackagePath -PathType Container)) {
        Get-WinGetLocalPackageVersion -PackageIdentifier $RefPackageIdentifier -RootPath $LocalRepoPath
      }
    } else {
      Get-WinGetGitHubPackageVersion -PackageIdentifier $RefPackageIdentifier -RepoOwner $Reference.RepoOwner -RepoName $Reference.RepoName -RepoBranch $ReferenceRevision -RootPath $RootPath -AllowMissing:$PendingFallbackEnabled
    }
    $RefPackageVersion = @($ReferenceVersions) | Select-Object -Last 1
    $PublishedPackageVersion = $RefPackageVersion
    $PackageIsMissing = -not $RefPackageVersion
    if (-not $RefPackageVersion) {
      if (-not $PendingFallbackEnabled) { throw "Could not find any version of the package ${RefPackageIdentifier}" }
      if ($NewPackageIdentifier -cne $RefPackageIdentifier) { throw 'Pending-package fallback cannot change the package identifier.' }
      $PendingAction = [string]($Task.Config['WinGetPendingPackageAction'] ?? $Global:DumplingsPreference['WinGetPendingPackageAction'] ?? 'UpdatePullRequest')
      if ($PendingAction -notin @('UpdatePullRequest', 'NewPullRequest')) { throw "Invalid WinGetPendingPackageAction: '$PendingAction'" }
      $TrustedUsers = @($Task.Config['WinGetPendingPackageTrustedUsers'] ?? $Global:DumplingsPreference['WinGetPendingPackageTrustedUsers'] ?? @())
      if (-not $TrustedUsers.Count) { throw 'Pending-package fallback requires WinGetPendingPackageTrustedUsers.' }
      $SearchLimit = [int]($Task.Config['WinGetPendingPackageSearchLimit'] ?? $Global:DumplingsPreference['WinGetPendingPackageSearchLimit'] ?? 30)
      $PendingReference = Get-WinGetPendingPackageReference -Task $Task -PackageIdentifier $RefPackageIdentifier -TrustedUser $TrustedUsers -RepoOwner $UpstreamRepoOwner -RepoName $UpstreamRepoName -RepoBranch $UpstreamRepoBranch -RootPath $RootPath -SearchLimit $SearchLimit
      $RefPackageVersion = $PendingReference.PackageVersion
      if (([WinGetVersion]$NewPackageVersion).CompareTo([WinGetVersion]$RefPackageVersion) -lt 0) { throw "Refusing to downgrade pending version ${RefPackageVersion} to ${NewPackageVersion}." }
      $Task.Log("Using pending-package PR #$($PendingReference.PullRequest.number), version ${RefPackageVersion}, head $($PendingReference.HeadSha): $($PendingReference.PullRequest.html_url). Action: ${PendingAction}.", 'Info')
    } else {
      $ExistingAction = [string]($Task.Config['WinGetExistingPackageAction'] ?? $Global:DumplingsPreference['WinGetExistingPackageAction'] ?? 'NewPullRequest')
      if ($ExistingAction -notin @('UpdatePullRequest', 'NewPullRequest')) { throw "Invalid WinGetExistingPackageAction: '$ExistingAction'" }
      if ($ExistingAction -eq 'UpdatePullRequest' -and $NewPackageIdentifier -ceq $RefPackageIdentifier) {
        $TrustedUsers = @($Task.Config['WinGetExistingPackageTrustedUsers'] ?? $Global:DumplingsPreference['WinGetExistingPackageTrustedUsers'] ?? @())
        if (-not $TrustedUsers.Count) { throw 'Existing-package PR updates require WinGetExistingPackageTrustedUsers.' }
        $SearchLimit = [int]($Task.Config['WinGetExistingPackageSearchLimit'] ?? $Global:DumplingsPreference['WinGetExistingPackageSearchLimit'] ?? 30)
        $PendingReference = Get-WinGetPendingPackageReference -Task $Task -PackageIdentifier $RefPackageIdentifier -TrustedUser $TrustedUsers -RepoOwner $UpstreamRepoOwner -RepoName $UpstreamRepoName -RepoBranch $UpstreamRepoBranch -RootPath $RootPath -SearchLimit $SearchLimit -PublishedPackageVersion $PublishedPackageVersion -SubmittedPackageVersion $NewPackageVersion -AllowMissing
        if ($PendingReference) {
          $RefPackageVersion = $PendingReference.PackageVersion
          if ([WinGetVersion]$NewPackageVersion -lt [WinGetVersion]$RefPackageVersion) { throw "Refusing to downgrade pending version ${RefPackageVersion} to ${NewPackageVersion}." }
          $PendingAction = 'UpdatePullRequest'
          $Task.Log("Using existing-package PR #$($PendingReference.PullRequest.number), version ${RefPackageVersion}, head $($PendingReference.HeadSha): $($PendingReference.PullRequest.html_url).", 'Info')
        } else {
          $Task.Log('No eligible trusted PR was found; using the published manifests and normal new-PR submission.', 'Verbose')
        }
      }
    }

    $NewManifestsPath = (New-Item -Path (Join-Path $Global:DumplingsOutput 'WinGet' $NewPackageIdentifier $NewPackageVersion) -ItemType Directory -Force).FullName
    $NewBranchName = "${NewPackageIdentifier}-${NewPackageVersion}-$(Get-Random)" -replace '[\~,\^,\:,\\,\?,\@\{,\*,\[,\s]{1,}|[.lock|/|\.]*$|^\.{1,}|\.\.', ''
    $NewCommitType = if ($Global:DumplingsPreference['NewCommitType']) { $Global:DumplingsPreference.NewCommitType }
    elseif ($PackageIsMissing -or $NewPackageIdentifier -cne $RefPackageIdentifier) { 'New package' }
    else {
      switch (([WinGetVersion]$NewPackageVersion).CompareTo([WinGetVersion]$PublishedPackageVersion)) {
        { $_ -gt 0 } { 'New version'; continue }
        0 { 'Update'; continue }
        { $_ -lt 0 } { 'Add version'; continue }
      }
    }
    $NewCommitName = "${NewCommitType}: ${NewPackageIdentifier} version ${NewPackageVersion}$($Task.CurrentState.Contains('RealVersion') ? " ($($Task.CurrentState.Version))" : '')"

    # A task setting or the command line preference (-WinGetResolveIssues "123,456") names the issues
    # the submission resolves. GitHub closes an issue only when the merge writes the closing keyword
    # into the commit on the base branch, which holds the pull request title and keeps the body only
    # under some repository settings, so the references go into the title whenever the body may not
    # survive the merge. The title carries them into the candidate commit message as well.
    $ResolvedIssueReferences = @(New-WinGetGitHubIssueReference -IssueNumber @($Task.Config['WinGetResolveIssues'] ?? $Global:DumplingsPreference['WinGetResolveIssues']) -RepoOwner $UpstreamRepoOwner -RepoName $UpstreamRepoName)
    if ($ResolvedIssueReferences) {
      try {
        $IssueReferencePlace = @(Get-WinGetGitHubIssueReferencePlace -RepoOwner $UpstreamRepoOwner -RepoName $UpstreamRepoName)
      } catch {
        $IssueReferencePlace = @('Body', 'Title')
        $Task.Log("Unable to read how ${UpstreamRepoOwner}/${UpstreamRepoName} writes a merge commit: ${_}. Naming the resolved issues in the pull request title as well.", 'Warning')
      }
      if ($IssueReferencePlace -contains 'Title') { $NewCommitName = "$NewCommitName - $($ResolvedIssueReferences -join ', ')" }
    }

    $Script:GitHubTokenUsername ??= (Get-WinGetGitHubApiTokenUser).login
    #endregion

    #region Check existing pull requests in the upstream repo
    $PullRequests = $null
    $SelfPullRequests = $null
    $BlockingPullRequests = $null
    $IgnoredPullRequests = $null
    if ($Global:DumplingsPreference['SkipPRCheck'] -or $Task.Config['SkipPRCheck']) { $Task.Log('Skip checking pull requests in the upstream repo as configured', 'Info') }
    elseif ($Global:DumplingsPreference['Dry']) { $Task.Log('Skip checking pull requests in the upstream repo in dry mode', 'Info') }
    else {
      $Task.Log('Checking existing pull requests in the upstream repo', 'Verbose')
      try {
        $PullRequests = (Find-WinGetGitHubPullRequest -Query "is:pr repo:${UpstreamRepoOwner}/${UpstreamRepoName} $($NewPackageIdentifier.Replace('.', '/'))/${NewPackageVersion} in:path is:open").items | Where-Object -FilterScript { $_.title -match "(\s|^)$([regex]::Escape($NewPackageIdentifier))(\s|$)" -and $_.title -match "(\s|^)$([regex]::Escape($NewPackageVersion))(\s|$)" -and (-not $PendingReference -or $_.number -ne $PendingReference.PullRequest.number) }
      } catch {
        $Task.Log("Failed to check existing pull requests in the upstream repo: ${_}", 'Warning')
      }
      if ($PullRequests) {
        # A null or absent preference preserves the legacy all-other-users
        # behavior. An explicitly empty YAML list blocks nobody.
        $ConfiguredBlockingUsers = $Global:DumplingsPreference['WinGetBlockingPullRequestUsers']
        $UseConfiguredBlockingUsers = $null -ne $ConfiguredBlockingUsers
        $PullRequestInfo = Get-WinGetPullRequestConflictInfo -PullRequest $PullRequests -TokenUsername $Script:GitHubTokenUsername -BlockingUsername @($ConfiguredBlockingUsers) -UseConfiguredBlockingUsers:$UseConfiguredBlockingUsers
        $SelfPullRequests = $PullRequestInfo.SelfPullRequests
        $BlockingPullRequests = $PullRequestInfo.BlockingPullRequests
        $IgnoredPullRequests = $PullRequestInfo.IgnoredPullRequests

        $PullRequestsMessage = "Found existing pull requests in the upstream repo ${UpstreamRepoOwner}/${UpstreamRepoName}."
        if ($SelfPullRequests) {
          $PullRequestsMessage += "`nPull requests created by the user (${Script:GitHubTokenUsername}):`n$($SelfPullRequests | Select-Object -First 3 | ForEach-Object -Process { "$($_.title) - $($_.html_url)" } | Join-String -Separator "`n")"
        }
        if ($BlockingPullRequests) {
          $PullRequestsMessage += "`nPull requests that block submission:`n$($BlockingPullRequests | Select-Object -First 3 | ForEach-Object -Process { "$($_.title) - $($_.html_url) (@$($_.user.login))" } | Join-String -Separator "`n")"
        }
        if ($IgnoredPullRequests) {
          $PullRequestsMessage += "`nPull requests ignored because their authors are not configured to block submission:`n$($IgnoredPullRequests | Select-Object -First 3 | ForEach-Object -Process { "$($_.title) - $($_.html_url) (@$($_.user.login))" } | Join-String -Separator "`n")"
        }
        if ($Global:DumplingsPreference['Force']) {
          $PullRequestsMessage += "`nThe existing pull requests will be ignored in force mode"
          $Task.Log($PullRequestsMessage, 'Warning')
        } elseif ($Global:DumplingsPreference['IgnorePRCheck'] -or $Task.Config['IgnorePRCheck']) {
          $PullRequestsMessage += "`nThe existing pull requests will be ignored as configured"
          $Task.Log($PullRequestsMessage, 'Warning')
        } elseif ($BlockingPullRequests) {
          $PullRequestsMessage += "`nThe process will be terminated"
          throw $PullRequestsMessage
        } else {
          if ($SelfPullRequests) {
            $PullRequestsMessage += ($PendingAction -eq 'UpdatePullRequest') ? "`nOther pull requests created by the token user will remain open during this in-place update" : "`nThe existing pull requests created by the token user will be closed"
          }
          if ($IgnoredPullRequests) { $PullRequestsMessage += "`nThe non-blocking pull requests will be ignored" }
          $Task.Log($PullRequestsMessage, 'Info')
        }
      }
    }
    #endregion

    #region Complete merged pull requests
    # A merge closes an issue only from the text it writes onto the base branch, and removes a head
    # branch only when that branch lives in the repository that merged it, so a submission's own pull
    # request can leave its issue open and its fork branch behind. The pull requests this automation
    # merged for the package are completed here, on the next run, because they are already out of the
    # queue by the time their merge lands.
    if ($Global:DumplingsPreference['Dry']) {
      $Task.Log('Skip completing merged pull requests in dry mode', 'Info')
    } else {
      try {
        $MergedPullRequests = @(
          (Find-WinGetGitHubPullRequest -Query "is:pr repo:${UpstreamRepoOwner}/${UpstreamRepoName} is:merged author:$($Script:GitHubTokenUsername) `"$($NewPackageIdentifier)`" in:title" -MaximumResults 20).items |
            Where-Object -FilterScript { $_.PSObject.Properties['pull_request'] -and $_.pull_request.merged_at } |
            Sort-Object -Property number -Descending |
            Select-Object -First 5
        )
        foreach ($MergedPullRequest in $MergedPullRequests) {
          $Completion = Complete-WinGetGitHubMergedPullRequest -PullRequestNumber ([int]$MergedPullRequest.number) -RepoOwner $UpstreamRepoOwner -RepoName $UpstreamRepoName -HeadOwner $OriginRepoOwner
          if ($Completion.ClosedIssues) {
            $Task.Log("Closed the issues merged pull request #$($MergedPullRequest.number) named: $($Completion.ClosedIssues -join ', ')", 'Info')
          }
          if ($Completion.RemovedBranch) {
            $Task.Log("Removed the branch $($Completion.RemovedBranch) that merged pull request #$($MergedPullRequest.number) left behind", 'Info')
          }
          foreach ($Note in $Completion.Notes) { $Task.Log("Merged pull request #$($MergedPullRequest.number): ${Note}", 'Verbose') }
        }
      } catch {
        $Task.Log("Failed to complete the merged pull requests of ${NewPackageIdentifier}: ${_}", 'Warning')
      }
    }
    #endregion

    #region Generate manifests
    # Map the release date to the installer entries
    if ($Task.CurrentState['ReleaseTime']) {
      $ReleaseDate = $Task.CurrentState.ReleaseTime -is [datetime] -or $Task.CurrentState.ReleaseTime -is [System.DateTimeOffset] ? $Task.CurrentState.ReleaseTime.ToUniversalTime().ToString('yyyy-MM-dd') : ($Task.CurrentState.ReleaseTime | Get-Date -Format 'yyyy-MM-dd')
      $Task.CurrentState.Installer | ForEach-Object -Process { $_.ReleaseDate = $_.Contains('ReleaseDate') ? $_ -is [datetime] -or $_ -is [System.DateTimeOffset] ? $_.ToUniversalTime().ToString('yyyy-MM-dd') : ($_ | Get-Date -Format 'yyyy-MM-dd') : $ReleaseDate }
    }
    # Read the manifests
    $PublishedManifest = $null
    # The raw bundle states the comments of the documents, which the manifest model does not carry.
    $ReferenceContent = $null
    if (-not $PackageIsMissing) {
      if ($HasLocalRepo) {
        $Task.Log("Reading existing manifests from local repo at $LocalRepoPath", 'Verbose')
        $ReferenceContent = Read-WinGetLocalManifests -PackageIdentifier $RefPackageIdentifier -PackageVersion $PublishedPackageVersion -RootPath $LocalRepoPath
      } else {
        $ReferenceContent = Read-WinGetGitHubManifests -PackageIdentifier $RefPackageIdentifier -PackageVersion $PublishedPackageVersion -RepoOwner $Reference.RepoOwner -RepoName $Reference.RepoName -RepoBranch $ReferenceRevision -RootPath $RootPath
      }
      $PublishedManifest = $ReferenceContent | ConvertFrom-WinGetManifestYaml
    }
    $RefManifest = $PendingReference ? $PendingReference.Manifest : $PublishedManifest
    # Update the manifests
    if ($SkipInstallerAnalysis) {
      $Task.Log('Skipping installer analysis while generating WinGet manifests as configured', 'Info')
    }
    $TrackingArguments = @{}
    if ($Task.PSObject.Properties['InstallerFileEvidence']) { $TrackingArguments.InstallerFileEvidence = $Task.InstallerFileEvidence }
    $NewManifest = Update-WinGetManifest -Manifest $RefManifest -NewPackageIdentifier $NewPackageIdentifier -PackageVersion $NewPackageVersion -InstallerEntries $Task.CurrentState.Installer -LocaleEntries $Task.CurrentState.Locale -InstallerFiles $Task.InstallerFiles @TrackingArguments -ReplaceInstallers:$Task.Config['WinGetReplaceMode'] -SkipInstallerAnalysis:$SkipInstallerAnalysis -Logger $Task.Log
    # A locale document states the pages a reader follows, and one of them can sit on a help centre
    # that refuses automated requests, which fails winget-pkgs URL validation. The link is the only
    # statement of where the notes or the documentation live, so it is kept as a comment rather than
    # dropped, and the reference comments are carried over after that so a field that is already
    # commented is not commented twice.
    $NewManifests = Set-WinGetManifestUrlComment -Content ($NewManifest | ConvertTo-WinGetManifestYaml)
    # A document can explain a field the package deliberately does not state, such as the reason a
    # ReleaseNotesUrl is missing. A comment is not data, so the generated documents cannot state it,
    # and replacing the reference documents without it deletes the explanation.
    if ($ReferenceContent -and -not $PendingReference) {
      $NewManifests = Copy-WinGetManifestNote -Reference $ReferenceContent -Content $NewManifests
    }
    #endregion

    #region Resolve replaced localizations
    # Locale documents are inherited from the reference and can only be changed, so an authored
    # set that no longer declares a published locale means the task replaced that locale, for
    # example to correct its tag. The upload below is additive, so the replaced file has to be
    # deleted in the same commit instead of surviving beside its replacement.
    $ReplacedLocalePath = @()
    if (-not $PackageIsMissing -and -not $PendingReference -and $PublishedPackageVersion -ceq $NewPackageVersion) {
      $ReplacedLocalePath = @(
        @([string]$PublishedManifest.DefaultLocalization['PackageLocale']) + @($PublishedManifest.Localizations | ForEach-Object -Process { [string]$_['PackageLocale'] }) |
          Where-Object -FilterScript { -not [string]::IsNullOrWhiteSpace($_) -and $_ -cnotin @(if ($NewManifests['Locale']) { $NewManifests['Locale'].Keys }) } |
          ForEach-Object -Process { Get-WinGetGitHubPackagePath -PackageIdentifier $NewPackageIdentifier -PackageVersion $NewPackageVersion -ManifestType 'locale' -Locale $_ -RootPath $RootPath }
      )
      foreach ($Path in $ReplacedLocalePath) { $Task.Log("Removing the replaced localization manifest ${Path}", 'Info') }
    }
    #endregion

    # Validate manifests using WinGet client
    $null = $NewManifests | Add-WinGetLocalManifests -PackageIdentifier $NewPackageIdentifier -Path $NewManifestsPath
    Test-WinGetManifest -Path $NewManifestsPath

    # Do not upload manifests in dry mode
    if ($Global:DumplingsPreference['Dry']) {
      $Task.Log('Running in dry mode. Exiting...', 'Info')
      return
    }

    # Decide published-version removal from the published model, not the PR
    # template. Its version and URLs can differ from the version being replaced.
    $RemoveLastVersionReason = $null
    $RemoveLastVersionIsInferred = $false
    $RemoveLastVersionChangeApplied = $false
    if (-not $PackageIsMissing) {
      if ($Task.Config.Contains('RemoveLastVersion')) {
        if ($Task.Config.RemoveLastVersion) { $RemoveLastVersionReason = 'This task is configured to remove the last version' }
      } elseif ($RefPackageIdentifier -ceq $NewPackageIdentifier -and $PublishedPackageVersion -cne $NewPackageVersion -and (Test-WinGetInstallerUrlIntersection -ReferenceInstaller $PublishedManifest.Installers -DifferenceInstaller $NewManifest.Installers)) {
        $RemoveLastVersionReason = 'At least one of the installer URLs is unchanged compared with the old manifests while the version is updated'
        $RemoveLastVersionIsInferred = $true
      }
    }

    if ($PendingReference) {
      # In-place updates also reconcile the title when manifests are unchanged.
      if ($PendingAction -eq 'UpdatePullRequest') {
        $RemovalArguments = @{}
        if ($RemoveLastVersionReason -and $PublishedPackageVersion -cne $NewPackageVersion) {
          $RemovalArguments.RemovePackageVersion = $PublishedPackageVersion
          $RemovalArguments.WarnOnRemovalFailure = $RemoveLastVersionIsInferred
        }
        Update-WinGetPendingPackagePullRequest -Task $Task -Reference $PendingReference -Content $NewManifests -PackageVersion $NewPackageVersion -Title $NewCommitName -RepoOwner $UpstreamRepoOwner -RepoName $UpstreamRepoName -RootPath $RootPath @RemovalArguments
        return
      }
      if (Test-WinGetPendingPackageContentEquality -Reference $PendingReference -Content $NewManifests -PackageVersion $NewPackageVersion -RootPath $RootPath) {
        $Task.Log("Pending PR #$($PendingReference.PullRequest.number) already contains these manifests. Preserving it without a new commit or PR.", 'Info')
        return
      }
    }

    # A submission that writes manifests with a newer manifest version than the reference has to fork at or
    # after the commit that made that version current in the manifests repository, so the candidate branch
    # and the repository describe the same schema version. The commit is resolved from the version the
    # authoring tool declares instead of its commit message, and the newer of that commit and the history
    # the reference manifests were read from wins.
    $BranchBaseRevision = $ReferenceRevision
    $NewManifestVersion = [version]::new()
    $ReferenceManifestVersion = [version]::new()
    if (-not $HasLocalRepo -and
      [version]::TryParse([string]($NewManifest ? $NewManifest.PSObject.Properties['ManifestVersion']?.Value : ''), [ref]$NewManifestVersion) -and
      [version]::TryParse([string]($RefManifest ? $RefManifest.PSObject.Properties['ManifestVersion']?.Value : ''), [ref]$ReferenceManifestVersion) -and
      $NewManifestVersion -gt $ReferenceManifestVersion) {
      try {
        $ManifestVersionCommit = Get-WinGetGitHubManifestVersionCommit -ManifestVersion $NewManifestVersion.ToString() -RepoOwner $UpstreamRepoOwner -RepoName $UpstreamRepoName -RepoBranch $UpstreamRepoBranch
        if ($ManifestVersionCommit -and (-not $Reference.Date -or [datetimeoffset]$ManifestVersionCommit.commit.committer.date -gt [datetimeoffset]$Reference.Date)) {
          $BranchBaseRevision = [string]$ManifestVersionCommit.sha
          $Task.Log("Basing the candidate branch on ${BranchBaseRevision}, at or after the commit that made manifest version ${NewManifestVersion} current", 'Verbose')
        }
      } catch {
        $Task.Log("Failed to resolve the commit that made manifest version ${NewManifestVersion} current: ${_}", 'Warning')
      }
    }

    # Create a new branch in the origin repo
    # The branch is based on the newest upstream commit the submission depends on, so the pull request only
    # carries the manifest changes even when the origin fork is behind upstream. The branch is created in the
    # origin repo instead of upstream to avoid the occasional "ref not found" failure, and a fork that does
    # not contain the upstream commit falls back to the head of the origin branch.
    $SourceArguments = @{}
    if ($BranchBaseRevision) { $SourceArguments.SourceSha = $BranchBaseRevision }
    try {
      $NewBranch = New-WinGetGitHubBranch -Name $NewBranchName -RepoOwner $OriginRepoOwner -RepoName $OriginRepoName -RepoBranch $OriginRepoBranch @SourceArguments
    } catch {
      if (-not $SourceArguments.ContainsKey('SourceSha')) { throw }
      $Task.Log("Failed to create the candidate branch at ${BranchBaseRevision} in ${OriginRepoOwner}/${OriginRepoName}: ${_}. Retrying from the current head of ${OriginRepoOwner}/${OriginRepoName}:${OriginRepoBranch}.", 'Warning')
      $NewBranch = New-WinGetGitHubBranch -Name $NewBranchName -RepoOwner $OriginRepoOwner -RepoName $OriginRepoName -RepoBranch $OriginRepoBranch
    }

    # Upload new manifests
    $NewCommitSha = Add-WinGetGitHubManifests -PackageIdentifier $NewPackageIdentifier -PackageVersion $NewPackageVersion -RepoOwner $OriginRepoOwner -RepoName $OriginRepoName -RepoBranch $NewBranchName -RepoSha $NewBranch.object.sha -RootPath $RootPath -Manifest $NewManifests -RemovePath $ReplacedLocalePath -CommitMessage $NewCommitName

    #region Remove old manifests
    # Remove old manifests, if
    # 1. The task is configured to remove the last version, or
    # 2. At least one installer URL is unchanged while the version is updated
    if ($PendingReference) {
      # New-PR mode uses the pending manifests as a template on the normal
      # origin base. The unmerged version is not present there to remove.
      $Task.Log('The reference version exists only in a pending PR; no previous-version removal will be added to the new PR.', 'Verbose')
    }
    if ($RemoveLastVersionReason) {
      if ($RefPackageVersion -cne $NewPackageVersion) {
        $Task.Log("Removing the manifests of the last version ${RefPackageVersion}: ${RemoveLastVersionReason}", 'Info')
        $CommitMessage = "Remove version: ${RefPackageIdentifier} version ${RefPackageVersion}"
        $RemovalResult = Invoke-WinGetSubmissionManifestRemoval -Task $Task -PackageIdentifier $RefPackageIdentifier -PackageVersion $RefPackageVersion -RepoOwner $OriginRepoOwner -RepoName $OriginRepoName -RepoBranch $NewBranchName -RepoSha $NewCommitSha -RootPath $RootPath -CommitMessage $CommitMessage -WarnOnFailure:$RemoveLastVersionIsInferred
        $NewCommitSha = $RemovalResult.CommitSha
        $RemoveLastVersionChangeApplied = $RemovalResult.Succeeded
      } else {
        $Task.Log("Overriding the manifests of the last version ${RefPackageVersion}: ${RemoveLastVersionReason}", 'Info')
        $RemoveLastVersionChangeApplied = $true
      }
    }
    #endregion

    # Compare the final candidate commit with the branch that the pull request
    # would merge into. Creating commits can still result in an empty effective
    # diff when an earlier automation pull request has already been merged.
    # The exact commit is compared because the compare endpoint can briefly lag
    # behind the branch created above and report a false empty diff.
    $Task.Log('Checking the final candidate branch for effective changes', 'Verbose')
    $CandidateComparisonSucceeded = $false
    $CandidateChanges = @()
    try {
      $CandidateChanges = @(Get-WinGetSubmissionCandidateChange -Base "${UpstreamRepoOwner}:${UpstreamRepoBranch}" -Head $NewCommitSha -RepoOwner $UpstreamRepoOwner -RepoName $UpstreamRepoName)
      $CandidateComparisonSucceeded = $true
    } catch {
      # A failed comparison cannot establish an empty or identical diff. Keep
      # the uploaded branch and let normal pull-request creation proceed.
      $Task.Log("Failed to check the candidate branch for effective changes. Submission will continue without empty-change or exact duplicate pull-request checks: ${_}", 'Warning')
    }

    if ($CandidateComparisonSucceeded -and $CandidateChanges.Count -eq 0) {
      $Task.Log("The candidate branch has no changes compared with ${UpstreamRepoOwner}/${UpstreamRepoName}:${UpstreamRepoBranch}. No pull request is necessary.", 'Info')
      Invoke-WinGetSubmissionCandidateBranchCleanup -Task $Task -BranchName $NewBranchName -RepoOwner $OriginRepoOwner -RepoName $OriginRepoName
      return
    }

    # Only compare existing self-authored pull requests when the normal cleanup
    # policy would close them. Keeping an identical PR preserves its completed or
    # in-progress validation results and avoids submitting a redundant branch.
    $ShouldCloseSelfPullRequests = $SelfPullRequests -and -not ($Global:DumplingsPreference['KeepOldPRs'] -or $Task.Config['KeepOldPRs'])
    if ($ShouldCloseSelfPullRequests -and $CandidateComparisonSucceeded) {
      # GitHub caps the compare endpoint's file collection at 300. A full page
      # cannot prove that more files were not omitted. Exact duplicate detection
      # is an optimization, so preserve the normal replacement workflow instead
      # of failing the entire submission when equality cannot be proven.
      if ($CandidateChanges.Count -ge 300) {
        $Task.Log('The candidate comparison returned GitHub''s 300-file limit. Exact duplicate pull-request detection is skipped, and normal replacement submission will continue.', 'Warning')
      } else {
        foreach ($ExistingPullRequest in @($SelfPullRequests)) {
          try {
            $ExistingChanges = @(Get-WinGetGitHubPullRequestFile -PullRequestNumber $ExistingPullRequest.number -RepoOwner $UpstreamRepoOwner -RepoName $UpstreamRepoName)
            $ChangesAreIdentical = Test-WinGetGitHubFileChangeEquality -ReferenceChange $ExistingChanges -DifferenceChange $CandidateChanges
          } catch {
            # If the response cannot establish equality, continue replacement
            # submission and close the old PR through the normal workflow.
            $Task.Log("Unable to compare candidate changes exactly with existing pull request #$($ExistingPullRequest.number). Normal replacement submission will continue: ${_}", 'Warning')
            continue
          }

          if ($ChangesAreIdentical) {
            $Task.Log("Existing pull request #$($ExistingPullRequest.number) contains exactly the same changes. Preserving it and aborting redundant submission: $($ExistingPullRequest.html_url)", 'Info')
            Invoke-WinGetSubmissionCandidateBranchCleanup -Task $Task -BranchName $NewBranchName -RepoOwner $OriginRepoOwner -RepoName $OriginRepoName
            return
          }
        }
      }
    }

    # Create a pull request in the upstream repo
    $NewPullRequestBody = (Test-Path -Path 'Env:\GITHUB_ACTIONS') ? `
      "Automated by [🥟 ${Env:GITHUB_REPOSITORY_OWNER}/Dumplings](https://github.com/${Env:GITHUB_REPOSITORY_OWNER}/Dumplings) in workflow run [#${Env:GITHUB_RUN_NUMBER}](https://github.com/${Env:GITHUB_REPOSITORY_OWNER}/Dumplings/actions/runs/${Env:GITHUB_RUN_ID})." : `
      "Created by [🥟 Dumplings](https://github.com/${OriginRepoOwner}/Dumplings)."
    if ($PendingReference) {
      $NewPullRequestBody += "`n`nReference manifests: $($PendingReference.PullRequest.html_url), version ${RefPackageVersion}, commit $($PendingReference.HeadSha). The referenced PR remains open."
    }
    # The body always records the issues, one reference per line, for a human reading the pull request.
    if ($ResolvedIssueReferences) { $NewPullRequestBody += "`n`n$($ResolvedIssueReferences -join "`n")" }
    try {
      $NewPullRequest = New-WinGetGitHubPullRequest -Title $NewCommitName -Body $NewPullRequestBody -Head "${OriginRepoOwner}:${NewBranchName}" -Base $UpstreamRepoBranch -RepoOwner $UpstreamRepoOwner -RepoName $UpstreamRepoName
    } catch {
      # The uploaded branch only has a purpose while a pull request refers to
      # it. A rejected request can still have created the pull request, and
      # GitHub reports a duplicate head as an error, so the branch is removed
      # only when no pull request in any state uses it as its head.
      $PullRequestCreationFailure = $_
      $HeadIsUnused = $false
      try {
        $HeadIsUnused = @(Get-WinGetGitHubPullRequestForHead -HeadOwner $OriginRepoOwner -HeadBranch $NewBranchName -RepoOwner $UpstreamRepoOwner -RepoName $UpstreamRepoName).Count -eq 0
      } catch {
        $Task.Log("Failed to check whether any pull request uses the candidate branch ${OriginRepoOwner}:${NewBranchName}. The branch is kept: ${_}", 'Warning')
      }
      if ($HeadIsUnused) {
        $Task.Log("No pull request uses the candidate branch ${OriginRepoOwner}:${NewBranchName} after the creation failure. Removing the unused branch.", 'Info')
        Invoke-WinGetSubmissionCandidateBranchCleanup -Task $Task -BranchName $NewBranchName -RepoOwner $OriginRepoOwner -RepoName $OriginRepoName
      }
      throw $PullRequestCreationFailure
    }
    $Task.Log("Pull request created: $($NewPullRequest.title) - $($NewPullRequest.html_url)", 'Info')

    # GitHub search can continue returning an item briefly after it is closed.
    # Keep a run-local exclusion set so the broader package cleanup never sends
    # a second close request for a pull request handled above.
    $ClosedPullRequestNumbers = [System.Collections.Generic.HashSet[long]]::new()

    # Close the old pull requests created by the bot user
    if ($ShouldCloseSelfPullRequests) {
      Select-WinGetPullRequestForClosure -PullRequest $SelfPullRequests -ExcludedNumber $NewPullRequest.number | ForEach-Object -Process {
        Close-WinGetGitHubPullRequest -PullRequestNumber $_.number -RepoOwner $UpstreamRepoOwner -RepoName $UpstreamRepoName
        $null = $ClosedPullRequestNumbers.Add([long]$_.number)
        $Task.Log("Closed old pull request of the same version: $($_.title) - $($_.html_url)", 'Info')
      }
    }

    # Close old package PRs only when the candidate actually removes or overrides the old manifests.
    if ($RemoveLastVersionChangeApplied -and $Script:GitHubTokenUsername -and ($SelfPackagePullRequests = (Find-WinGetGitHubPullRequest -Query "is:pr repo:${UpstreamRepoOwner}/${UpstreamRepoName} $($NewPackageIdentifier.Replace('.', '/')) in:path is:open author:${Script:GitHubTokenUsername}").items | Where-Object -FilterScript { $_.title -match "(\s|^)$([regex]::Escape($NewPackageIdentifier))(\s|$)" })) {
      $ExcludedPullRequestNumbers = [long[]]@($ClosedPullRequestNumbers) + [long]$NewPullRequest.number
      Select-WinGetPullRequestForClosure -PullRequest $SelfPackagePullRequests -ExcludedNumber $ExcludedPullRequestNumbers | ForEach-Object -Process {
        Close-WinGetGitHubPullRequest -PullRequestNumber $_.number -RepoOwner $UpstreamRepoOwner -RepoName $UpstreamRepoName
        $null = $ClosedPullRequestNumbers.Add([long]$_.number)
        $Task.Log("Closed old pull request of the same package: $($_.title) - $($_.html_url)", 'Info')
      }
    }
  }
}

function Resolve-WinGetSubmissionReference {
  <#
  .SYNOPSIS
    Resolve the revision that submission reads reference manifests from and bases the candidate branch on
  .DESCRIPTION
    The reference revision is the newest upstream commit the submission depends on. Basing the candidate
    branch on that commit instead of the head of the origin branch keeps the pull request limited to the
    manifest changes even when the origin fork has not been synced with upstream, and it makes version
    discovery, document reads, and branch creation describe the same tree.
    The commit depends on what the submission writes. Rewriting a published version only needs that
    version, so the newest commit of the version directory applies. A new version is modeled after the
    package, so the newest commit of the package directory applies. A new package has no package
    directory yet, so the newest of the commits that created the containing folders applies, from the
    publisher folder up to the first-character folder. A first-character folder holds more history than
    GitHub paginates in one listing because a single commit created all of them when the manifests were
    partitioned by publisher, so the commit that established it is resolved by narrowing that listing by
    date.
    A local checkout supplies the reference manifests, so it only falls back to the current head of the
    origin branch when none of those commits has upstream history.
  .PARAMETER Task
    The task object used for logging
  .PARAMETER PackageIdentifier
    The identifier of the reference package
  .PARAMETER PackageVersion
    The version of the package that the submission writes
  .PARAMETER UpstreamRepoOwner
    The owner of the repository that receives the pull request
  .PARAMETER UpstreamRepoName
    The name of the repository that receives the pull request
  .PARAMETER UpstreamRepoBranch
    The branch of the repository that receives the pull request
  .PARAMETER OriginRepoOwner
    The owner of the fork that stores the candidate branch
  .PARAMETER OriginRepoName
    The name of the fork that stores the candidate branch
  .PARAMETER OriginRepoBranch
    The branch of the fork that stores the candidate branch
  .PARAMETER RootPath
    The path to the root folder of the manifests repository
  .PARAMETER LocalRepository
    Indicates that the reference manifests come from a local checkout
  .OUTPUTS
    An object with RepoOwner, RepoName, RepoBranch, Sha, and Date. Sha and Date are empty only when a
    local checkout is used and the upstream history is unknown, in which case branch creation resolves
    the origin head itself.
  #>
  [OutputType([pscustomobject])]
  param (
    [Parameter(Mandatory, HelpMessage = 'The task object used for logging')]
    $Task,
    [Parameter(Mandatory, HelpMessage = 'The identifier of the reference package')]
    [string]$PackageIdentifier,
    [Parameter(Mandatory, HelpMessage = 'The version of the package that the submission writes')]
    [string]$PackageVersion,
    [Parameter(Mandatory, HelpMessage = 'The owner of the repository that receives the pull request')]
    [string]$UpstreamRepoOwner,
    [Parameter(Mandatory, HelpMessage = 'The name of the repository that receives the pull request')]
    [string]$UpstreamRepoName,
    [Parameter(Mandatory, HelpMessage = 'The branch of the repository that receives the pull request')]
    [string]$UpstreamRepoBranch,
    [Parameter(Mandatory, HelpMessage = 'The owner of the fork that stores the candidate branch')]
    [string]$OriginRepoOwner,
    [Parameter(Mandatory, HelpMessage = 'The name of the fork that stores the candidate branch')]
    [string]$OriginRepoName,
    [Parameter(Mandatory, HelpMessage = 'The branch of the fork that stores the candidate branch')]
    [string]$OriginRepoBranch,
    [Parameter(Mandatory, HelpMessage = 'The path to the root folder of the manifests repository')]
    [string]$RootPath,
    [Parameter(HelpMessage = 'Indicates that the reference manifests come from a local checkout')]
    [switch]$LocalRepository
  )

  process {
    try {
      $Commit = Get-WinGetGitHubSubmissionCommit -PackageIdentifier $PackageIdentifier -PackageVersion $PackageVersion -RepoOwner $UpstreamRepoOwner -RepoName $UpstreamRepoName -RepoBranch $UpstreamRepoBranch -RootPath $RootPath
      if ($Commit -and -not [string]::IsNullOrWhiteSpace([string]$Commit.sha)) {
        $CommitPath = $Commit.PSObject.Properties['Path']
        if ($CommitPath) { $Task.Log("Basing the candidate branch on the $($Commit.sha) commit of $($CommitPath.Value)", 'Verbose') }
        return [pscustomobject]@{
          RepoOwner  = $UpstreamRepoOwner
          RepoName   = $UpstreamRepoName
          RepoBranch = $UpstreamRepoBranch
          Sha        = [string]$Commit.sha
          Date       = $Commit.commit.committer.date
        }
      }
    } catch {
      $Task.Log("Failed to resolve the latest commit of the ${PackageIdentifier} manifest directory in ${UpstreamRepoOwner}/${UpstreamRepoName}: ${_}", 'Warning')
    }

    if ($LocalRepository) {
      return [pscustomobject]@{
        RepoOwner  = $OriginRepoOwner
        RepoName   = $OriginRepoName
        RepoBranch = $OriginRepoBranch
        Sha        = $null
        Date       = $null
      }
    }

    $Sha = (Get-WinGetGitHubBranch -RepoOwner $OriginRepoOwner -RepoName $OriginRepoName -RepoBranch $OriginRepoBranch).object.sha
    if ([string]::IsNullOrWhiteSpace($Sha)) { throw 'The reference branch did not return a commit SHA.' }
    return [pscustomobject]@{
      RepoOwner  = $OriginRepoOwner
      RepoName   = $OriginRepoName
      RepoBranch = $OriginRepoBranch
      Sha        = [string]$Sha
      Date       = $null
    }
  }
}

Export-ModuleMember -Function '*'
