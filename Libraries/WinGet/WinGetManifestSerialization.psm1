# WinGet manifest YAML parsing, document sets, formatting, and serialization.
#
# Parsing and model construction are separate from update logic.
# This mirrors winget-cli's parser/populator boundary and winget-create's
# explicit serialization boundary: https://github.com/microsoft/winget-create

Set-StrictMode -Version 3

$Script:WinGetManifestHeader = '# Created with YamlCreate.ps1 Dumplings Mod'
$Script:WinGetAuthoringManifestVersion = (Get-WinGetManifestSchema -ManifestType version -Raw)['properties']['ManifestVersion']['default']
$Script:WinGetManifestCulture = [Globalization.CultureInfo]::GetCultureInfo('en-US')
$Script:WinGetIntegerFields = @('InstallerSuccessCodes', 'InstallerReturnCode')
$Script:WinGetBooleanFields = @(
  'InstallerAbortsTerminal', 'InstallLocationRequired', 'RequireExplicitUpgrade',
  'DisplayInstallWarnings', 'DownloadCommandProhibited', 'ArchiveBinariesDependOnPath'
)
$Script:WinGetDocumentIdentityFields = @('PackageIdentifier', 'PackageVersion', 'ManifestType', 'ManifestVersion')

# The answer of every URL already tested in this run, so a bundle that repeats a host is asked once.
$Script:WinGetManifestUrlDenied = @{}

function ConvertTo-WinGetManifestScalarType {
  <#
  .SYNOPSIS
    Apply WinGet's field-specific YAML scalar conversion rules.
  .PARAMETER Value
    Parsed YAML value to convert recursively.
  .PARAMETER FieldName
    Name of the field containing the current value.
  #>
  param ($Value, [string]$FieldName)

  if ($null -eq $Value) { return $null }
  if ($Value -is [System.Collections.IDictionary]) {
    $Result = [ordered]@{}
    foreach ($Key in $Value.Keys) {
      $Result[$Key] = ConvertTo-WinGetManifestScalarType -Value $Value[$Key] -FieldName ([string]$Key)
    }
    return $Result
  }
  if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
    return , @($Value | ForEach-Object { ConvertTo-WinGetManifestScalarType -Value $_ -FieldName $FieldName })
  }

  # WinGet parses most YAML scalars as strings. Only fields represented by
  # integer or Boolean model members are converted to typed values.
  if ($FieldName -cin $Script:WinGetIntegerFields) {
    $ParsedInteger = 0L
    if ([long]::TryParse([string]$Value, [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref]$ParsedInteger)) {
      return $ParsedInteger
    }
    # WinGet's YAML integer reader accepts hexadecimal HRESULTs through stoll
    # with base 0: https://github.com/microsoft/winget-cli/blob/master/src/AppInstallerSharedLib/Yaml.cpp
    # Restrict conversion to a complete literal and retain invalid input for schema diagnostics.
    if ([string]$Value -match '^\s*(?<Sign>[+-]?)0x(?<Digits>[0-9a-f]+)\s*$' -and
      [long]::TryParse($Matches.Digits, [Globalization.NumberStyles]::AllowHexSpecifier, [Globalization.CultureInfo]::InvariantCulture, [ref]$ParsedInteger) -and $ParsedInteger -ge 0) {
      return $Matches.Sign -ceq '-' ? - $ParsedInteger : $ParsedInteger
    }
    return $Value
  }
  if ($FieldName -cin $Script:WinGetBooleanFields) {
    $ParsedBoolean = $false
    if ([bool]::TryParse([string]$Value, [ref]$ParsedBoolean)) { return $ParsedBoolean }
    return $Value
  }
  if ($Value -is [IFormattable]) { return $Value.ToString($null, [Globalization.CultureInfo]::InvariantCulture) }
  return [string]$Value
}

function ConvertFrom-WinGetManifestDocumentContent {
  <#
  .SYNOPSIS
    Parse one physical manifest document and preserve header evidence.
  .PARAMETER Content
    Raw YAML content.
  .PARAMETER FileName
    Logical or physical file name used in diagnostics.
  .PARAMETER Path
    Optional resolved physical path.
  .PARAMETER AllowInvalid
    Return parse diagnostics rather than throwing a YAML parse failure.
  #>
  [OutputType([pscustomobject])]
  param (
    [Parameter(Mandatory)][AllowEmptyString()][string]$Content,
    [Parameter(Mandatory)][string]$FileName,
    [string]$Path,
    [switch]$AllowInvalid
  )

  $Data = $null
  $Diagnostics = [System.Collections.Generic.List[object]]::new()
  try {
    $Data = ConvertFrom-Yaml -Yaml $Content -Ordered
    if ($Data -isnot [System.Collections.IDictionary]) {
      throw 'The YAML document root must be a mapping'
    }
  } catch {
    $YamlException = $_.Exception
    while ($YamlException.InnerException) { $YamlException = $YamlException.InnerException }
    $Line = if ($YamlException.PSObject.Properties['Start']) { [int]$YamlException.Start.Line } else { $null }
    $Column = if ($YamlException.PSObject.Properties['Start']) { [int]$YamlException.Start.Column } else { $null }
    $Id = if ($YamlException.Message -match '^Duplicate key\s+(?<Key>.+)$') { 'FieldDuplicate' } else { 'YamlParseError' }
    $Diagnostics.Add([pscustomobject]@{
        Id = $Id; Message = $YamlException.Message
        Field = ($Id -ceq 'FieldDuplicate' ? $Matches.Key : $null)
        File = $FileName; Line = $Line; Column = $Column
      })
    if (-not $AllowInvalid) { throw "Failed to parse WinGet manifest '${FileName}': $($YamlException.Message)" }
  }

  $HeaderLine = $null
  $HeaderValue = $null
  $LineNumber = 0
  foreach ($LineText in $Content -split '\r?\n') {
    $LineNumber++
    if ($LineText -match '^\s*#\s*yaml-language-server\s*:\s*\$schema\s*=\s*(?<Url>\S+)\s*$') {
      $HeaderLine = $LineNumber
      $HeaderValue = $Matches.Url
      break
    }
  }

  $TypedData = if ($null -ne $Data) { ConvertTo-WinGetManifestScalarType -Value $Data } else { $null }
  return [pscustomobject]@{
    PSTypeName   = 'Dumplings.WinGet.ManifestDocument'
    Path         = $Path
    FileName     = $FileName
    RawContent   = $Content
    Data         = $Data
    TypedData    = $TypedData
    ManifestType = if ($null -ne $TypedData) { ([string]$TypedData['ManifestType']).ToLowerInvariant() } else { $null }
    SchemaHeader = $HeaderValue
    HeaderLine   = $HeaderLine
    Diagnostics  = $Diagnostics.ToArray()
  }
}

function Get-WinGetManifestDocumentSet {
  <#
  .SYNOPSIS
    Read all physical YAML documents from a file or one manifest directory.
  .PARAMETER Path
    Manifest file or leaf manifest directory.
  .PARAMETER AllowInvalid
    Retain YAML parse failures for validation instead of throwing immediately.
  #>
  [OutputType([pscustomobject])]
  param (
    [Parameter(Position = 0, Mandatory)][string]$Path,
    [switch]$AllowInvalid
  )

  $ResolvedPath = Resolve-Path -LiteralPath $Path -ErrorAction Stop
  if (Test-Path -LiteralPath $ResolvedPath -PathType Leaf) {
    $Content = Get-Content -LiteralPath $ResolvedPath -Raw
    $Documents = @(ConvertFrom-WinGetManifestDocumentContent -Content $Content -FileName ([IO.Path]::GetFileName($ResolvedPath)) -Path $ResolvedPath.Path -AllowInvalid:$AllowInvalid)
  } else {
    $Children = @(Get-ChildItem -LiteralPath $ResolvedPath -Force | Sort-Object Name)
    $Subdirectory = $Children | Where-Object PSIsContainer | Select-Object -First 1
    if ($Subdirectory) { throw "Subdirectory not supported in manifest path: $($Subdirectory.FullName)" }
    $Files = @($Children | Where-Object { -not $_.PSIsContainer -and $_.Extension -in @('.yaml', '.yml') })
    if ($Files.Count -eq 0) { throw "No manifest file found in ${ResolvedPath}" }
    $Documents = @($Files | ForEach-Object {
        ConvertFrom-WinGetManifestDocumentContent -Content (Get-Content -LiteralPath $_.FullName -Raw) -FileName $_.Name -Path $_.FullName -AllowInvalid:$AllowInvalid
      })
  }

  return [pscustomobject]@{
    PSTypeName = 'Dumplings.WinGet.ManifestDocumentSet'
    Documents  = $Documents
    SourcePath = $ResolvedPath.Path
  }
}

function Assert-WinGetManifestDocumentSet {
  <#
  .SYNOPSIS
    Reject physical document layouts that cannot form one WinGet manifest.
  .PARAMETER DocumentSet
    Parsed document set.
  #>
  param ([Parameter(Mandatory)]$DocumentSet)

  $Documents = @($DocumentSet.Documents)
  if ($Documents.Count -eq 0) { throw 'The manifest document set is empty' }
  $ParseFailure = $Documents | Where-Object { @($_.Diagnostics).Count -gt 0 -or $null -eq $_.TypedData } | Select-Object -First 1
  if ($ParseFailure) { throw "The manifest document '$($ParseFailure.FileName)' could not be parsed" }

  $Types = @($Documents | ForEach-Object { $_.ManifestType })
  if ($Documents.Count -eq 1 -and $Types[0] -ceq 'singleton') { return }
  if ($Documents.Count -eq 1 -and $Types[0] -ceq 'preview') { return }
  if ($Types | Where-Object { $_ -notin @('version', 'installer', 'defaultlocale', 'locale') }) {
    throw "Unsupported manifest type in document set: $((@($Types | Where-Object { $_ -notin @('version', 'installer', 'defaultlocale', 'locale') }) -join ', '))"
  }
  foreach ($RequiredType in @('version', 'installer', 'defaultlocale')) {
    $Count = @($Documents | Where-Object ManifestType -EQ $RequiredType).Count
    if ($Count -ne 1) { throw "The manifest document set must contain exactly one '${RequiredType}' document; found ${Count}" }
  }

  $Identity = $Documents[0].TypedData
  foreach ($Document in $Documents | Select-Object -Skip 1) {
    foreach ($Field in @('PackageIdentifier', 'PackageVersion', 'ManifestVersion')) {
      if ([string]$Document.TypedData[$Field] -cne [string]$Identity[$Field]) {
        throw "The manifest document '$($Document.FileName)' has an inconsistent ${Field}"
      }
    }
  }

  $VersionDocument = $Documents | Where-Object ManifestType -EQ version | Select-Object -First 1
  $DefaultLocaleDocument = $Documents | Where-Object ManifestType -EQ defaultlocale | Select-Object -First 1
  if ([string]$VersionDocument.TypedData['DefaultLocale'] -cne [string]$DefaultLocaleDocument.TypedData['PackageLocale']) {
    throw 'The version manifest DefaultLocale does not match the default locale manifest PackageLocale'
  }
  $LocaleNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach ($Document in $Documents | Where-Object { $_.ManifestType -in @('defaultlocale', 'locale') }) {
    if (-not $LocaleNames.Add([string]$Document.TypedData['PackageLocale'])) {
      throw "Duplicate locale manifest: $($Document.TypedData['PackageLocale'])"
    }
  }
}

function ConvertTo-WinGetManifestModelFromDocumentSet {
  <#
  .SYNOPSIS
    Populate the logical manifest model from parsed physical documents.
  .PARAMETER DocumentSet
    Parsed and structurally valid document set.
  #>
  [OutputType([pscustomobject])]
  param ([Parameter(Mandatory)]$DocumentSet)

  Assert-WinGetManifestDocumentSet -DocumentSet $DocumentSet
  $Documents = @($DocumentSet.Documents)
  if ($Documents.Count -eq 1 -and $Documents[0].ManifestType -ceq 'singleton') {
    return ConvertFrom-WinGetMergedManifest -Manifest $Documents[0].TypedData -SourceFormat Singleton
  }
  if ($Documents.Count -eq 1 -and $Documents[0].ManifestType -ceq 'preview') {
    throw 'Preview manifests cannot be represented by the authored v1 logical model'
  }

  $Version = ($Documents | Where-Object ManifestType -EQ version | Select-Object -First 1).TypedData
  $Installer = ($Documents | Where-Object ManifestType -EQ installer | Select-Object -First 1).TypedData
  $DefaultLocale = ($Documents | Where-Object ManifestType -EQ defaultlocale | Select-Object -First 1).TypedData
  $ManifestVersion = [string]$Version['ManifestVersion']
  $InstallerKeys = Get-WinGetInstallerPropertyCatalog -ManifestVersion $ManifestVersion

  $Defaults = [ordered]@{}
  foreach ($Key in $InstallerKeys) {
    if ($Installer.Contains($Key)) { $Defaults[$Key] = Copy-Object -Value $Installer[$Key] }
  }
  $EffectiveInstallers = @(Get-WinGetAuthoredEffectiveInstallers -InstallerDefaults $Defaults -Installers ([System.Collections.IDictionary[]]@($Installer['Installers'])) -ManifestVersion $ManifestVersion)

  $DefaultLocalization = [ordered]@{}
  foreach ($Key in $DefaultLocale.Keys) {
    if ($Key -cnotin $Script:WinGetDocumentIdentityFields -and $Key -cne 'Moniker') {
      $DefaultLocalization[$Key] = Copy-Object -Value $DefaultLocale[$Key]
    }
  }
  $Localizations = [System.Collections.Generic.List[object]]::new()
  foreach ($Document in $Documents | Where-Object ManifestType -EQ locale) {
    $Localization = [ordered]@{}
    foreach ($Key in $Document.TypedData.Keys) {
      if ($Key -cnotin $Script:WinGetDocumentIdentityFields) {
        $Localization[$Key] = Copy-Object -Value $Document.TypedData[$Key]
      }
    }
    $Localizations.Add($Localization)
  }

  return New-WinGetManifestModel -PackageIdentifier ([string]$Version['PackageIdentifier']) -PackageVersion ([string]$Version['PackageVersion']) -Channel ([string]$Installer['Channel']) -Moniker ([string]$DefaultLocale['Moniker']) -ManifestVersion $ManifestVersion -InstallerDefaults $Defaults -Installers ([System.Collections.IDictionary[]]$EffectiveInstallers) -DefaultLocalization $DefaultLocalization -Localizations ([System.Collections.IDictionary[]]$Localizations.ToArray()) -SourceFormat MultiFile
}

function Read-WinGetManifest {
  <#
  .SYNOPSIS
    Parse a manifest file or directory into the logical manifest model.
  .PARAMETER Path
    Singleton file or leaf multi-file manifest directory.
  #>
  [OutputType([pscustomobject])]
  param ([Parameter(Position = 0, ValueFromPipeline, Mandatory)][string]$Path)

  process {
    return ConvertTo-WinGetManifestModelFromDocumentSet -DocumentSet (Get-WinGetManifestDocumentSet -Path $Path)
  }
}

function ConvertFrom-WinGetManifestYaml {
  <#
  .SYNOPSIS
    Parse a Dumplings raw-content bundle into the logical manifest model.
  .PARAMETER Content
    Raw singleton content or a bundle with Version, Installer, and Locale data.
  #>
  [OutputType([pscustomobject])]
  param ([Parameter(Position = 0, ValueFromPipeline, Mandatory)]$Content)

  process {
    if ($Content -is [string]) {
      $Documents = @(ConvertFrom-WinGetManifestDocumentContent -Content $Content -FileName 'manifest.yaml')
    } elseif ($Content -is [System.Collections.IDictionary] -or $Content.PSObject.Properties['Version']) {
      $Documents = [System.Collections.Generic.List[object]]::new()
      if (-not [string]::IsNullOrWhiteSpace([string]$Content.Version)) {
        $Documents.Add((ConvertFrom-WinGetManifestDocumentContent -Content ([string]$Content.Version) -FileName 'version.yaml'))
      }
      if (-not [string]::IsNullOrWhiteSpace([string]$Content.Installer)) {
        $Documents.Add((ConvertFrom-WinGetManifestDocumentContent -Content ([string]$Content.Installer) -FileName 'installer.yaml'))
      }
      if ($Content.Locale) {
        foreach ($Entry in $Content.Locale.GetEnumerator()) {
          if ([string]::IsNullOrWhiteSpace([string]$Entry.Value)) { throw "The locale manifest '$($Entry.Key)' is empty" }
          $Documents.Add((ConvertFrom-WinGetManifestDocumentContent -Content ([string]$Entry.Value) -FileName "$($Entry.Key).yaml"))
        }
      }
      $Documents = $Documents.ToArray()
    } else {
      throw 'Unsupported WinGet manifest YAML input'
    }
    return ConvertTo-WinGetManifestModelFromDocumentSet -DocumentSet ([pscustomobject]@{ Documents = $Documents; SourcePath = $null })
  }
}

function Set-WinGetManifestTagOrder {
  <#
  .SYNOPSIS
    Sort the Tags field deterministically without changing other arrays.
  .PARAMETER Manifest
    Mutable manifest dictionary.
  #>
  param ([Parameter(Mandatory)][System.Collections.IDictionary]$Manifest)

  if ($Manifest.Contains('Tags') -and $null -ne $Manifest['Tags']) {
    $Manifest['Tags'] = @($Manifest['Tags'] | Sort-Object -Culture $Script:WinGetManifestCulture.Name -Unique)
  }
}

function Format-WinGetManifest {
  <#
  .SYNOPSIS
    Normalize legal field levels and key order without updating metadata.
  .DESCRIPTION
    The function deep-copies the input. It may move equivalent installer fields
    between root and installer levels, but it never infers or deletes authored
    metadata. Unknown properties and every array except Tags retain their order.
  .PARAMETER Manifest
    One individually authored WinGet manifest dictionary.
  #>
  [OutputType([System.Collections.IDictionary])]
  param ([Parameter(Position = 0, ValueFromPipeline, Mandatory)][System.Collections.IDictionary]$Manifest)

  process {
    if (-not $Manifest.Contains('ManifestType') -or [string]::IsNullOrWhiteSpace([string]$Manifest['ManifestType'])) {
      throw 'The manifest does not contain a ManifestType'
    }
    $Formatted = Copy-Object -Value $Manifest
    $ManifestType = ([string]$Formatted['ManifestType']).ToLowerInvariant()
    $ManifestVersion = [string]$Formatted['ManifestVersion']
    if ([string]::IsNullOrWhiteSpace($ManifestVersion)) { $ManifestVersion = $Script:WinGetAuthoringManifestVersion }

    if ($ManifestType -ceq 'installer') {
      if (-not $Formatted.Contains('Installers') -or @($Formatted['Installers']).Count -eq 0) {
        throw 'The installer manifest does not contain installer entries'
      }
      $InstallerKeys = Get-WinGetInstallerPropertyCatalog -ManifestVersion $ManifestVersion
      $Defaults = [ordered]@{}
      foreach ($Key in $InstallerKeys) {
        if ($Formatted.Contains($Key)) { $Defaults[$Key] = Copy-Object -Value $Formatted[$Key] }
      }
      # Formatting must preserve even semantically invalid authored fields so
      # validation can report them afterward. Apply only generic precedence
      # here; WinGet's conditional ProductCode/PFN/archive inheritance belongs
      # to logical model construction, not a non-destructive formatter.
      $Effective = @($Formatted['Installers'] | ForEach-Object {
          Merge-WinGetManifestDictionary -Base $Defaults -Override $_
        })
      $TemporaryModel = [pscustomobject]@{ ManifestVersion = $ManifestVersion; Installers = $Effective }
      $Compacted = Get-WinGetManifestCompactedInstallerData -Manifest $TemporaryModel
      foreach ($Key in $InstallerKeys) { if ($Formatted.Contains($Key)) { $Formatted.Remove($Key) } }
      foreach ($Key in $Compacted.Defaults.Keys) { $Formatted[$Key] = $Compacted.Defaults[$Key] }
      $Formatted['Installers'] = $Compacted.Installers
    }

    Set-WinGetManifestTagOrder -Manifest $Formatted
    $SchemaType = $ManifestType -ceq 'defaultlocale' ? 'defaultLocale' : $ManifestType
    $Schema = Get-WinGetManifestSchema -ManifestType $SchemaType -ManifestVersion $ManifestVersion
    return ConvertTo-SortedYamlObject -InputObject $Formatted -Schema $Schema -Culture $Script:WinGetManifestCulture
  }
}

function ConvertTo-WinGetManifestDocumentSet {
  <#
  .SYNOPSIS
    Split a logical model into ordered multi-file manifest dictionaries.
  .PARAMETER Manifest
    Logical WinGet manifest model.
  #>
  [OutputType([pscustomobject])]
  param ([Parameter(Position = 0, ValueFromPipeline, Mandatory)]$Manifest)

  process {
    # Cross-document cleanup requires the complete logical model. Run it here,
    # before compaction, so redundant locale and ARP fields cannot be promoted
    # back to the installer-manifest root.
    $Manifest = Optimize-WinGetManifest -Manifest $Manifest
    $Version = [ordered]@{
      PackageIdentifier = [string]$Manifest.PackageIdentifier
      PackageVersion    = [string]$Manifest.PackageVersion
      DefaultLocale     = [string]$Manifest.DefaultLocalization['PackageLocale']
    }
    $Version['ManifestType'] = 'version'
    $Version['ManifestVersion'] = [string]$Manifest.ManifestVersion

    $Compacted = Get-WinGetManifestCompactedInstallerData -Manifest $Manifest
    $Installer = [ordered]@{
      PackageIdentifier = [string]$Manifest.PackageIdentifier
      PackageVersion    = [string]$Manifest.PackageVersion
    }
    foreach ($Key in $Compacted.Defaults.Keys) { $Installer[$Key] = $Compacted.Defaults[$Key] }
    if (-not [string]::IsNullOrEmpty([string]$Manifest.Channel)) { $Installer['Channel'] = [string]$Manifest.Channel }
    $Installer['Installers'] = $Compacted.Installers
    $Installer['ManifestType'] = 'installer'
    $Installer['ManifestVersion'] = [string]$Manifest.ManifestVersion

    $DefaultLocale = [ordered]@{
      PackageIdentifier = [string]$Manifest.PackageIdentifier
      PackageVersion    = [string]$Manifest.PackageVersion
    }
    foreach ($Key in $Manifest.DefaultLocalization.Keys) { $DefaultLocale[$Key] = Copy-Object -Value $Manifest.DefaultLocalization[$Key] }
    if (-not [string]::IsNullOrEmpty([string]$Manifest.Moniker)) { $DefaultLocale['Moniker'] = [string]$Manifest.Moniker }
    $DefaultLocale['ManifestType'] = 'defaultLocale'
    $DefaultLocale['ManifestVersion'] = [string]$Manifest.ManifestVersion

    $Locales = [System.Collections.Generic.List[object]]::new()
    foreach ($Localization in @($Manifest.Localizations)) {
      $Locale = [ordered]@{
        PackageIdentifier = [string]$Manifest.PackageIdentifier
        PackageVersion    = [string]$Manifest.PackageVersion
      }
      foreach ($Key in $Localization.Keys) { $Locale[$Key] = Copy-Object -Value $Localization[$Key] }
      $Locale['ManifestType'] = 'locale'
      $Locale['ManifestVersion'] = [string]$Manifest.ManifestVersion
      $Locales.Add((Format-WinGetManifest -Manifest $Locale))
    }

    return [pscustomobject]@{
      PSTypeName    = 'Dumplings.WinGet.ManifestOutputDocumentSet'
      Version       = Format-WinGetManifest -Manifest $Version
      Installer     = Format-WinGetManifest -Manifest $Installer
      DefaultLocale = Format-WinGetManifest -Manifest $DefaultLocale
      Locales       = $Locales.ToArray()
    }
  }
}

function ConvertTo-WinGetManifestDocumentYaml {
  <#
  .SYNOPSIS
    Serialize one ordered document with fixed Dumplings headers.
  .PARAMETER Manifest
    Ordered physical manifest dictionary.
  #>
  [OutputType([string])]
  param ([Parameter(Mandatory)][System.Collections.IDictionary]$Manifest)

  $Type = ([string]$Manifest['ManifestType']).ToLowerInvariant()
  $SchemaType = $Type -ceq 'defaultlocale' ? 'defaultLocale' : $Type
  $SchemaUrl = Get-WinGetManifestSchemaUrl -ManifestType $SchemaType -ManifestVersion ([string]$Manifest['ManifestVersion'])
  return @"
$Script:WinGetManifestHeader
# yaml-language-server: `$schema=${SchemaUrl}

$((ConvertTo-Yaml -Data $Manifest -Options DisableAliases).TrimEnd())

"@
}

function ConvertTo-WinGetManifestYaml {
  <#
  .SYNOPSIS
    Serialize a logical model to the Dumplings raw multi-file content bundle.
  .PARAMETER Manifest
    Logical WinGet manifest model.
  #>
  [OutputType([System.Collections.IDictionary])]
  param ([Parameter(Position = 0, ValueFromPipeline, Mandatory)]$Manifest)

  process {
    $Documents = ConvertTo-WinGetManifestDocumentSet -Manifest $Manifest
    $LocaleContent = [ordered]@{}
    $LocaleContent[[string]$Documents.DefaultLocale['PackageLocale']] = ConvertTo-WinGetManifestDocumentYaml -Manifest $Documents.DefaultLocale
    foreach ($Locale in $Documents.Locales) {
      $LocaleContent[[string]$Locale['PackageLocale']] = ConvertTo-WinGetManifestDocumentYaml -Manifest $Locale
    }
    return [ordered]@{
      Version   = ConvertTo-WinGetManifestDocumentYaml -Manifest $Documents.Version
      Installer = ConvertTo-WinGetManifestDocumentYaml -Manifest $Documents.Installer
      Locale    = $LocaleContent
    }
  }
}

function Get-WinGetManifestNoteReference {
  <#
  .SYNOPSIS
    Resolve the reference content that occupies the same document slot as the content
  .DESCRIPTION
    A reference bundle states the same slots as the bundle it is compared with, but a slot such as an
    absent installer manifest may be missing from either side. A missing or differently shaped
    reference yields no reference, which leaves that document's content unchanged.
  .PARAMETER Reference
    Reference document or reference bundle.
  .PARAMETER Key
    Document slot to resolve.
  .OUTPUTS
    The reference content of the slot, or $null when the reference does not state it.
  #>
  param (
    [Parameter(Mandatory)][AllowNull()][object]$Reference,
    [Parameter(Mandatory)][AllowEmptyString()][string]$Key
  )

  if ($Reference -is [System.Collections.IDictionary] -and $Reference.Contains($Key)) { return $Reference[$Key] }
  return $null
}

function Find-WinGetManifestFieldLine {
  <#
  .SYNOPSIS
    Locate a top-level field line in manifest text
  .DESCRIPTION
    A top-level field line starts in column zero with a field name and a colon, so a comment line or
    indented content never matches. One scan serves both the comment blocks that need the field they
    precede and the callers that need the line of a known field.
  .PARAMETER Lines
    Document lines to search.
  .PARAMETER Field
    Field name to require. When omitted, the first top-level field line is returned.
  .PARAMETER Start
    Zero-based index of the first line to inspect.
  .OUTPUTS
    An object with the zero-based Index and the Name of the field line, or $null when no line matches.
  #>
  [OutputType([pscustomobject])]
  param (
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.IList]$Lines,
    [string]$Field,
    [int]$Start = 0
  )

  for ($Index = [Math]::Max($Start, 0); $Index -lt $Lines.Count; $Index++) {
    if ([string]$Lines[$Index] -notmatch ($Field ? ('^' + [regex]::Escape($Field) + ':') : '^(?<Key>[A-Za-z][A-Za-z0-9]*):')) { continue }
    return [pscustomobject]@{
      PSTypeName = 'Dumplings.WinGet.ManifestFieldLine'
      Index      = $Index
      Name       = $Field ? $Field : $Matches['Key']
    }
  }
}

function Copy-WinGetManifestNote {
  <#
  .SYNOPSIS
    Carry the comments of a reference manifest into the manifest that replaces it
  .DESCRIPTION
    A manifest document can carry comment lines that explain a field the package deliberately does
    not state, such as the reason a ReleaseNotesUrl is missing. Comments are not data, so a document
    generated from the manifest model cannot reproduce them, and replacing the published document
    without them deletes the explanation.
    Every comment block of the reference is re-inserted in front of the field it precedes. A block
    whose field the content no longer states is placed in front of ManifestType, which ends every
    document. A block the content already states is left alone, so the generated header is not
    duplicated.
    Both parameters accept one document or the raw multi-file bundle that Read-WinGetLocalManifests
    and ConvertTo-WinGetManifestYaml produce. A bundle recurses into each document slot, so nested
    document sets such as the locale documents keep the shape and order the bundle gave them.
  .PARAMETER Reference
    Raw content of the document being replaced, or a raw bundle of such documents.
  .PARAMETER Content
    Raw content of the document that replaces it, or a raw bundle of such documents.
  .OUTPUTS
    Raw content of the same shape as the content.
  #>
  [OutputType([string], [System.Collections.IDictionary])]
  param (
    [Parameter(Mandatory, Position = 0)][AllowNull()]$Reference,
    [Parameter(Mandatory, Position = 1)][AllowNull()]$Content
  )

  # A bundle slot may be absent, such as the installer manifest of a package that pulls its payload.
  if ($null -eq $Content) { return $null }

  if ($Content -is [string]) {
    $ReferenceText = [string]$Reference
    if ([string]::IsNullOrWhiteSpace($ReferenceText) -or [string]::IsNullOrWhiteSpace($Content)) { return $Content }

    $ReferenceLines = [string[]]($ReferenceText -split '\r?\n')
    $Blocks = [System.Collections.Generic.List[object]]::new()
    for ($Index = 0; $Index -lt $ReferenceLines.Count; $Index++) {
      if ($ReferenceLines[$Index] -notmatch '^#') { continue }
      # A run of consecutive comment lines is one block, and it belongs to the field that follows it.
      $BlockLines = [System.Collections.Generic.List[string]]::new()
      $BlockStart = $Index
      while ($Index -lt $ReferenceLines.Count -and $ReferenceLines[$Index] -match '^#') {
        $BlockLines.Add($ReferenceLines[$Index])
        $Index++
      }
      $AnchorLine = Find-WinGetManifestFieldLine -Lines $ReferenceLines -Start $Index
      $Blocks.Add([pscustomobject]@{
          Text            = $BlockLines -join "`n"
          Lines           = $BlockLines.ToArray()
          Anchor          = $AnchorLine ? $AnchorLine.Name : $null
          PrecededByBlank = $BlockStart -gt 0 -and [string]::IsNullOrWhiteSpace($ReferenceLines[$BlockStart - 1])
          FollowedByBlank = $Index -lt $ReferenceLines.Count -and [string]::IsNullOrWhiteSpace($ReferenceLines[$Index])
        })
    }

    # The comparison below ignores line endings, because a published document is read with the endings
    # it was stored with while a generated document states its own.
    $ContentNormalized = $Content -replace "`r`n", "`n"
    $Lines = [System.Collections.Generic.List[string]]::new([string[]]($Content -split '\r?\n'))
    foreach ($Block in $Blocks) {
      # The content may state the block itself, which is how the generated header needs no insertion.
      if ($ContentNormalized.Contains($Block.Text)) { continue }
      # A block that names the fields it explains is a comment about them rather than about the line
      # after it, so those names decide whether the document already carries the explanation. A field
      # whose URL fails validation is written as a comment, and the reference block would then explain
      # a value the document no longer states.
      $NotedFields = [System.Collections.Generic.List[string]]::new()
      foreach ($BlockLine in $Block.Lines) {
        $NotedMatch = [regex]::Match($BlockLine, '^#[ \t]*(?<Field>[A-Za-z][A-Za-z0-9]*):')
        if ($NotedMatch.Success) { $NotedFields.Add($NotedMatch.Groups['Field'].Value) }
      }
      if ($NotedFields.Count -eq 0 -and $Block.Anchor) { $NotedFields.Add($Block.Anchor) }
      $ContentStatesNotes = $NotedFields.Count -gt 0
      foreach ($NotedField in $NotedFields) {
        if ($ContentNormalized -notmatch "(?m)^#[ \t]*$([regex]::Escape($NotedField)):") { $ContentStatesNotes = $false }
      }
      if ($ContentStatesNotes) { continue }

      $AnchorLine = $Block.Anchor ? (Find-WinGetManifestFieldLine -Lines $Lines -Field $Block.Anchor) : $null
      if (-not $AnchorLine) { $AnchorLine = Find-WinGetManifestFieldLine -Lines $Lines -Field 'ManifestType' }
      $At = $AnchorLine ? $AnchorLine.Index : $Lines.Count

      # The block keeps the spacing the reference gave it: the content states a blank line before the
      # field while the reference places the block directly against the line it follows.
      if (-not $Block.PrecededByBlank -and $At -gt 0 -and [string]::IsNullOrWhiteSpace($Lines[$At - 1])) {
        $Lines.RemoveAt($At - 1)
        $At--
      }
      foreach ($Line in $Block.Lines) {
        $Lines.Insert($At, $Line)
        $At++
      }
      if ($Block.FollowedByBlank) { $Lines.Insert($At, '') }
    }
    return ($Lines -join ($Content.Contains("`r`n") ? "`r`n" : "`n"))
  }

  if ($Content -isnot [System.Collections.IDictionary]) {
    throw 'The manifest content is neither a document nor a bundle'
  }
  $Result = [ordered]@{}
  foreach ($Key in $Content.Keys) {
    $Value = $Content[$Key]
    $DocumentReference = Get-WinGetManifestNoteReference -Reference $Reference -Key $Key
    if ($Value -isnot [System.Collections.IDictionary]) {
      $Result[$Key] = Copy-WinGetManifestNote -Reference $DocumentReference -Content $Value
      continue
    }
    # A nested document set, such as the locale documents keyed by locale name.
    $Documents = [ordered]@{}
    foreach ($Name in $Value.Keys) {
      $Documents[$Name] = Copy-WinGetManifestNote -Reference (Get-WinGetManifestNoteReference -Reference $DocumentReference -Key $Name) -Content $Value[$Name]
    }
    $Result[$Key] = $Documents
  }
  return $Result
}
function Test-WinGetManifestUrlDenied {
  <#
  .SYNOPSIS
    Test whether a URL answers automated requests with a refusal
  .DESCRIPTION
    A publisher that hosts its help centre on a platform which blocks automated clients answers the
    scanner winget-pkgs runs its URL validation with, so a link into that help centre fails validation
    while the page is fine for a person. Only a help-centre path is considered: the publisher's own
    pages answer automated clients, and a field whose URL validates must keep its value.
  .PARAMETER Uri
    The URL to test
  .PARAMETER TimeoutSeconds
    Operation timeout of the test request
  .OUTPUTS
    System.Boolean. True when the help centre refuses the request or the request cannot complete.
  #>
  [OutputType([bool])]
  param (
    [Parameter(Position = 0, Mandatory, HelpMessage = 'The URL to test')]
    [AllowEmptyString()]
    [string]$Uri,
    [ValidateRange(1, 600)][int]$TimeoutSeconds = 15
  )

  if ([string]::IsNullOrWhiteSpace($Uri)) { return $false }
  if ($Script:WinGetManifestUrlDenied.ContainsKey($Uri)) { return $Script:WinGetManifestUrlDenied[$Uri] }

  $Denied = $false
  $ParsedUri = $null
  if ([uri]::TryCreate($Uri, [UriKind]::Absolute, [ref]$ParsedUri) -and $ParsedUri.AbsolutePath -match '^/hc/') {
    try {
      $null = Invoke-WebRequest -Uri $Uri -UserAgent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' -OperationTimeoutSeconds $TimeoutSeconds -MaximumRedirection 5 -ErrorAction Stop
    } catch {
      $Status = 0
      $Response = $_.Exception.PSObject.Properties['Response'] ? $_.Exception.Response : $null
      if ($Response -and $Response.PSObject.Properties['StatusCode'] -and $null -ne $Response.StatusCode) {
        $Status = [int]$Response.StatusCode
      }
      # A help centre reports a refusal as 401 or 403, and a request that cannot complete is equally
      # unverifiable, while any other status is a real answer the validator reports for itself.
      $Denied = $Status -in @(0, 401, 403)
    }
  }

  $Script:WinGetManifestUrlDenied[$Uri] = $Denied
  return $Denied
}

function Set-WinGetManifestUrlComment {
  <#
  .SYNOPSIS
    Keep a link the publisher's help centre serves as a comment
  .DESCRIPTION
    A locale document states the pages a person follows, and one of them can sit on a help centre
    that refuses automated requests, which fails winget-pkgs URL validation. Dropping the field loses
    the only statement of where the notes or the documentation live, so the field is written as a
    comment with the reason instead: the manifest keeps the link for a reader and states no URL that
    validation rejects.
    The installer document is never touched, because its URLs are the package itself.
  .PARAMETER Content
    Raw content of a document, or the raw multi-file bundle that ConvertTo-WinGetManifestYaml produces
  .PARAMETER TimeoutSeconds
    Operation timeout of each test request
  .OUTPUTS
    Raw content of the same shape as the content.
  #>
  [OutputType([string], [System.Collections.IDictionary])]
  param (
    [Parameter(Mandatory, Position = 0)][AllowNull()]$Content,
    [ValidateRange(1, 600)][int]$TimeoutSeconds = 15
  )

  if ($null -eq $Content) { return $Content }
  if ($Content -is [string]) {
    return (Set-WinGetManifestDocumentUrlComment -Content $Content -TimeoutSeconds $TimeoutSeconds)
  }
  if ($Content -isnot [System.Collections.IDictionary]) {
    throw 'The manifest content is neither a document nor a bundle'
  }

  $Result = [ordered]@{}
  # A loop statement rather than a pipeline, because 'continue' inside a pipeline scriptblock leaves the
  # calling scope instead of moving to the next key.
  foreach ($Key in $Content.Keys) {
    $Value = $Content[$Key]
    if ($Key -ceq 'Locale' -and $Value -is [System.Collections.IDictionary]) {
      $Locales = [ordered]@{}
      foreach ($Name in $Value.Keys) {
        $Locales[$Name] = Set-WinGetManifestDocumentUrlComment -Content ([string]$Value[$Name]) -TimeoutSeconds $TimeoutSeconds
      }
      $Result[$Key] = $Locales
      continue
    }
    $Result[$Key] = $Value
  }
  return $Result
}

function Set-WinGetManifestDocumentUrlComment {
  <#
  .SYNOPSIS
    Write the help-centre links of one locale document as comments
  .PARAMETER Content
    Raw content of one documented manifest
  .PARAMETER TimeoutSeconds
    Operation timeout of each test request
  #>
  [OutputType([string])]
  param (
    [Parameter(Mandatory)][AllowEmptyString()][string]$Content,
    [ValidateRange(1, 600)][int]$TimeoutSeconds = 15
  )

  if ([string]::IsNullOrWhiteSpace($Content)) { return $Content }
  # Only a locale document states the links a reader follows.
  if ($Content -notmatch '(?m)^ManifestType:\s*(?:locale|defaultLocale)\s*$') { return $Content }

  $Lines = [System.Collections.Generic.List[string]]::new([string[]]($Content -split '\r?\n'))
  # The lines are rewritten back to front so an insertion never moves the index of a line that is
  # still to be read.
  for ($Index = $Lines.Count - 1; $Index -ge 0; $Index--) {
    $FieldMatch = [regex]::Match($Lines[$Index], '^(?<Field>[A-Za-z][A-Za-z0-9]*):(?:\s*(?<Value>\S.*))?$')
    if (-not $FieldMatch.Success) { continue }
    $Field = $FieldMatch.Groups['Field'].Value

    if ($Field -ceq 'Documentations') {
      # A document set is written one entry per line below the field, so the block runs until the
      # next line that starts a field of its own.
      $BlockEnd = $Index
      for ($Next = $Index + 1; $Next -lt $Lines.Count; $Next++) {
        if ($Lines[$Next] -match '^-' -or $Lines[$Next] -match '^\s') {
          $BlockEnd = $Next
          continue
        }
        break
      }
      $Block = @($Lines[$Index..$BlockEnd])
      $BlockedUrl = @(
        $Block | ForEach-Object -Process {
          $UrlMatch = [regex]::Match($_, '^\s*-?\s*DocumentUrl:\s*(?<Value>\S.*)$')
          if ($UrlMatch.Success -and (Test-WinGetManifestUrlDenied -Uri $UrlMatch.Groups['Value'].Value.Trim() -TimeoutSeconds $TimeoutSeconds)) { $UrlMatch.Groups['Value'].Value.Trim() }
        }
      )
      if ($BlockedUrl.Count -gt 0) {
        $Lines.RemoveRange($Index, $Block.Count)
        $Insert = [System.Collections.Generic.List[string]]::new()
        $Insert.Add(("# {0} does not answer automated requests, so this block is commented out." -f ([uri]$BlockedUrl[0]).Host))
        $Block | ForEach-Object -Process { $Insert.Add(("# " + $_).TrimEnd()) }
        $Lines.InsertRange($Index, $Insert)
      }
      continue
    }

    if (
      # The fields whose value is a page a reader follows. A help centre that refuses automated requests
      # makes one of them fail winget-pkgs URL validation, so the value is written as a comment instead.
      # An installer URL is the package itself and is never considered.
      @('PackageUrl', 'PublisherUrl', 'PublisherSupportUrl', 'PrivacyUrl', 'LicenseUrl', 'CopyrightUrl', 'ReleaseNotesUrl', 'PurchaseUrl') -cnotcontains $Field) { continue }
    $Value = $FieldMatch.Groups['Value'].Success ? $FieldMatch.Groups['Value'].Value.Trim() : ''
    if (-not (Test-WinGetManifestUrlDenied -Uri $Value -TimeoutSeconds $TimeoutSeconds)) { continue }
    $Note = "# $(([uri]$Value).Host) does not answer automated requests, so this URL is commented out."
    $Lines[$Index] = "# $Field`: $Value"
    $Lines.Insert($Index, $Note)
  }
  return ($Lines -join ($Content.Contains("`r`n") ? "`r`n" : "`n"))
}
Export-ModuleMember -Function ConvertTo-WinGetManifestScalarType, ConvertFrom-WinGetManifestDocumentContent, Get-WinGetManifestDocumentSet, Assert-WinGetManifestDocumentSet, ConvertTo-WinGetManifestModelFromDocumentSet, Read-WinGetManifest, ConvertFrom-WinGetManifestYaml, Format-WinGetManifest, ConvertTo-WinGetManifestDocumentSet, ConvertTo-WinGetManifestYaml, Copy-WinGetManifestNote, Test-WinGetManifestUrlDenied, Set-WinGetManifestUrlComment
