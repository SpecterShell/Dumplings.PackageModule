. (Join-Path $PSScriptRoot '..\Support\TestBootstrap.ps1')
. (Join-Path $PSScriptRoot '..\Support\WinGetManifestTestSetup.ps1')

Describe 'Copy-WinGetManifestNote' -Tag Unit {
  BeforeAll {
    $Script:Header = @(
      '# Created with YamlCreate.ps1 Dumplings Mod'
      '# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.1.28.0.schema.json'
    )
    $Script:Identity = @(
      'PackageIdentifier: Example.Package'
      'PackageVersion: 2.0.0'
      'PackageLocale: en-US'
      'Publisher: Example'
      'PackageName: Example'
      'License: MIT'
      'ShortDescription: Example package.'
    )
    $Script:Tail = @('ManifestType: defaultLocale', 'ManifestVersion: 1.28.0')

    function Get-DocumentLineIndex {
      param ([string]$Content, [string]$Line)
      return [array]::IndexOf($Content.Split("`n"), $Line)
    }
  }

  It 're-inserts a comment block in front of the field it precedes' {
    $Reference = @($Header + '' + '# The publisher name is the upstream display name.' + 'Publisher: Example' + $Identity + $Tail) -join "`n"
    $Content = @($Header + '' + $Identity + $Tail) -join "`n"

    $Result = Copy-WinGetManifestNote -Reference $Reference -Content $Content
    $Note = Get-DocumentLineIndex $Result '# The publisher name is the upstream display name.'

    $Note | Should -BeGreaterThan -1
    $Result.Split("`n")[$Note + 1] | Should -BeExactly 'Publisher: Example'
    [regex]::Matches($Result, [regex]::Escape('# The publisher name is the upstream display name.')).Count | Should -Be 1
  }

  It 'places the block of a field the content no longer states in front of ManifestType' {
    $Reference = @($Header + '' + $Identity + '# Upstream publishes no release notes feed.' + 'ReleaseNotesUrl: https://example.test/notes' + $Tail) -join "`n"
    $Content = @($Header + '' + $Identity + $Tail) -join "`n"

    $Result = Copy-WinGetManifestNote -Reference $Reference -Content $Content
    $Note = Get-DocumentLineIndex $Result '# Upstream publishes no release notes feed.'

    $Note | Should -BeGreaterThan -1
    $Result.Split("`n")[$Note + 1] | Should -BeExactly 'ManifestType: defaultLocale'
    $Result | Should -Not -Match 'ReleaseNotesUrl'
  }

  It 'leaves the content unchanged when it already states every block' {
    $Content = @($Header + '' + '# The publisher name is the upstream display name.' + 'Publisher: Example' + $Identity + $Tail) -join "`n"
    $Reference = $Content -replace 'PackageVersion: 2.0.0', 'PackageVersion: 1.0.0'

    Copy-WinGetManifestNote -Reference $Reference -Content $Content | Should -BeExactly $Content
  }

  It 'does not duplicate the generated header' {
    $Reference = @($Header + '' + $Identity + $Tail) -join "`n"
    $Content = @($Header + '' + $Identity + $Tail) -join "`n"

    $Result = Copy-WinGetManifestNote -Reference $Reference -Content $Content

    [regex]::Matches($Result, [regex]::Escape('# Created with YamlCreate.ps1 Dumplings Mod')).Count | Should -Be 1
    [regex]::Matches($Result, [regex]::Escape('# yaml-language-server')).Count | Should -Be 1
  }

  It 'keeps the block against the line it follows when the reference gave it no blank line' {
    $Reference = @(
      'PackageIdentifier: Example.Package'
      'Publisher: Example'
      '# The installer locale is authored upstream.'
      'InstallerLocale: en-US'
      'ManifestType: defaultLocale'
      'ManifestVersion: 1.28.0'
    ) -join "`n"
    $Content = @(
      'PackageIdentifier: Example.Package'
      'Publisher: Example'
      ''
      'InstallerLocale: en-US'
      'ManifestType: defaultLocale'
      'ManifestVersion: 1.28.0'
    ) -join "`n"

    $Result = Copy-WinGetManifestNote -Reference $Reference -Content $Content

    $Result | Should -BeExactly (@(
        'PackageIdentifier: Example.Package'
        'Publisher: Example'
        '# The installer locale is authored upstream.'
        'InstallerLocale: en-US'
        'ManifestType: defaultLocale'
        'ManifestVersion: 1.28.0'
      ) -join "`n")
  }

  It 'treats a block the content states with other line endings as already stated' {
    $Reference = @($Header + '' + $Identity + $Tail) -join "`n"
    $Content = @($Header + '' + $Identity + $Tail) -join "`r`n"

    $Result = Copy-WinGetManifestNote -Reference $Reference -Content $Content

    $Result | Should -BeExactly $Content
  }
  It 'keeps the line ending style of the content' {
    $Reference = @($Header + '' + '# Release notes are tracked upstream.' + 'ReleaseNotesUrl: https://example.test/notes' + $Tail) -join "`r`n"
    $Content = @($Header + '' + $Tail) -join "`r`n"

    $Result = Copy-WinGetManifestNote -Reference $Reference -Content $Content

    $Result | Should -Match "(?s)# Release notes are tracked upstream\.\r\nManifestType: defaultLocale\r\n"
  }

  It 'recurses into bundle documents while keeping the bundle shape and order' {
    $VersionContent = @(
      'PackageIdentifier: Example.Package'
      'PackageVersion: 2.0.0'
      'DefaultLocale: en-US'
      'ManifestType: version'
      'ManifestVersion: 1.28.0'
    ) -join "`n"
    $LocaleContent = @(
      'PackageIdentifier: Example.Package'
      'PackageVersion: 2.0.0'
      'PackageLocale: en-US'
      'ManifestType: defaultLocale'
      'ManifestVersion: 1.28.0'
    ) -join "`n"
    $Reference = [ordered]@{
      Version   = @(
        '# The version document has no release date.'
        'PackageIdentifier: Example.Package'
        'PackageVersion: 1.0.0'
        'DefaultLocale: en-US'
        'ManifestType: version'
        'ManifestVersion: 1.28.0'
      ) -join "`n"
      Installer = $null
      Locale    = [ordered]@{
        'en-US' = @(
          '# The default locale omits ReleaseNotesUrl.'
          'PackageIdentifier: Example.Package'
          'PackageVersion: 1.0.0'
          'PackageLocale: en-US'
          'ManifestType: defaultLocale'
          'ManifestVersion: 1.28.0'
        ) -join "`n"
      }
    }
    $Content = [ordered]@{
      Version   = $VersionContent
      Installer = @(
        'PackageIdentifier: Example.Package'
        'PackageVersion: 2.0.0'
        'ManifestType: installer'
        'ManifestVersion: 1.28.0'
      ) -join "`n"
      Locale    = [ordered]@{ 'en-US' = $LocaleContent }
    }

    $Result = Copy-WinGetManifestNote -Reference $Reference -Content $Content

    @($Result.Keys) | Should -Be @('Version', 'Installer', 'Locale')
    @($Result['Locale'].Keys) | Should -Be @('en-US')
    $Result['Version'] | Should -BeExactly ('# The version document has no release date.' + "`n" + $VersionContent)
    $Result['Installer'] | Should -BeExactly $Content['Installer']
    $Result['Locale']['en-US'] | Should -BeExactly ('# The default locale omits ReleaseNotesUrl.' + "`n" + $LocaleContent)
  }

  It 'leaves a document unchanged when the reference bundle does not state that slot' {
    $Reference = [ordered]@{
      Version = @(
        '# Version note.'
        'PackageIdentifier: Example.Package'
        'ManifestType: version'
      ) -join "`n"
    }
    $Content = [ordered]@{
      Version   = @('PackageIdentifier: Example.Package', 'ManifestType: version') -join "`n"
      Installer = @('PackageIdentifier: Example.Package', 'ManifestType: installer') -join "`n"
    }

    $Result = Copy-WinGetManifestNote -Reference $Reference -Content $Content

    $Result['Installer'] | Should -BeExactly $Content['Installer']
    $Result['Version'] | Should -BeExactly (@('# Version note.', 'PackageIdentifier: Example.Package', 'ManifestType: version') -join "`n")
  }

  It 'preserves an absent document slot instead of inventing an empty document' {
    $Reference = [ordered]@{ Version = '# Version note.'; Installer = '# Installer note.' }
    $Content = [ordered]@{ Version = $null; Installer = $null }

    $Result = Copy-WinGetManifestNote -Reference $Reference -Content $Content

    @($Result.Keys) | Should -Be @('Version', 'Installer')
    $Result['Version'] | Should -BeNullOrEmpty
    $Result['Installer'] | Should -BeNullOrEmpty
  }

  It 'rejects content that is neither a document nor a bundle' {
    { Copy-WinGetManifestNote -Reference 'reference' -Content 42 } | Should -Throw '*neither a document nor a bundle*'
  }
}

Describe 'Find-WinGetManifestFieldLine' -Tag Unit {
  InModuleScope WinGetManifestSerialization {
    It 'reports the index and name of the first top-level field line' {
      $Lines = @('# A comment', '', 'PackageIdentifier: Example.Package', 'Publisher: Example')

      $Result = Find-WinGetManifestFieldLine -Lines $Lines

      $Result.Index | Should -Be 2
      $Result.Name | Should -BeExactly 'PackageIdentifier'
    }

    It 'requires the requested field and honors the start index' {
      $Lines = @('PackageIdentifier: Example.Package', 'Publisher: Example', 'Publisher: Override')

      (Find-WinGetManifestFieldLine -Lines $Lines -Field 'Publisher').Index | Should -Be 1
      (Find-WinGetManifestFieldLine -Lines $Lines -Field 'Publisher' -Start 2).Index | Should -Be 2
    }

    It 'ignores indented content and returns nothing when no field matches' {
      $Lines = @('Installers:', '  Architecture: x64', '# ManifestType: defaultLocale')

      Find-WinGetManifestFieldLine -Lines $Lines -Field 'ManifestType' | Should -BeNullOrEmpty
      (Find-WinGetManifestFieldLine -Lines $Lines).Name | Should -BeExactly 'Installers'
    }
  }
}
