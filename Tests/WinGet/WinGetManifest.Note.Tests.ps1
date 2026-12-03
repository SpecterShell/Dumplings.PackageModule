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

  It 'leaves a field the content already records as a comment alone' {
    # A field whose URL fails validation is written as a comment by the submission, so the reference
    # block it came from would otherwise be inserted a second time.
    $Reference = @($Header + '' + '# The help centre blocks automated requests.' + '# ReleaseNotesUrl: https://example.test/hc/articles/1' + 'ReleaseNotesUrl: https://example.test/hc/articles/1' + $Identity + $Tail) -join "`n"
    $Content = @($Header + '' + '# support.example.test does not answer automated requests, so this URL is commented out.' + '# ReleaseNotesUrl: https://example.test/hc/articles/1' + $Identity + $Tail) -join "`n"

    $Result = Copy-WinGetManifestNote -Reference $Reference -Content $Content

    [regex]::Matches($Result, '(?m)^#[ \t]*ReleaseNotesUrl:').Count | Should -Be 1
    $Result | Should -BeExactly $Content
  }
  It 'leaves a block that explains several fields the content already records as comments alone' {
    # A published document states the help-centre fields of a locale as one comment block, so the
    # fields are named by the block itself rather than by the line that follows it.
    $Reference = @($Header + '' + '# The help centre blocks automated requests.' + '# ReleaseNotesUrl: https://example.test/hc/articles/1' + '# Documentations:' + '# - DocumentLabel: Example' + '#   DocumentUrl: https://example.test/hc/categories/1' + $Identity + $Tail) -join "`n"
    $Content = @($Header + '' + '# support.example.test does not answer automated requests, so this URL is commented out.' + '# ReleaseNotesUrl: https://example.test/hc/articles/2' + '# support.example.test does not answer automated requests, so this block is commented out.' + '# Documentations:' + '# - DocumentLabel: Example' + '#   DocumentUrl: https://example.test/hc/categories/2' + $Identity + $Tail) -join "`n"

    $Result = Copy-WinGetManifestNote -Reference $Reference -Content $Content

    [regex]::Matches($Result, '(?m)^#[ \t]*ReleaseNotesUrl:').Count | Should -Be 1
    [regex]::Matches($Result, '(?m)^#[ \t]*Documentations:').Count | Should -Be 1
    $Result | Should -BeExactly $Content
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

Describe 'Set-WinGetManifestUrlComment' -Tag Unit {
  BeforeAll {
    $Script:Header = @(
      '# Created with YamlCreate.ps1 Dumplings Mod'
      '# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.1.28.0.schema.json'
    )
    # A locale document states the pages a reader follows, and the help-centre paths among them are the
    # ones a scanner is refused.
    $Script:Identity = @(
      'PackageIdentifier: Example.Package'
      'PackageVersion: 2.0.0'
      'PackageLocale: en-US'
      'Publisher: Example'
    )
    $Script:Tail = @('ManifestType: defaultLocale', 'ManifestVersion: 1.28.0')

    function New-TestLocaleDocument {
      param ([string[]]$Field)
      return (@($Script:Header + '' + $Script:Identity + $Field + $Script:Tail) -join "`n")
    }
  }

  BeforeEach {
    # The answers and the requests are shared with the mock through the global scope, because a mock
    # runs inside the module that owns the call.
    $Global:TestAnswered = @{}
    $Global:TestRequested = [System.Collections.Generic.List[string]]::new()
    # Every probe is answered by the suite, so no test reaches the network. A refusal carries the
    # status code a help centre reports.
    Mock Invoke-WebRequest -ModuleName WinGetManifestSerialization {
      $Global:TestRequested.Add([string]$Uri)
      $Status = $Global:TestAnswered.ContainsKey([string]$Uri) ? $Global:TestAnswered[[string]$Uri] : 200
      if ($Status -eq 200) { return [pscustomobject]@{ StatusCode = 200; Content = '' } }
      $Exception = [System.Exception]::new("HTTP ${Status}")
      $Exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = $Status }) -Force
      throw $Exception
    }
  }

  It 'keeps a field whose page answers automated requests' {
    $Document = New-TestLocaleDocument -Field @('PublisherSupportUrl: https://www.example.test/', 'PackageUrl: https://www.example.test/download')

    $Result = Set-WinGetManifestUrlComment -Content $Document

    $Result | Should -BeExactly $Document
    $Global:TestRequested.Count | Should -Be 0
  }

  It 'keeps a help-centre link the scanner reaches' {
    $Uri = 'https://help.example.test/hc/articles/answered'
    $Global:TestAnswered[$Uri] = 200
    $Document = New-TestLocaleDocument -Field @("ReleaseNotesUrl: $Uri")

    $Result = Set-WinGetManifestUrlComment -Content $Document

    $Result | Should -Match "(?m)^ReleaseNotesUrl: $([regex]::Escape($Uri))$"
    $Result | Should -Not -Match '# ReleaseNotesUrl'
  }

  It 'writes a help-centre link the scanner is refused as a comment' {
    $Uri = 'https://help.example.test/hc/articles/refused'
    $Global:TestAnswered[$Uri] = 403
    $Document = New-TestLocaleDocument -Field @("ReleaseNotesUrl: $Uri", 'PackageUrl: https://www.example.test/download')

    $Result = Set-WinGetManifestUrlComment -Content $Document

    $Result | Should -Not -Match '(?m)^ReleaseNotesUrl:'
    $Result | Should -Match "(?m)^# help\.example\.test does not answer automated requests, so this URL is commented out\.`n# ReleaseNotesUrl: $([regex]::Escape($Uri))$"
    # The field that is not on a help centre keeps its value.
    $Result | Should -Match '(?m)^PackageUrl: https://www\.example\.test/download$'
  }

  It 'treats a refused help centre as unverifiable when the response carries no status' {
    Mock Invoke-WebRequest -ModuleName WinGetManifestSerialization { throw 'The request was aborted' }
    $Document = New-TestLocaleDocument -Field @('ReleaseNotesUrl: https://help.example.test/hc/articles/aborted')

    $Result = Set-WinGetManifestUrlComment -Content $Document

    $Result | Should -Not -Match '(?m)^ReleaseNotesUrl:'
    $Result | Should -Match '(?m)^# ReleaseNotesUrl: https://help\.example\.test/hc/articles/aborted$'
  }

  It 'writes a documentation set as a comment with every line it holds' {
    $Uri = 'https://help.example.test/hc/categories/refused'
    $Global:TestAnswered[$Uri] = 403
    $Document = New-TestLocaleDocument -Field @('Documentations:', '- DocumentLabel: Example 2', "  DocumentUrl: $Uri")

    $Result = Set-WinGetManifestUrlComment -Content $Document

    $Result | Should -Not -Match '(?m)^Documentations:'
    $Result | Should -Match "(?m)^# help\.example\.test does not answer automated requests, so this block is commented out\.`n# Documentations:`n# - DocumentLabel: Example 2`n#   DocumentUrl: $([regex]::Escape($Uri))$"
  }

  It 'keeps a documentation set whose pages answer automated requests' {
    $Uri = 'https://help.example.test/hc/categories/answered'
    $Global:TestAnswered[$Uri] = 200
    $Document = New-TestLocaleDocument -Field @('Documentations:', '- DocumentLabel: Example 2', "  DocumentUrl: $Uri")

    Set-WinGetManifestUrlComment -Content $Document | Should -BeExactly $Document
  }

  It 'never touches an installer document' {
    $Document = @(
      '# Created with YamlCreate.ps1 Dumplings Mod'
      'PackageIdentifier: Example.Package'
      'PackageVersion: 2.0.0'
      'Installers:'
      '- Architecture: x64'
      '  InstallerUrl: https://help.example.test/hc/articles/installer'
      'ManifestType: installer'
      'ManifestVersion: 1.28.0'
    ) -join "`n"

    Set-WinGetManifestUrlComment -Content $Document | Should -BeExactly $Document
    $Global:TestRequested.Count | Should -Be 0
  }

  It 'asks a repeated URL once per run' {
    $Uri = 'https://help.example.test/hc/articles/repeated'
    $Global:TestAnswered[$Uri] = 403
    $Document = New-TestLocaleDocument -Field @("ReleaseNotesUrl: $Uri", "PurchaseUrl: $Uri")

    $null = Set-WinGetManifestUrlComment -Content $Document

    $Global:TestRequested.Count | Should -Be 1
  }

  It 'processes every locale of a bundle and keeps the bundle shape' {
    $Uri = 'https://help.example.test/hc/articles/bundle'
    $Global:TestAnswered[$Uri] = 403
    $Version = @(
      'PackageIdentifier: Example.Package'
      'PackageVersion: 2.0.0'
      'DefaultLocale: en-US'
      'ManifestType: version'
      'ManifestVersion: 1.28.0'
    ) -join "`n"
    # Every locale the BlueStacks 4 manifests publish is in the bundle, so the rewrite is exercised
    # across the whole set instead of a sample, and the URL every locale repeats still has to be asked
    # only once.
    $LocaleName = @(
      'ar'
      'de'
      'en-US'
      'es'
      'fr-FR'
      'id'
      'it'
      'ja'
      'ko'
      'pl'
      'pt-BR'
      'ru'
      'th'
      'tr'
      'vi'
      'zh-TW'
    )
    $Locale = [ordered]@{}
    $LocaleName | ForEach-Object { $Locale[$_] = New-TestLocaleDocument -Field @("ReleaseNotesUrl: $Uri") }
    $Bundle = [ordered]@{
      Version   = $Version
      Installer = $null
      Locale    = $Locale
    }

    $Result = Set-WinGetManifestUrlComment -Content $Bundle

    @($Result.Keys) | Should -Be @('Version', 'Installer', 'Locale')
    @($Result['Locale'].Keys) | Should -Be $LocaleName
    $Global:TestRequested.Count | Should -Be 1
    $Result['Version'] | Should -BeExactly $Version
    $Result['Installer'] | Should -BeNullOrEmpty
    $Result['Locale'].Keys | ForEach-Object {
      $Result['Locale'][$_] | Should -Not -Match '(?m)^ReleaseNotesUrl:'
      $Result['Locale'][$_] | Should -Match "(?m)^# ReleaseNotesUrl: $([regex]::Escape($Uri))$"
    }
  }

  It 'rejects content that is neither a document nor a bundle' {
    { Set-WinGetManifestUrlComment -Content 42 } | Should -Throw '*neither a document nor a bundle*'
  }
}
