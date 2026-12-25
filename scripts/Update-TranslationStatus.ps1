[CmdletBinding()]
param(
    [string]$LanguagesDir = '',
    [string]$TemplateFileName = 'en.template.json',
    [string]$OutputPath = '',
    [string]$BaseRef = '',
    [switch]$SortLanguages
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Invoke-GitUtf8 {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)

    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = 'git'
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
        $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

        if ($psi.PSObject.Properties['ArgumentList']) {
            foreach ($arg in $Arguments) {
                [void]$psi.ArgumentList.Add($arg)
            }
        }
        else {
            $escaped = foreach ($arg in $Arguments) {
                if ($arg -match '[\s"]') {
                    '"' + ($arg -replace '"', '\"') + '"'
                }
                else {
                    $arg
                }
            }
            $psi.Arguments = $escaped -join ' '
        }

        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        [void]$proc.Start()
        $stdout = $proc.StandardOutput.ReadToEnd()
        $stderr = $proc.StandardError.ReadToEnd()
        $proc.WaitForExit()

        return [pscustomobject]@{
            ExitCode = $proc.ExitCode
            StdOut   = $stdout
            StdErr   = $stderr
        }
    }
    catch {
        return [pscustomobject]@{
            ExitCode = -1
            StdOut   = ''
            StdErr   = $_.Exception.Message
        }
    }
}

function Get-RepoRoot {
    param([string]$WorkingDir)

    $res = Invoke-GitUtf8 -Arguments @('-C', $WorkingDir, 'rev-parse', '--show-toplevel')
    if ($res.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($res.StdOut)) {
        return $res.StdOut.Trim()
    }
    return $null
}

function Get-RepoRelativePath {
    param([string]$RepoRoot, [string]$FullPath)

    if ([string]::IsNullOrWhiteSpace($RepoRoot) -or [string]::IsNullOrWhiteSpace($FullPath)) {
        return $null
    }

    $rootNorm = [System.IO.Path]::GetFullPath($RepoRoot).TrimEnd('\', '/')
    $fullNorm = [System.IO.Path]::GetFullPath($FullPath)
    if ($fullNorm.StartsWith($rootNorm, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $fullNorm.Substring($rootNorm.Length).TrimStart('\', '/').Replace('\', '/')
    }
    return $null
}

function Test-GitFileExists {
    param([string]$RepoRoot, [string]$GitRef, [string]$RepoRelPath)

    if ([string]::IsNullOrWhiteSpace($RepoRoot) -or [string]::IsNullOrWhiteSpace($GitRef) -or [string]::IsNullOrWhiteSpace($RepoRelPath)) {
        return $false
    }

    $res = Invoke-GitUtf8 -Arguments @('-C', $RepoRoot, 'cat-file', '-e', "${GitRef}:${RepoRelPath}")
    return ($res.ExitCode -eq 0)
}

function Get-TemplateGitTags {
    param([string]$RepoRoot, [string]$TemplateRepoRelPath)

    if ([string]::IsNullOrWhiteSpace($RepoRoot) -or [string]::IsNullOrWhiteSpace($TemplateRepoRelPath)) {
        return @()
    }

    $res = Invoke-GitUtf8 -Arguments @('-C', $RepoRoot, 'tag', '--list', 'v*', '--sort=-v:refname')
    if ($res.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($res.StdOut)) {
        return @()
    }

    $validTags = New-Object System.Collections.Generic.List[string]
    $allTags = $res.StdOut -split "`r?`n" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    foreach ($t in $allTags) {
        $tag = $t.Trim()
        if (Test-GitFileExists -RepoRoot $RepoRoot -GitRef $tag -RepoRelPath $TemplateRepoRelPath) {
            $validTags.Add($tag)
        }
    }

    return @($validTags)
}

function Read-JsonFileUtf8 {
    param([string]$Path)
    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    return ($raw | ConvertFrom-Json)
}

function Try-ReadGitJson {
    param([string]$RepoRoot, [string]$GitRef, [string]$RepoRelPath)

    if (-not (Test-GitFileExists -RepoRoot $RepoRoot -GitRef $GitRef -RepoRelPath $RepoRelPath)) {
        return $null
    }

    $res = Invoke-GitUtf8 -Arguments @('-C', $RepoRoot, 'show', "${GitRef}:${RepoRelPath}")
    if ($res.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($res.StdOut)) {
        return $null
    }

    try {
        return ($res.StdOut | ConvertFrom-Json)
    }
    catch {
        return $null
    }
}

function Get-OrderedMap {
    param([object]$JsonObject, [string]$SectionName)

    $map = [ordered]@{}
    if ($null -ne $JsonObject -and $null -ne $JsonObject.PSObject.Properties[$SectionName]) {
        $sec = $JsonObject.$SectionName
        if ($null -ne $sec -and $sec -is [PSCustomObject]) {
            foreach ($prop in $sec.PSObject.Properties) {
                $map[$prop.Name] = if ($null -eq $prop.Value) { '' } else { [string]$prop.Value }
            }
        }
    }
    return $map
}

function Get-MetaProp {
    param([object]$JsonObject, [string]$Name, [string]$Default = '')

    $meta = Get-OrderedMap -JsonObject $JsonObject -SectionName 'meta'
    if ($meta.Contains($Name) -and -not [string]::IsNullOrWhiteSpace($meta[$Name])) {
        return $meta[$Name].Trim()
    }
    return $Default
}

# Unicode-safe JSON literal serializer (preserves CJK, RTL, Turkish, emoji verbatim)
function Format-JsonLiteral {
    param([string]$Text)

    if ($null -eq $Text) { return '""' }

    $sb = New-Object System.Text.StringBuilder($Text.Length + 8)
    [void]$sb.Append('"')
    foreach ($ch in $Text.ToCharArray()) {
        $code = [int]$ch
        switch ($code) {
            0x22 { [void]$sb.Append('\"') }
            0x5C { [void]$sb.Append('\\') }
            0x08 { [void]$sb.Append('\b') }
            0x0C { [void]$sb.Append('\f') }
            0x0A { [void]$sb.Append('\n') }
            0x0D { [void]$sb.Append('\r') }
            0x09 { [void]$sb.Append('\t') }
            default {
                if ($code -lt 0x20) {
                    [void]$sb.AppendFormat('\u{0:x4}', $code)
                }
                else {
                    [void]$sb.Append($ch)
                }
            }
        }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Format-OrderedLanguageJson {
    param(
        [System.Collections.Specialized.OrderedDictionary]$Meta,
        [System.Collections.Specialized.OrderedDictionary]$Strings
    )

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('{')
    [void]$sb.AppendLine('  "meta": {')

    $metaKeys = @($Meta.Keys)
    for ($i = 0; $i -lt $metaKeys.Count; $i++) {
        $k = $metaKeys[$i]
        $comma = if ($i -lt ($metaKeys.Count - 1)) { ',' } else { '' }
        [void]$sb.AppendLine("    $(Format-JsonLiteral $k): $(Format-JsonLiteral $Meta[$k])$comma")
    }

    [void]$sb.AppendLine('  },')
    [void]$sb.AppendLine('  "strings": {')

    $strKeys = @($Strings.Keys)
    $prevGroup = $null
    for ($i = 0; $i -lt $strKeys.Count; $i++) {
        $k = $strKeys[$i]
        $dotIdx = $k.IndexOf('.')
        $group = if ($dotIdx -gt 0) { $k.Substring(0, $dotIdx) } else { $k }
        if ($null -ne $prevGroup -and $group -ne $prevGroup) {
            [void]$sb.AppendLine('')
        }
        $prevGroup = $group

        $comma = if ($i -lt ($strKeys.Count - 1)) { ',' } else { '' }
        [void]$sb.AppendLine("    $(Format-JsonLiteral $k): $(Format-JsonLiteral $Strings[$k])$comma")
    }

    [void]$sb.AppendLine('  }')
    [void]$sb.AppendLine('}')
    return $sb.ToString().Replace("`r`n", "`n")
}

function Escape-MarkdownCell {
    param([string]$Text)

    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $s = $Text.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('|', '\|')
    return $s.Replace("`r`n", '<br>').Replace("`n", '<br>').Replace("`r", '<br>')
}

function Invoke-SortLanguageFiles {
    param(
        [string]$LangDir,
        [string]$TplFileName,
        [System.Collections.Specialized.OrderedDictionary]$TemplateStrings
    )

    $files = @(Get-ChildItem -LiteralPath $LangDir -Filter '*.json' -File |
        Where-Object { $_.Name -notlike '*.template.json' } |
        Sort-Object Name)

    $sortedCount = 0
    foreach ($file in $files) {
        $rawBefore = [System.IO.File]::ReadAllText($file.FullName, [System.Text.Encoding]::UTF8).Replace("`r`n", "`n")
        $langJson = $rawBefore | ConvertFrom-Json
        $meta = Get-OrderedMap -JsonObject $langJson -SectionName 'meta'
        $existingStrings = Get-OrderedMap -JsonObject $langJson -SectionName 'strings'
        if ($existingStrings.Count -eq 0) { continue }

        $ciMap = New-Object 'System.Collections.Generic.Dictionary[string, string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($k in $existingStrings.Keys) { $ciMap[$k] = $existingStrings[$k] }

        $orderedStrings = [ordered]@{}
        $usedKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

        foreach ($tplKey in $TemplateStrings.Keys) {
            if ($ciMap.ContainsKey($tplKey)) {
                $orderedStrings[$tplKey] = $ciMap[$tplKey]
                [void]$usedKeys.Add($tplKey)
            }
        }

        foreach ($origKey in $existingStrings.Keys) {
            if (-not $usedKeys.Contains($origKey)) {
                $orderedStrings[$origKey] = $existingStrings[$origKey]
            }
        }

        $formatted = Format-OrderedLanguageJson -Meta $meta -Strings $orderedStrings
        if ($formatted -cne $rawBefore) {
            [System.IO.File]::WriteAllText($file.FullName, $formatted, $Utf8NoBom)
            $sortedCount++
            Write-Host "Sorted $($file.Name) to match $TplFileName key order."
        }
    }

    return $sortedCount
}

function Resolve-BaselineTemplate {
    param(
        [string]$RepoRoot,
        [string]$LangVersion,
        [string]$CurrentVersion,
        [string]$LangRepoRelPath,
        [string]$TemplateRepoRelPath,
        [string]$ExplicitBaseRef
    )

    if ([string]::IsNullOrWhiteSpace($RepoRoot) -or [string]::IsNullOrWhiteSpace($TemplateRepoRelPath)) {
        return $null
    }

    if (-not [string]::IsNullOrWhiteSpace($ExplicitBaseRef)) {
        $obj = Try-ReadGitJson -RepoRoot $RepoRoot -GitRef $ExplicitBaseRef -RepoRelPath $TemplateRepoRelPath
        if ($null -ne $obj) {
            return [pscustomobject]@{ Label = $ExplicitBaseRef; Json = $obj }
        }
        return $null
    }

    # Already aligned to current template version
    if (-not [string]::IsNullOrWhiteSpace($LangVersion) -and $LangVersion -ne 'unknown' -and $LangVersion -eq $CurrentVersion) {
        return $null
    }

    # Try exact release tag matching meta.version (only succeeds if template existed in that tag)
    if (-not [string]::IsNullOrWhiteSpace($LangVersion) -and $LangVersion -ne 'unknown') {
        foreach ($candidate in @("v$LangVersion", $LangVersion)) {
            $obj = Try-ReadGitJson -RepoRoot $RepoRoot -GitRef $candidate -RepoRelPath $TemplateRepoRelPath
            if ($null -ne $obj) {
                return [pscustomobject]@{ Label = $candidate; Json = $obj }
            }
        }
    }

    # Fallback: last commit touching the language file (if template existed at that commit)
    if (-not [string]::IsNullOrWhiteSpace($LangRepoRelPath)) {
        $logRes = Invoke-GitUtf8 -Arguments @('-C', $RepoRoot, 'log', '-n', '1', '--format=%H', '--', $LangRepoRelPath)
        if ($logRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($logRes.StdOut)) {
            $commit = $logRes.StdOut.Trim()
            $obj = Try-ReadGitJson -RepoRoot $RepoRoot -GitRef $commit -RepoRelPath $TemplateRepoRelPath
            if ($null -ne $obj) {
                $short = $commit.Substring(0, [Math]::Min(7, $commit.Length))
                $lbl = if (-not [string]::IsNullOrWhiteSpace($LangVersion) -and $LangVersion -ne 'unknown') { "v$LangVersion ($short)" } else { $short }
                return [pscustomobject]@{ Label = $lbl; Json = $obj }
            }
        }
    }

    return $null
}

function Resolve-PreviousReleaseTemplate {
    param(
        [string]$RepoRoot,
        [string]$CurrentVersion,
        [string]$TemplateRepoRelPath,
        [string]$ExplicitBaseRef
    )

    if ([string]::IsNullOrWhiteSpace($RepoRoot) -or [string]::IsNullOrWhiteSpace($TemplateRepoRelPath)) {
        return $null
    }

    if (-not [string]::IsNullOrWhiteSpace($ExplicitBaseRef)) {
        $obj = Try-ReadGitJson -RepoRoot $RepoRoot -GitRef $ExplicitBaseRef -RepoRelPath $TemplateRepoRelPath
        if ($null -ne $obj) {
            return [pscustomobject]@{ Label = $ExplicitBaseRef; Json = $obj }
        }
        return $null
    }

    $validTags = Get-TemplateGitTags -RepoRoot $RepoRoot -TemplateRepoRelPath $TemplateRepoRelPath
    foreach ($tag in $validTags) {
        if ($tag.TrimStart('v', 'V') -eq $CurrentVersion) { continue }
        $obj = Try-ReadGitJson -RepoRoot $RepoRoot -GitRef $tag -RepoRelPath $TemplateRepoRelPath
        if ($null -ne $obj) {
            return [pscustomobject]@{ Label = $tag; Json = $obj }
        }
    }

    return $null
}

# Resolve paths cross-platform
if ([string]::IsNullOrWhiteSpace($LanguagesDir)) {
    $LanguagesDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'Languages'
}
$resolvedLanguagesDir = [System.IO.Path]::GetFullPath($LanguagesDir)
$templateFullPath = Join-Path $resolvedLanguagesDir $TemplateFileName
if (-not (Test-Path -LiteralPath $templateFullPath)) {
    throw "Template file not found: $templateFullPath"
}

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $resolvedLanguagesDir 'STATUS.md'
}
else {
    $OutputPath = [System.IO.Path]::GetFullPath($OutputPath)
}

$templateJson = Read-JsonFileUtf8 -Path $templateFullPath
$currentVersion = Get-MetaProp -JsonObject $templateJson -Name 'version' -Default 'unknown'
$currentStrings = Get-OrderedMap -JsonObject $templateJson -SectionName 'strings'
$totalKeyCount = $currentStrings.Count

if ($SortLanguages) {
    $sortedCount = Invoke-SortLanguageFiles -LangDir $resolvedLanguagesDir -TplFileName $TemplateFileName -TemplateStrings $currentStrings
    Write-Host "Language sorting complete ($sortedCount file(s) updated)."
}

$repoRoot = Get-RepoRoot -WorkingDir $resolvedLanguagesDir
$templateRepoRelPath = Get-RepoRelativePath -RepoRoot $repoRoot -FullPath $templateFullPath

$langFiles = @(Get-ChildItem -LiteralPath $resolvedLanguagesDir -Filter '*.json' -File |
    Where-Object { $_.Name -notlike '*.template.json' } |
    Sort-Object Name)

$langReports = New-Object System.Collections.Generic.List[object]

foreach ($file in $langFiles) {
    $langJson = Read-JsonFileUtf8 -Path $file.FullName
    $langStrings = Get-OrderedMap -JsonObject $langJson -SectionName 'strings'

    $code = Get-MetaProp -JsonObject $langJson -Name 'code' -Default ([System.IO.Path]::GetFileNameWithoutExtension($file.Name))
    $name = Get-MetaProp -JsonObject $langJson -Name 'name' -Default $code
    $nativeName = Get-MetaProp -JsonObject $langJson -Name 'nativeName' -Default $name
    $langVersion = Get-MetaProp -JsonObject $langJson -Name 'version' -Default 'unknown'

    $ciLang = New-Object 'System.Collections.Generic.Dictionary[string, string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($k in $langStrings.Keys) { $ciLang[$k] = $langStrings[$k] }

    $missing = New-Object System.Collections.Generic.List[object]
    foreach ($key in $currentStrings.Keys) {
        if (-not $ciLang.ContainsKey($key) -or [string]::IsNullOrWhiteSpace($ciLang[$key])) {
            $missing.Add([pscustomobject]@{ Key = $key; Value = $currentStrings[$key] })
        }
    }

    $tplCi = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($k in $currentStrings.Keys) { [void]$tplCi.Add($k) }

    $removed = New-Object System.Collections.Generic.List[string]
    foreach ($key in $langStrings.Keys) {
        if (-not $tplCi.Contains($key)) {
            $removed.Add($key)
        }
    }

    $langRepoRelPath = Get-RepoRelativePath -RepoRoot $repoRoot -FullPath $file.FullName
    $baseline = Resolve-BaselineTemplate `
        -RepoRoot $repoRoot `
        -LangVersion $langVersion `
        -CurrentVersion $currentVersion `
        -LangRepoRelPath $langRepoRelPath `
        -TemplateRepoRelPath $templateRepoRelPath `
        -ExplicitBaseRef $BaseRef

    $changedSource = New-Object System.Collections.Generic.List[object]
    $baselineLabel = if ($null -ne $baseline) { $baseline.Label } else { '' }

    if ($null -ne $baseline) {
        $baseStrings = Get-OrderedMap -JsonObject $baseline.Json -SectionName 'strings'
        foreach ($key in $currentStrings.Keys) {
            if ($ciLang.ContainsKey($key) -and $baseStrings.Contains($key) -and ($baseStrings[$key] -cne $currentStrings[$key])) {
                $changedSource.Add([pscustomobject]@{
                    Key                = $key
                    OldEnglish         = $baseStrings[$key]
                    NewEnglish         = $currentStrings[$key]
                    CurrentTranslation = $ciLang[$key]
                })
            }
        }
    }

    $translatedCount = $totalKeyCount - $missing.Count
    $percent = if ($totalKeyCount -gt 0) { [Math]::Floor(($translatedCount * 100.0) / $totalKeyCount) } else { 100 }
    $needsUpdate = ($missing.Count -gt 0) -or ($changedSource.Count -gt 0) -or ($removed.Count -gt 0) -or ($langVersion -ne $currentVersion)
    $displayLabel = if ($nativeName -ne $name) { "$nativeName ($name)" } else { $name }

    $langReports.Add([pscustomobject]@{
        FileName      = $file.Name
        DisplayName   = $displayLabel
        Version       = $langVersion
        BaselineLabel = $baselineLabel
        Missing       = $missing
        ChangedSource = $changedSource
        Removed       = $removed
        Percent       = $percent
        NeedsUpdate   = $needsUpdate
    })
}

# Build STATUS.md
$fence = ([string][char]96) * 3
$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('<!-- Auto-generated by scripts/Update-TranslationStatus.ps1. Do not edit manually. -->')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('# Translation Status')
[void]$sb.AppendLine('')
[void]$sb.AppendLine("Target template: ``$TemplateFileName`` (**v$currentVersion**, **$totalKeyCount** strings)")
[void]$sb.AppendLine('')
[void]$sb.AppendLine('Want to update an existing language or add a new one? See the [Translation Guide](https://github.com/osmanonurkoc/SecureAppLocker/wiki/Translation-Guide).')
[void]$sb.AppendLine('')

if ($langReports.Count -eq 0) {
    [void]$sb.AppendLine('No community translation files found yet.')
}
else {
    [void]$sb.AppendLine('| Language | File | Version | Coverage | Missing | Changed Source | Removed | Status |')
    [void]$sb.AppendLine('|---|---|---:|---:|---:|---:|---:|---|')

    foreach ($r in $langReports) {
        $statusText = if ($r.NeedsUpdate) { 'Needs update' } else { 'Up to date' }
        $verText = if ($r.Version -eq 'unknown') { '-' } else { "v$($r.Version)" }
        [void]$sb.AppendLine("| $(Escape-MarkdownCell $r.DisplayName) | ``$($r.FileName)`` | $verText | $($r.Percent)% | $($r.Missing.Count) | $($r.ChangedSource.Count) | $($r.Removed.Count) | $statusText |")
    }

    $outdated = @($langReports | Where-Object { $_.NeedsUpdate })
    if ($outdated.Count -gt 0) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('## Per-Language Changes Needed')

        foreach ($r in $outdated) {
            $parts = New-Object System.Collections.Generic.List[string]
            if ($r.Missing.Count -gt 0) { $parts.Add("$($r.Missing.Count) missing") }
            if ($r.ChangedSource.Count -gt 0) { $parts.Add("$($r.ChangedSource.Count) changed source") }
            if ($r.Removed.Count -gt 0) { $parts.Add("$($r.Removed.Count) removed") }
            if ($parts.Count -eq 0 -and $r.Version -ne $currentVersion) { $parts.Add("bump meta.version to $currentVersion") }

            [void]$sb.AppendLine('')
            [void]$sb.AppendLine('<details>')
            [void]$sb.AppendLine("<summary><strong>$(Escape-MarkdownCell $r.DisplayName)</strong> (<code>$($r.FileName)</code>) &mdash; $($parts -join ', ')</summary>")
            [void]$sb.AppendLine('')

            if ($r.Missing.Count -gt 0) {
                [void]$sb.AppendLine('### Missing keys (paste at the end of "strings" and translate)')
                [void]$sb.AppendLine('')
                [void]$sb.AppendLine($fence + 'json')
                for ($i = 0; $i -lt $r.Missing.Count; $i++) {
                    $item = $r.Missing[$i]
                    $comma = if ($i -lt ($r.Missing.Count - 1)) { ',' } else { '' }
                    [void]$sb.AppendLine("    $(Format-JsonLiteral $item.Key): $(Format-JsonLiteral $item.Value)$comma")
                }
                [void]$sb.AppendLine($fence)
                [void]$sb.AppendLine('')
            }

            if ($r.ChangedSource.Count -gt 0) {
                $prevHeader = if (-not [string]::IsNullOrWhiteSpace($r.BaselineLabel)) { "Previous ($($r.BaselineLabel))" } else { 'Previous English' }
                [void]$sb.AppendLine('### Updated English text (review your existing translation)')
                [void]$sb.AppendLine('')
                [void]$sb.AppendLine("| Key | $prevHeader | Current (v$currentVersion) | Current Translation |")
                [void]$sb.AppendLine('|---|---|---|---|')
                foreach ($c in $r.ChangedSource) {
                    [void]$sb.AppendLine("| ``$($c.Key)`` | $(Escape-MarkdownCell $c.OldEnglish) | $(Escape-MarkdownCell $c.NewEnglish) | $(Escape-MarkdownCell $c.CurrentTranslation) |")
                }
                [void]$sb.AppendLine('')
            }

            if ($r.Removed.Count -gt 0) {
                [void]$sb.AppendLine('### Removed keys (safe to delete)')
                [void]$sb.AppendLine('')
                foreach ($remKey in $r.Removed) {
                    [void]$sb.AppendLine("- ``$remKey``")
                }
                [void]$sb.AppendLine('')
            }

            if ($r.Version -ne $currentVersion) {
                [void]$sb.AppendLine("> Update ``meta.version`` from ``$($r.Version)`` to ``$currentVersion`` once finished.")
                [void]$sb.AppendLine('')
            }

            [void]$sb.AppendLine('</details>')
        }
    }
    else {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine("All existing translations are up to date with ``$TemplateFileName`` (**v$currentVersion**).")
    }
}

$prevRelease = Resolve-PreviousReleaseTemplate `
    -RepoRoot $repoRoot `
    -CurrentVersion $currentVersion `
    -TemplateRepoRelPath $templateRepoRelPath `
    -ExplicitBaseRef $BaseRef

if ($null -ne $prevRelease) {
    $prevStrings = Get-OrderedMap -JsonObject $prevRelease.Json -SectionName 'strings'
    $added = New-Object System.Collections.Generic.List[object]
    $updated = New-Object System.Collections.Generic.List[object]
    $removed = New-Object System.Collections.Generic.List[string]

    foreach ($key in $currentStrings.Keys) {
        if (-not $prevStrings.Contains($key)) {
            $added.Add([pscustomobject]@{ Key = $key; Value = $currentStrings[$key] })
        }
        elseif ($prevStrings[$key] -cne $currentStrings[$key]) {
            $updated.Add([pscustomobject]@{ Key = $key; OldValue = $prevStrings[$key]; NewValue = $currentStrings[$key] })
        }
    }
    foreach ($key in $prevStrings.Keys) {
        if (-not $currentStrings.Contains($key)) {
            $removed.Add($key)
        }
    }

    if ($added.Count -gt 0 -or $updated.Count -gt 0 -or $removed.Count -gt 0) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine("## Template Changes ($($prevRelease.Label) -> v$currentVersion)")
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('<details>')
        [void]$sb.AppendLine("<summary>$($added.Count) added, $($updated.Count) updated, $($removed.Count) removed in <code>$TemplateFileName</code> since <code>$($prevRelease.Label)</code></summary>")
        [void]$sb.AppendLine('')

        if ($added.Count -gt 0) {
            [void]$sb.AppendLine('### Added strings')
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine($fence + 'json')
            for ($i = 0; $i -lt $added.Count; $i++) {
                $item = $added[$i]
                $comma = if ($i -lt ($added.Count - 1)) { ',' } else { '' }
                [void]$sb.AppendLine("    $(Format-JsonLiteral $item.Key): $(Format-JsonLiteral $item.Value)$comma")
            }
            [void]$sb.AppendLine($fence)
            [void]$sb.AppendLine('')
        }

        if ($updated.Count -gt 0) {
            [void]$sb.AppendLine('### Updated English strings')
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine("| Key | Previous ($($prevRelease.Label)) | Current (v$currentVersion) |")
            [void]$sb.AppendLine('|---|---|---|')
            foreach ($u in $updated) {
                [void]$sb.AppendLine("| ``$($u.Key)`` | $(Escape-MarkdownCell $u.OldValue) | $(Escape-MarkdownCell $u.NewValue) |")
            }
            [void]$sb.AppendLine('')
        }

        if ($removed.Count -gt 0) {
            [void]$sb.AppendLine('### Removed strings')
            [void]$sb.AppendLine('')
            foreach ($remKey in $removed) {
                [void]$sb.AppendLine("- ``$remKey``")
            }
            [void]$sb.AppendLine('')
        }

        [void]$sb.AppendLine('</details>')
    }
}

$markdown = $sb.ToString().Replace("`r`n", "`n")
[System.IO.File]::WriteAllText($OutputPath, $markdown, $Utf8NoBom)
Write-Host "Generated $OutputPath (template v$currentVersion, $totalKeyCount strings, $($langReports.Count) language file(s))."