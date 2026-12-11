param(
    [string]$LanguagesDir = (Join-Path $PSScriptRoot '..\Languages')
)

$ErrorActionPreference = 'Stop'

function ConvertTo-StringMap {
    param($InputObject)

    $map = New-Object 'System.Collections.Generic.Dictionary[string, string]' ([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $InputObject -or $InputObject -isnot [PSCustomObject]) {
        return $map
    }

    foreach ($prop in $InputObject.PSObject.Properties) {
        $map[$prop.Name] = if ($null -eq $prop.Value) { '' } else { [string]$prop.Value }
    }

    return $map
}

function Get-Placeholders {
    param([string]$Text)

    $regexMatches = [regex]::Matches($Text, '\{(\d+)(?:[^}]*)\}')
    return ($regexMatches | ForEach-Object { $_.Value } | Sort-Object -Unique) -join ','
}

$templatePath = Join-Path $LanguagesDir 'en.template.json'
if (-not (Test-Path $templatePath)) {
    Write-Error "Template file not found: $templatePath"
    exit 1
}

$templateRaw = [System.IO.File]::ReadAllText($templatePath, [System.Text.Encoding]::UTF8)
$templateData = $templateRaw | ConvertFrom-Json
$templateStrings = ConvertTo-StringMap $templateData.strings
if ($templateStrings.Count -eq 0) {
    Write-Error "Template file has no 'strings' object."
    exit 1
}

$files = @(Get-ChildItem -Path $LanguagesDir -Filter '*.json' -File |
    Where-Object { $_.Name -notlike '*.template.json' })

if ($files.Count -eq 0) {
    Write-Warning "No translation files found in $LanguagesDir."
    exit 0
}

$hasErrors = $false

foreach ($file in $files) {
    Write-Host "`nChecking $($file.Name)..." -ForegroundColor Cyan

    try {
        $raw = [System.IO.File]::ReadAllText($file.FullName, [System.Text.Encoding]::UTF8)
        $data = $raw | ConvertFrom-Json
    }
    catch {
        Write-Host "  [ERROR] Invalid JSON: $($_.Exception.Message)" -ForegroundColor Red
        $hasErrors = $true
        continue
    }

    $meta = ConvertTo-StringMap $data.meta
    $strings = ConvertTo-StringMap $data.strings

    $metaCode = if ($meta.ContainsKey('code')) { $meta['code'] } else { '' }
    $metaNative = if ($meta.ContainsKey('nativeName')) { $meta['nativeName'] } else { '' }

    if ([string]::IsNullOrWhiteSpace($metaCode) -or [string]::IsNullOrWhiteSpace($metaNative)) {
        Write-Host "  [ERROR] 'meta.code' and 'meta.nativeName' are required." -ForegroundColor Red
        $hasErrors = $true
    }
    else {
        $expectedName = "$($metaCode.ToLowerInvariant()).json"
        if ($file.Name.ToLowerInvariant() -ne $expectedName) {
            Write-Host "  [WARN] Filename '$($file.Name)' does not match meta.code ('$expectedName')." -ForegroundColor Yellow
        }
    }

    if ($null -eq $data.strings -or $data.strings -isnot [PSCustomObject]) {
        Write-Host "  [ERROR] Missing 'strings' object." -ForegroundColor Red
        $hasErrors = $true
        continue
    }

    $missing = @()
    $empty = @()
    $placeholderMismatch = @()

    foreach ($key in $templateStrings.Keys) {
        if (-not $strings.ContainsKey($key)) {
            $missing += $key
            continue
        }

        $val = $strings[$key]
        if ([string]::IsNullOrWhiteSpace($val)) {
            $empty += $key
            continue
        }

        $expectedPh = Get-Placeholders $templateStrings[$key]
        $actualPh = Get-Placeholders $val
        if ($expectedPh -ne $actualPh) {
            $placeholderMismatch += "$key (expected: [$expectedPh], got: [$actualPh])"
        }
    }

    $extra = @($strings.Keys | Where-Object { -not $templateStrings.ContainsKey($_) })

    $translatedCount = $templateStrings.Count - $missing.Count - $empty.Count
    $pct = [math]::Round(($translatedCount / $templateStrings.Count) * 100, 1)
    Write-Host "  Coverage: $translatedCount / $($templateStrings.Count) ($pct%)"

    if ($missing.Count -gt 0) {
        Write-Host "  [WARN] Missing keys ($($missing.Count)): $($missing -join ', ')" -ForegroundColor Yellow
    }
    if ($empty.Count -gt 0) {
        Write-Host "  [WARN] Empty values ($($empty.Count)): $($empty -join ', ')" -ForegroundColor Yellow
    }
    if ($extra.Count -gt 0) {
        Write-Host "  [WARN] Unknown/extra keys ($($extra.Count)): $($extra -join ', ')" -ForegroundColor Yellow
    }
    if ($placeholderMismatch.Count -gt 0) {
        Write-Host "  [ERROR] Placeholder mismatches:" -ForegroundColor Red
        $placeholderMismatch | ForEach-Object { Write-Host "    - $_" -ForegroundColor Red }
        $hasErrors = $true
    }
}

if ($hasErrors) {
    Write-Host "`nValidation failed with errors." -ForegroundColor Red
    exit 1
}

Write-Host "`nAll language files passed validation." -ForegroundColor Green
exit 0
