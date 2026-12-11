param(
    [string]$LanguagesDir = (Join-Path $PSScriptRoot '..\Languages')
)

$ErrorActionPreference = 'Stop'

$templatePath = Join-Path $LanguagesDir 'en.template.json'
if (-not (Test-Path $templatePath)) {
    Write-Error "Template file not found: $templatePath"
    exit 1
}

$template = Get-Content -Path $templatePath -Raw -Encoding UTF8 | ConvertFrom-Json -AsHashtable
$templateStrings = $template['strings']
if (-not $templateStrings) {
    Write-Error "Template file has no 'strings' object."
    exit 1
}

function Get-Placeholders([string]$Text) {
    $matches = [regex]::Matches($Text, '\{(\d+)(?:[^}]*)\}')
    return ($matches | ForEach-Object { $_.Value } | Sort-Object -Unique) -join ','
}

$files = Get-ChildItem -Path $LanguagesDir -Filter '*.json' -File |
    Where-Object { $_.Name -notlike '*.template.json' }

if ($files.Count -eq 0) {
    Write-Warning "No translation files found in $LanguagesDir."
    exit 0
}

$hasErrors = $false

foreach ($file in $files) {
    Write-Host "`nChecking $($file.Name)..." -ForegroundColor Cyan

    try {
        $data = Get-Content -Path $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json -AsHashtable
    }
    catch {
        Write-Host "  [ERROR] Invalid JSON: $($_.Exception.Message)" -ForegroundColor Red
        $hasErrors = $true
        continue
    }

    $meta = $data['meta']
    $strings = $data['strings']

    if (-not $meta -or [string]::IsNullOrWhiteSpace($meta['code']) -or [string]::IsNullOrWhiteSpace($meta['nativeName'])) {
        Write-Host "  [ERROR] 'meta.code' and 'meta.nativeName' are required." -ForegroundColor Red
        $hasErrors = $true
    }
    else {
        $expectedName = "$($meta['code'].ToLowerInvariant()).json"
        if ($file.Name.ToLowerInvariant() -ne $expectedName) {
            Write-Host "  [WARN] Filename '$($file.Name)' does not match meta.code ('$expectedName')." -ForegroundColor Yellow
        }
    }

    if (-not $strings) {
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

        $val = [string]$strings[$key]
        if ([string]::IsNullOrWhiteSpace($val)) {
            $empty += $key
            continue
        }

        $expectedPh = Get-Placeholders ([string]$templateStrings[$key])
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