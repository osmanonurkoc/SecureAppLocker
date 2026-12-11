## Summary

<!-- Describe what this pull request changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature / UI or service improvement
- [ ] Translation (new language, update, or fix)
- [ ] Documentation / Wiki
- [ ] Build / CI / Scripts

## Translation Checklist (Complete if touching `Languages/`)

- [ ] Added or updated `Languages/<code>.json` using the ISO code and updated `meta.version` to match the target app version.
- [ ] Preserved existing translator credits in `meta.author` when updating an existing language file.
- [ ] Kept format placeholders (`{0}`, `{1}`, `{1:D2}`) and `\n` escape sequences intact, and avoided raw unreviewed machine translation.
- [ ] Tested the translation live in SecureAppLocker Manager and checked that UI labels do not clip or overflow.
- [ ] Ran `powershell -ExecutionPolicy Bypass -File .\scripts\Validate-Languages.ps1` with no errors.

## Testing & Verification

<!-- Describe what you tested (e.g., build configuration, tabs/flows checked, or validation script output). -->