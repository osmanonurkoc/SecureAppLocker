using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using System.Threading;

namespace SecureAppLocker.Core
{
    public sealed class LanguageInfo
    {
        public string Code { get; init; } = LocalizationManager.DefaultLanguageCode;
        public string Name { get; init; } = "English";
        public string NativeName { get; init; } = "English (Default)";
        public string Author { get; init; } = string.Empty;
        public string Version { get; init; } = string.Empty;
        public string FilePath { get; init; } = string.Empty;
        public bool IsBuiltIn { get; init; }

        public string DisplayName =>
            IsBuiltIn
                ? NativeName
                : (!string.IsNullOrWhiteSpace(Name) && !Name.Equals(NativeName, StringComparison.OrdinalIgnoreCase)
                    ? $"{NativeName} ({Name})"
                    : NativeName);
    }

    public static class LocalizationManager
    {
        public const string DefaultLanguageCode = "en";

        private static readonly object _syncLock = new();
        private static readonly JsonSerializerOptions _jsonOptions = new()
        {
            TypeInfoResolver = new DefaultJsonTypeInfoResolver(),
            PropertyNameCaseInsensitive = true,
            ReadCommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true
        };

        private static Dictionary<string, string> _strings = new(StringComparer.OrdinalIgnoreCase);

        public static string CurrentLanguageCode { get; private set; } = DefaultLanguageCode;
        public static LanguageInfo CurrentLanguage { get; private set; } = CreateDefaultLanguageInfo();

        public static event EventHandler? LanguageChanged;

        public static string GetLanguagesDirectory() =>
            Path.Combine(AppContext.BaseDirectory, "Languages");

        public static string EnsureLanguagesDirectory()
        {
            string dir = GetLanguagesDirectory();
            if (!Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }
            return dir;
        }

        public static string NormalizeCode(string? code)
        {
            if (string.IsNullOrWhiteSpace(code))
                return DefaultLanguageCode;

            var sb = new StringBuilder(code.Length);
            foreach (char c in code.Trim())
            {
                if (char.IsLetterOrDigit(c) || c == '-' || c == '_')
                {
                    sb.Append(char.ToLowerInvariant(c));
                }
            }

            return sb.Length > 0 ? sb.ToString() : DefaultLanguageCode;
        }

        public static List<LanguageInfo> GetAvailableLanguages()
        {
            var result = new List<LanguageInfo> { CreateDefaultLanguageInfo() };
            string dir = GetLanguagesDirectory();
            if (!Directory.Exists(dir))
                return result;

            var seenCodes = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { DefaultLanguageCode };
            var external = new List<LanguageInfo>();

            foreach (string filePath in Directory.EnumerateFiles(dir, "*.json", SearchOption.TopDirectoryOnly))
            {
                string fileName = Path.GetFileName(filePath);
                if (fileName.EndsWith(".template.json", StringComparison.OrdinalIgnoreCase))
                    continue;

                var info = TryReadLanguageInfo(filePath);
                if (info == null || !seenCodes.Add(info.Code))
                    continue;

                external.Add(info);
            }

            external.Sort((a, b) => string.Compare(a.NativeName, b.NativeName, StringComparison.OrdinalIgnoreCase));
            result.AddRange(external);
            return result;
        }

        public static bool LoadLanguage(string? languageCode, bool forceReload = false)
        {
            string normalized = NormalizeCode(languageCode);
            bool changed = false;
            bool loadedSuccessfully = true;

            lock (_syncLock)
            {
                if (!forceReload && normalized.Equals(CurrentLanguageCode, StringComparison.OrdinalIgnoreCase))
                    return true;

                if (normalized.Equals(DefaultLanguageCode, StringComparison.OrdinalIgnoreCase))
                {
                    Volatile.Write(ref _strings, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));
                    changed = forceReload || !CurrentLanguageCode.Equals(DefaultLanguageCode, StringComparison.OrdinalIgnoreCase);
                    CurrentLanguageCode = DefaultLanguageCode;
                    CurrentLanguage = CreateDefaultLanguageInfo();
                }
                else
                {
                    string? filePath = ResolveLanguageFilePath(normalized);
                    if (filePath != null && TryLoadLanguageFile(filePath, normalized, out var info, out var loadedStrings))
                    {
                        Volatile.Write(ref _strings, loadedStrings);
                        changed = true;
                        CurrentLanguageCode = info.Code;
                        CurrentLanguage = info;
                    }
                    else
                    {
                        Volatile.Write(ref _strings, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));
                        changed = forceReload || !CurrentLanguageCode.Equals(DefaultLanguageCode, StringComparison.OrdinalIgnoreCase);
                        CurrentLanguageCode = DefaultLanguageCode;
                        CurrentLanguage = CreateDefaultLanguageInfo();
                        loadedSuccessfully = false;
                    }
                }
            }

            if (changed)
            {
                LanguageChanged?.Invoke(null, EventArgs.Empty);
            }

            return loadedSuccessfully;
        }

        public static string T(string key, string fallback)
        {
            if (string.IsNullOrEmpty(key))
                return fallback;

            var map = Volatile.Read(ref _strings);
            if (map.TryGetValue(key, out string? value) && !string.IsNullOrEmpty(value))
                return value;

            return fallback;
        }

        public static string F(string key, string fallback, params object?[] args)
        {
            string template = T(key, fallback);
            try
            {
                return string.Format(template, args);
            }
            catch (FormatException)
            {
                try
                {
                    return string.Format(fallback, args);
                }
                catch (FormatException)
                {
                    return fallback;
                }
            }
        }

        private static LanguageInfo CreateDefaultLanguageInfo() => new()
        {
            Code = DefaultLanguageCode,
            Name = "English",
            NativeName = "English (Default)",
            Author = "Built-in",
            IsBuiltIn = true
        };

        private static string? ResolveLanguageFilePath(string normalizedCode)
        {
            string dir = GetLanguagesDirectory();
            if (!Directory.Exists(dir))
                return null;

            string directPath = Path.Combine(dir, $"{normalizedCode}.json");
            if (File.Exists(directPath))
                return directPath;

            foreach (var lang in GetAvailableLanguages())
            {
                if (!lang.IsBuiltIn && lang.Code.Equals(normalizedCode, StringComparison.OrdinalIgnoreCase))
                    return lang.FilePath;
            }

            return null;
        }

        private static LanguageInfo? TryReadLanguageInfo(string filePath)
        {
            try
            {
                string json = File.ReadAllText(filePath, Encoding.UTF8);
                var model = JsonSerializer.Deserialize<LanguageFileModel>(json, _jsonOptions);
                if (model == null)
                    return null;

                string fallbackCode = NormalizeCode(Path.GetFileNameWithoutExtension(filePath));
                string code = NormalizeCode(string.IsNullOrWhiteSpace(model.Meta?.Code) ? fallbackCode : model.Meta.Code);
                if (code.Equals(DefaultLanguageCode, StringComparison.OrdinalIgnoreCase))
                    return null;

                string name = (model.Meta?.Name ?? string.Empty).Trim();
                string nativeName = (model.Meta?.NativeName ?? string.Empty).Trim();
                if (string.IsNullOrWhiteSpace(nativeName))
                    nativeName = string.IsNullOrWhiteSpace(name) ? code : name;
                if (string.IsNullOrWhiteSpace(name))
                    name = nativeName;

                return new LanguageInfo
                {
                    Code = code,
                    Name = name,
                    NativeName = nativeName,
                    Author = (model.Meta?.Author ?? string.Empty).Trim(),
                    Version = (model.Meta?.Version ?? string.Empty).Trim(),
                    FilePath = filePath,
                    IsBuiltIn = false
                };
            }
            catch
            {
                return null;
            }
        }

        private static bool TryLoadLanguageFile(
            string filePath,
            string fallbackCode,
            out LanguageInfo info,
            out Dictionary<string, string> strings)
        {
            info = CreateDefaultLanguageInfo();
            strings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                string json = File.ReadAllText(filePath, Encoding.UTF8);
                var model = JsonSerializer.Deserialize<LanguageFileModel>(json, _jsonOptions);
                if (model == null)
                    return false;

                string code = NormalizeCode(string.IsNullOrWhiteSpace(model.Meta?.Code) ? fallbackCode : model.Meta.Code);
                string name = (model.Meta?.Name ?? string.Empty).Trim();
                string nativeName = (model.Meta?.NativeName ?? string.Empty).Trim();
                if (string.IsNullOrWhiteSpace(nativeName))
                    nativeName = string.IsNullOrWhiteSpace(name) ? code : name;
                if (string.IsNullOrWhiteSpace(name))
                    name = nativeName;

                info = new LanguageInfo
                {
                    Code = code,
                    Name = name,
                    NativeName = nativeName,
                    Author = (model.Meta?.Author ?? string.Empty).Trim(),
                    Version = (model.Meta?.Version ?? string.Empty).Trim(),
                    FilePath = filePath,
                    IsBuiltIn = false
                };

                if (model.Strings != null)
                {
                    foreach (var kvp in model.Strings)
                    {
                        if (!string.IsNullOrWhiteSpace(kvp.Key) && !string.IsNullOrEmpty(kvp.Value))
                        {
                            strings[kvp.Key.Trim()] = kvp.Value;
                        }
                    }
                }

                return true;
            }
            catch
            {
                return false;
            }
        }

        private sealed class LanguageFileModel
        {
            public LanguageMetaModel? Meta { get; set; }
            public Dictionary<string, string>? Strings { get; set; }
        }

        private sealed class LanguageMetaModel
        {
            public string? Code { get; set; }
            public string? Name { get; set; }
            public string? NativeName { get; set; }
            public string? Author { get; set; }
            public string? Version { get; set; }
        }
    }
}