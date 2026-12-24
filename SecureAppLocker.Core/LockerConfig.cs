using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json.Serialization;

namespace SecureAppLocker.Core
{
    public static class LogRetentionPolicy
    {
        public const int KeepForever = 0;
        public const int DefaultDays = 30;
        public static readonly int[] AllowedDays = { 0, 7, 14, 30, 90 };

        public static int Normalize(int days)
        {
            if (days <= 0)
                return KeepForever;

            foreach (int allowed in AllowedDays)
            {
                if (allowed == days)
                    return days;
            }

            return DefaultDays;
        }
    }

    public static class CriticalSystemProcesses
    {
        private static readonly HashSet<string> CriticalProcessNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "explorer",
            "dwm",
            "csrss",
            "smss",
            "wininit",
            "winlogon",
            "services",
            "lsass",
            "lsaiso",
            "svchost",
            "sihost",
            "taskhostw",
            "ctfmon",
            "fontdrvhost",
            "audiodg",
            "applicationframehost",
            "shellexperiencehost",
            "startmenuexperiencehost",
            "searchhost",
            "searchapp",
            "lockapp",
            "runtimebroker",
            "textinputhost",
            "dllhost",
            "rundll32",
            "conhost",
            "spoolsv",
            "ntoskrnl",
            "system",
            "registry",
            "securityhealthservice",
            "securityhealthsystray",
            "smartscreen",
            "msiexec"
        };

        public static bool IsCritical(string? nameOrPath)
        {
            if (string.IsNullOrWhiteSpace(nameOrPath))
                return false;

            string fileName = Path.GetFileName(nameOrPath.Trim());
            if (string.IsNullOrWhiteSpace(fileName))
                return false;

            if (fileName.StartsWith("SecureAppLocker", StringComparison.OrdinalIgnoreCase))
                return true;

            string bareName = Path.GetFileNameWithoutExtension(fileName);
            return CriticalProcessNames.Contains(bareName);
        }
    }

    public static class StrictLockPolicy
    {
        public const string KeepOpen = "KeepOpen";
        public const string CloseHardeningOnly = "CloseHardeningOnly";
        public const string CloseAllStrict = "CloseAllStrict";

        public static string Normalize(string? value)
        {
            if (string.Equals(value, KeepOpen, StringComparison.OrdinalIgnoreCase))
                return KeepOpen;
            if (string.Equals(value, CloseAllStrict, StringComparison.OrdinalIgnoreCase))
                return CloseAllStrict;
            return CloseHardeningOnly;
        }
    }

    public class AppLockRule
    {
        public string Name { get; set; } = string.Empty;
        public bool IsEnabled { get; set; } = true;
        public string OriginalFileName { get; set; } = string.Empty;
        public string ProductName { get; set; } = string.Empty;
        public string ExecutablePath { get; set; } = string.Empty;
        public string LockMode { get; set; } = "Process";
        public string Aumid { get; set; } = string.Empty;
        public string PackageFamilyName { get; set; } = string.Empty;
        public string IconPath { get; set; } = string.Empty;

        [JsonIgnore]
        public bool IsStoreApp =>
            !string.IsNullOrWhiteSpace(PackageFamilyName) ||
            !string.IsNullOrWhiteSpace(Aumid);

        public string GetEffectivePackageFamilyName()
        {
            if (!string.IsNullOrWhiteSpace(PackageFamilyName))
                return PackageFamilyName.Trim();

            if (!string.IsNullOrWhiteSpace(Aumid))
            {
                int bang = Aumid.IndexOf('!');
                if (bang > 0)
                    return Aumid.Substring(0, bang).Trim();
            }

            return string.Empty;
        }

        public string GetAppKey()
        {
            string pfn = GetEffectivePackageFamilyName();
            if (!string.IsNullOrEmpty(pfn))
                return $"pfn:{pfn.ToLowerInvariant()}";

            return Path.GetFileNameWithoutExtension(Name ?? string.Empty).ToLowerInvariant();
        }
    }

    public class AuditLogEntry
    {
        public DateTime Timestamp { get; set; }
        public string AppKey { get; set; } = string.Empty;
        public string ParentProcess { get; set; } = string.Empty;
        public string CommandLine { get; set; } = string.Empty;
    }

    public class TrustedCommandRule
    {
        public string ParentProcess { get; set; } = string.Empty;
        public string CommandSnippet { get; set; } = string.Empty;
    }

    public class UsbKeyRule
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N");
        public string Label { get; set; } = string.Empty;
        public string HardwareId { get; set; } = string.Empty;
        public string VolumeGuid { get; set; } = string.Empty;
        public string KeyHash { get; set; } = string.Empty;
        public DateTime AddedAtUtc { get; set; } = DateTime.UtcNow;
    }

    public class LockerConfig
    {
        public List<AppLockRule> ProtectedApps { get; set; } = new List<AppLockRule>();
        public List<string> TrustedParents { get; set; } = new List<string>();
        
        public List<TrustedCommandRule> TrustedCommands { get; set; } = new List<TrustedCommandRule>();
        
        public string UnlockMode { get; set; } = "AppSpecific";
        public int TimeoutMinutes { get; set; } = 5;
        public int PollingIntervalMs { get; set; } = 300;
        public string MasterPasswordHash { get; set; } = string.Empty;
        public string EncryptedRecoveryCode { get; set; } = string.Empty;
        public bool IsActive { get; set; } = true;
        public bool EnableLogging { get; set; } = true;
        public bool AutoUnlockOnMatch { get; set; } = false;
        public string Language { get; set; } = "en";
        public DateTime? PausedUntilUtc { get; set; } = null;
        public List<UsbKeyRule> UsbKeys { get; set; } = new List<UsbKeyRule>();
        public bool EnableFailedAttemptLockout { get; set; } = true;
        public int MaxFailedAttempts { get; set; } = 5;
        public int LockoutDurationMinutes { get; set; } = 5;
        public bool ShowMaskedNotificationAlerts { get; set; } = true;
        public bool LockModeGuideDismissed { get; set; } = false;
        public string LockNowPolicy { get; set; } = StrictLockPolicy.CloseHardeningOnly;
        public string SessionLockPolicy { get; set; } = StrictLockPolicy.CloseHardeningOnly;
        public string UsbRemovalPolicy { get; set; } = StrictLockPolicy.CloseHardeningOnly;
        public int LogRetentionDays { get; set; } = LogRetentionPolicy.DefaultDays;
    }
}
