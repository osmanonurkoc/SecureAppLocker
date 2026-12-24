using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;

namespace SecureAppLocker.Core
{
    public class LogEntry
    {
        public DateTime Timestamp { get; set; }
        public string Action { get; set; } = string.Empty;
        public string AppName { get; set; } = string.Empty;
        public string Details { get; set; } = string.Empty;
    }

    public static class LogManager
    {
        private static readonly object _logLock = new object();

        public static string GetLogFilePath()
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string appFolder = Path.Combine(programData, "SecureAppLocker");
            return Path.Combine(appFolder, "audit.log");
        }

        public static void WriteLog(string action, string appName, string details)
        {
            lock (_logLock)
            {
                try
                {
                    string logPath = GetLogFilePath();
                    string? dir = Path.GetDirectoryName(logPath);
                    if (!string.IsNullOrEmpty(dir))
                        Directory.CreateDirectory(dir);

                    var entry = new LogEntry
                    {
                        Timestamp = DateTime.Now,
                        Action = action,
                        AppName = appName,
                        Details = details
                    };

                    string jsonLine = JsonSerializer.Serialize(entry, ConfigManager.JsonOptions);

                    using (var fs = new FileStream(logPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite))
                    using (var writer = new StreamWriter(fs))
                    {
                        writer.WriteLine(jsonLine);
                    }

                    EnforceLogSecurity(logPath);
                }
                catch { /* Fail silently to not crash the service */ }
            }
        }

        public static int PruneOldEntries(int retentionDays)
        {
            int normalizedDays = LogRetentionPolicy.Normalize(retentionDays);
            if (normalizedDays <= 0)
                return 0;

            lock (_logLock)
            {
                try
                {
                    string logPath = GetLogFilePath();
                    if (!File.Exists(logPath))
                        return 0;

                    DateTime cutoffUtc = DateTime.UtcNow.AddDays(-normalizedDays);
                    var keptLines = new List<string>();
                    int removedCount = 0;

                    using (var fs = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    using (var reader = new StreamReader(fs))
                    {
                        string? line;
                        while ((line = reader.ReadLine()) != null)
                        {
                            if (string.IsNullOrWhiteSpace(line))
                                continue;

                            try
                            {
                                var entry = JsonSerializer.Deserialize<LogEntry>(line, ConfigManager.JsonOptions);
                                if (entry != null && entry.Timestamp != default && entry.Timestamp.ToUniversalTime() < cutoffUtc)
                                {
                                    removedCount++;
                                    continue;
                                }
                            }
                            catch
                            {
                                // Preserve unparseable lines to avoid accidental data loss.
                            }

                            keptLines.Add(line);
                        }
                    }

                    if (removedCount == 0)
                        return 0;

                    if (keptLines.Count == 0)
                    {
                        DeleteOrTruncateLogLocked(logPath);
                        return removedCount;
                    }

                    string tempPath = logPath + ".tmp";
                    File.WriteAllLines(tempPath, keptLines);
                    File.Move(tempPath, logPath, overwrite: true);
                    EnforceLogSecurity(logPath);
                    return removedCount;
                }
                catch
                {
                    return 0;
                }
            }
        }

        public static bool ClearLog()
        {
            lock (_logLock)
            {
                string logPath = GetLogFilePath();
                if (!File.Exists(logPath))
                    return false;

                DeleteOrTruncateLogLocked(logPath);
                return true;
            }
        }

        private static void DeleteOrTruncateLogLocked(string logPath)
        {
            try
            {
                File.Delete(logPath);
            }
            catch (IOException)
            {
                using var fs = new FileStream(logPath, FileMode.Truncate, FileAccess.Write, FileShare.ReadWrite);
                EnforceLogSecurity(logPath);
            }
        }

        private static void EnforceLogSecurity(string path)
        {
            try
            {
                var fInfo = new FileInfo(path);
                var fSecurity = fInfo.GetAccessControl();
                
                // Protect from inheritance
                fSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

                var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

                // SYSTEM and Admins can do everything
                fSecurity.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
                fSecurity.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, AccessControlType.Allow));
                
                // Users can only READ (they can't delete the evidence)
                fSecurity.AddAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.Read, AccessControlType.Allow));
                
                fInfo.SetAccessControl(fSecurity);
            }
            catch { }
        }
    }
}