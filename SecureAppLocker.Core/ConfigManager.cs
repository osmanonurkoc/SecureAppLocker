using System;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace SecureAppLocker.Core
{
    public static class ConfigManager
    {

        public static readonly System.Text.Json.JsonSerializerOptions JsonOptions = new System.Text.Json.JsonSerializerOptions
        {
            TypeInfoResolver = new System.Text.Json.Serialization.Metadata.DefaultJsonTypeInfoResolver(),
            WriteIndented = false
        };

        public static string GetConfigFilePath()
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string appFolder = Path.Combine(programData, "SecureAppLocker");
            
            if (!Directory.Exists(appFolder))
            {
                Directory.CreateDirectory(appFolder);
            }
            
            return Path.Combine(appFolder, "config.dat");
        }

        public static string GetLockoutFilePath()
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string appFolder = Path.Combine(programData, "SecureAppLocker");

            if (!Directory.Exists(appFolder))
            {
                Directory.CreateDirectory(appFolder);
            }

            return Path.Combine(appFolder, "lockout.dat");
        }

        public static void EnforceSecurityACLs()
        {
            try
            {
                using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
                var principal = new System.Security.Principal.WindowsPrincipal(identity);
                bool isSystemOrAdmin = principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator) || 
                                       principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.SystemOperator) ||
                                       identity.IsSystem;

                if (!isSystemOrAdmin)
                {
                    // If not running elevated or as SYSTEM, we cannot manipulate ACLs. Return gracefully.
                    return;
                }

                string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                string appFolder = Path.Combine(programData, "SecureAppLocker");
                string configFile = Path.Combine(appFolder, "config.dat");

                if (!Directory.Exists(appFolder))
                    Directory.CreateDirectory(appFolder);

                // Directory Security using .NET 8 extensions
                var dInfo = new DirectoryInfo(appFolder);
                var dSecurity = dInfo.GetAccessControl();
                dSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

                var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

                dSecurity.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                dSecurity.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                
                dInfo.SetAccessControl(dSecurity);

                // File Security
                if (File.Exists(configFile))
                {
                    var fInfo = new FileInfo(configFile);
                    var fSecurity = fInfo.GetAccessControl();
                    fSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                    fSecurity.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
                    fSecurity.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, AccessControlType.Allow));
                    fInfo.SetAccessControl(fSecurity);
                }
            }
            catch (UnauthorizedAccessException)
            {
                // Gracefully degrade if somehow permissions are strictly blocked despite elevation
            }
        }

        public static LockerConfig LoadConfig()
        {
            string configPath = GetConfigFilePath();

            if (!File.Exists(configPath))
            {
                return CreateDefaultConfig(configPath);
            }

            for (int attempt = 0; attempt < 3; attempt++)
            {
                try
                {
                    using var fs = new FileStream(configPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    using var reader = new StreamReader(fs, Encoding.UTF8);
                    string json = reader.ReadToEnd();

                    var config = JsonSerializer.Deserialize<LockerConfig>(json, JsonOptions);
                    if (config != null && !string.IsNullOrEmpty(config.MasterPasswordHash))
                    {
                        config.MaxFailedAttempts = Math.Clamp(config.MaxFailedAttempts, 3, 20);
                        config.LockoutDurationMinutes = Math.Clamp(config.LockoutDurationMinutes, 1, 60);
                        return config;
                    }
                    break;
                }
                catch (IOException) when (attempt < 2)
                {
                    Thread.Sleep(100);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Error loading config: {ex.Message}");
                    break;
                }
            }

            return new LockerConfig();
        }

        public static void SaveConfigLocal(LockerConfig config)
        {
            string path = GetConfigFilePath();
            string json = System.Text.Json.JsonSerializer.Serialize(config, JsonOptions);

            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            // CRITICAL: Strip Read-Only or Hidden attributes if they exist to prevent UnauthorizedAccessException
            if (File.Exists(path))
            {
                var attributes = File.GetAttributes(path);
                if ((attributes & (FileAttributes.ReadOnly | FileAttributes.Hidden)) != 0)
                {
                    File.SetAttributes(path, attributes & ~FileAttributes.ReadOnly & ~FileAttributes.Hidden);
                }
            }

            // Safely write the contents
            string tempPath = path + ".tmp";
            File.WriteAllText(tempPath, json);
            File.Move(tempPath, path, overwrite: true);
        }

        public static async Task<bool> SaveConfigViaIPCAsync(LockerConfig config)
        {
            using var pipeClient = new NamedPipeClientStream(
                ".", 
                "SecureAppLocker_ConfigPipe", 
                PipeDirection.InOut, 
                PipeOptions.Asynchronous);
            
            // If it fails to connect within 2 seconds, it will throw a TimeoutException
            await pipeClient.ConnectAsync(2000); 

            using var reader = new StreamReader(pipeClient);
            using var writer = new StreamWriter(pipeClient) { AutoFlush = true };

            string jsonPayload = System.Text.Json.JsonSerializer.Serialize(config, JsonOptions);
            await writer.WriteLineAsync($"UPDATE_CONFIG|{jsonPayload}");
            
            string? response = await reader.ReadLineAsync();
            
            if (response == "SUCCESS")
            {
                return true;
            }
            
            throw new Exception($"Server rejected the config. Response: {response ?? "NULL"}");
        }

        private static LockerConfig CreateDefaultConfig(string configPath)
        {
            var defaultConfig = new LockerConfig();

            byte[] encryptedBytes = CryptoHelper.ProtectLocalData("1234");
            defaultConfig.MasterPasswordHash = Convert.ToBase64String(encryptedBytes);
            
            SaveConfigLocal(defaultConfig);
            return defaultConfig;
        }
    }
}