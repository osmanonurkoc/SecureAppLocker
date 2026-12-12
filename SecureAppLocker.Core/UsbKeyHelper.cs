using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecureAppLocker.Core
{
    public sealed class UsbDriveInfo
    {
        public string RootPath { get; set; } = string.Empty;
        public string VolumeLabel { get; set; } = string.Empty;
        public string VolumeGuid { get; set; } = string.Empty;
        public string HardwareId { get; set; } = string.Empty;
        public string DisplayName { get; set; } = string.Empty;
    }

    public static class UsbKeyHelper
    {
        public const string KeyFileName = ".salkey";
        public const string KeyringFileName = ".salkeys";
        private const int KeySizeBytes = 32;

        private static readonly JsonSerializerOptions KeyringJsonOptions = new()
        {
            TypeInfoResolver = new System.Text.Json.Serialization.Metadata.DefaultJsonTypeInfoResolver(),
            PropertyNameCaseInsensitive = true,
            WriteIndented = false
        };

        private sealed class UsbKeyringFile
        {
            [JsonPropertyName("version")]
            public int Version { get; set; } = 1;

            [JsonPropertyName("entries")]
            public List<UsbKeyringEntry> Entries { get; set; } = new();
        }

        private sealed class UsbKeyringEntry
        {
            [JsonPropertyName("id")]
            public string Id { get; set; } = string.Empty;

            [JsonPropertyName("key")]
            public string Key { get; set; } = string.Empty;
        }

        private const uint FileShareRead = 0x00000001;
        private const uint FileShareWrite = 0x00000002;
        private const uint OpenExisting = 3;
        private const uint IoctlStorageQueryProperty = 0x002D1400;
        private const uint IoctlStorageGetDeviceNumber = 0x002D1080;
        private const int BusTypeUsb = 7;
        private static readonly IntPtr InvalidHandleValue = new IntPtr(-1);

        [StructLayout(LayoutKind.Sequential)]
        private struct STORAGE_PROPERTY_QUERY
        {
            public uint PropertyId;
            public uint QueryType;
            public byte AdditionalParameters;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct STORAGE_DEVICE_NUMBER
        {
            public uint DeviceType;
            public uint DeviceNumber;
            public uint PartitionNumber;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumeNameForVolumeMountPointW(
            string lpszVolumeMountPoint,
            StringBuilder lpszVolumeName,
            uint cchBufferLength);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(
            IntPtr hDevice,
            uint dwIoControlCode,
            ref STORAGE_PROPERTY_QUERY lpInBuffer,
            uint nInBufferSize,
            [Out] byte[] lpOutBuffer,
            uint nOutBufferSize,
            out uint lpBytesReturned,
            IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(
            IntPtr hDevice,
            uint dwIoControlCode,
            IntPtr lpInBuffer,
            uint nInBufferSize,
            out STORAGE_DEVICE_NUMBER lpOutBuffer,
            uint nOutBufferSize,
            out uint lpBytesReturned,
            IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static List<UsbDriveInfo> GetConnectedUsbDrives()
        {
            var result = new List<UsbDriveInfo>();
            string systemRoot = Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\";

            foreach (var drive in DriveInfo.GetDrives())
            {
                try
                {
                    if (!drive.IsReady)
                        continue;

                    if (drive.DriveType != DriveType.Removable && drive.DriveType != DriveType.Fixed)
                        continue;

                    if (drive.Name.Equals(systemRoot, StringComparison.OrdinalIgnoreCase))
                        continue;

                    bool hasDescriptor = TryGetStorageDescriptor(drive.Name, out int busType, out string hardwareId);
                    bool isUsbBus = hasDescriptor && busType == BusTypeUsb;

                    if (!isUsbBus && drive.DriveType != DriveType.Removable)
                        continue;

                    if (!TryGetVolumeGuid(drive.Name, out string volumeGuid))
                        continue;

                    if (string.IsNullOrWhiteSpace(hardwareId))
                        hardwareId = "REMOVABLE-UNKNOWN";

                    string label = string.IsNullOrWhiteSpace(drive.VolumeLabel) ? "USB Drive" : drive.VolumeLabel.Trim();
                    string driveLetter = drive.Name.TrimEnd('\\');

                    result.Add(new UsbDriveInfo
                    {
                        RootPath = drive.Name,
                        VolumeLabel = label,
                        VolumeGuid = volumeGuid,
                        HardwareId = hardwareId,
                        DisplayName = $"{label} ({driveLetter})"
                    });
                }
                catch
                {
                }
            }

            result.Sort((a, b) => string.Compare(a.RootPath, b.RootPath, StringComparison.OrdinalIgnoreCase));
            return result;
        }

        public static UsbKeyRule ProvisionUsbKey(UsbDriveInfo drive, string customLabel, IEnumerable<string>? replacedRuleIds = null)
        {
            byte[] keyBytes = RandomNumberGenerator.GetBytes(KeySizeBytes);
            string ruleId = Guid.NewGuid().ToString("N");
            string keyringPath = Path.Combine(drive.RootPath, KeyringFileName);

            var keyring = TryReadKeyring(keyringPath) ?? new UsbKeyringFile();
            keyring.Entries ??= new List<UsbKeyringEntry>();

            if (replacedRuleIds != null)
            {
                var toRemove = new HashSet<string>(replacedRuleIds, StringComparer.OrdinalIgnoreCase);
                keyring.Entries.RemoveAll(e => string.IsNullOrWhiteSpace(e.Id) || toRemove.Contains(e.Id));
            }

            keyring.Entries.Add(new UsbKeyringEntry
            {
                Id = ruleId,
                Key = Convert.ToBase64String(keyBytes)
            });

            WriteKeyring(keyringPath, keyring);

            string hash = ComputeKeyHash(keyBytes, drive.HardwareId, drive.VolumeGuid);
            string label = string.IsNullOrWhiteSpace(customLabel) ? drive.DisplayName : customLabel.Trim();

            return new UsbKeyRule
            {
                Id = ruleId,
                Label = label,
                HardwareId = drive.HardwareId,
                VolumeGuid = drive.VolumeGuid,
                KeyHash = hash,
                AddedAtUtc = DateTime.UtcNow
            };
        }

        public static bool HasLegacyKeyFileOnDrive(string volumeGuid)
        {
            if (string.IsNullOrWhiteSpace(volumeGuid))
                return false;

            foreach (var drive in GetConnectedUsbDrives())
            {
                if (!drive.VolumeGuid.Equals(volumeGuid, StringComparison.OrdinalIgnoreCase))
                    continue;

                string legacyPath = Path.Combine(drive.RootPath, KeyFileName);
                return File.Exists(legacyPath);
            }

            return false;
        }

        public static void TryRemoveKeyEntryFromDrive(string volumeGuid, string ruleId, bool deleteLegacyFile = false)
        {
            if (string.IsNullOrWhiteSpace(volumeGuid))
                return;

            foreach (var drive in GetConnectedUsbDrives())
            {
                if (!drive.VolumeGuid.Equals(volumeGuid, StringComparison.OrdinalIgnoreCase))
                    continue;

                try
                {
                    if (!string.IsNullOrWhiteSpace(ruleId))
                    {
                        string keyringPath = Path.Combine(drive.RootPath, KeyringFileName);
                        var keyring = TryReadKeyring(keyringPath);
                        if (keyring != null)
                        {
                            int removed = keyring.Entries.RemoveAll(e =>
                                string.IsNullOrWhiteSpace(e.Id) ||
                                e.Id.Equals(ruleId, StringComparison.OrdinalIgnoreCase));

                            if (removed > 0)
                            {
                                WriteKeyring(keyringPath, keyring);
                            }
                        }
                    }

                    if (deleteLegacyFile)
                    {
                        TryDeleteFile(Path.Combine(drive.RootPath, KeyFileName));
                    }
                }
                catch
                {
                }
            }
        }

        public static bool TryFindAuthorizedUsb(
            IEnumerable<UsbKeyRule> registeredKeys,
            out UsbKeyRule? matchedRule,
            out string keyFilePath)
        {
            matchedRule = null;
            keyFilePath = string.Empty;

            var keyList = new List<UsbKeyRule>();
            foreach (var k in registeredKeys)
            {
                if (k != null && !string.IsNullOrWhiteSpace(k.VolumeGuid) && !string.IsNullOrWhiteSpace(k.KeyHash))
                    keyList.Add(k);
            }

            if (keyList.Count == 0)
                return false;

            foreach (var drive in GetConnectedUsbDrives())
            {
                var matchingRules = new List<UsbKeyRule>();
                foreach (var rule in keyList)
                {
                    if (drive.VolumeGuid.Equals(rule.VolumeGuid, StringComparison.OrdinalIgnoreCase) &&
                        drive.HardwareId.Equals(rule.HardwareId, StringComparison.OrdinalIgnoreCase))
                    {
                        matchingRules.Add(rule);
                    }
                }

                if (matchingRules.Count == 0)
                    continue;

                string keyringPath = Path.Combine(drive.RootPath, KeyringFileName);
                var keyring = TryReadKeyring(keyringPath);
                if (keyring != null && keyring.Entries.Count > 0)
                {
                    foreach (var rule in matchingRules)
                    {
                        if (string.IsNullOrWhiteSpace(rule.Id))
                            continue;

                        foreach (var entry in keyring.Entries)
                        {
                            if (!entry.Id.Equals(rule.Id, StringComparison.OrdinalIgnoreCase))
                                continue;

                            byte[]? entryKeyBytes = TryDecodeKeyBytes(entry.Key);
                            if (entryKeyBytes == null)
                                continue;

                            string computedHash = ComputeKeyHash(entryKeyBytes, drive.HardwareId, drive.VolumeGuid);
                            if (VerifyHashConstantTime(computedHash, rule.KeyHash))
                            {
                                matchedRule = rule;
                                keyFilePath = keyringPath;
                                return true;
                            }
                        }
                    }
                }

                string legacyPath = Path.Combine(drive.RootPath, KeyFileName);
                if (!File.Exists(legacyPath))
                    continue;

                byte[]? legacyKeyBytes = TryReadKeyFile(legacyPath);
                if (legacyKeyBytes == null)
                    continue;

                foreach (var rule in matchingRules)
                {
                    string computedHash = ComputeKeyHash(legacyKeyBytes, drive.HardwareId, drive.VolumeGuid);
                    if (VerifyHashConstantTime(computedHash, rule.KeyHash))
                    {
                        matchedRule = rule;
                        keyFilePath = legacyPath;
                        return true;
                    }
                }
            }

            return false;
        }

        public static string ComputeKeyHash(byte[] keyBytes, string hardwareId, string volumeGuid)
        {
            byte[] metadata = Encoding.UTF8.GetBytes(
                $"SAL-USB-V1|{hardwareId.Trim().ToUpperInvariant()}|{volumeGuid.Trim().ToUpperInvariant()}");
            byte[] combined = new byte[keyBytes.Length + metadata.Length];
            Buffer.BlockCopy(keyBytes, 0, combined, 0, keyBytes.Length);
            Buffer.BlockCopy(metadata, 0, combined, keyBytes.Length, metadata.Length);

            return Convert.ToBase64String(SHA256.HashData(combined));
        }

        private static byte[]? TryReadKeyFile(string path)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                if (fs.Length != KeySizeBytes)
                    return null;

                byte[] buffer = new byte[KeySizeBytes];
                fs.ReadExactly(buffer);
                return buffer;
            }
            catch
            {
                return null;
            }
        }

        private static UsbKeyringFile? TryReadKeyring(string path)
        {
            try
            {
                if (!File.Exists(path))
                    return null;

                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(fs, Encoding.UTF8);
                string json = reader.ReadToEnd();
                if (string.IsNullOrWhiteSpace(json))
                    return null;

                var keyring = JsonSerializer.Deserialize<UsbKeyringFile>(json, KeyringJsonOptions);
                return keyring?.Entries != null ? keyring : null;
            }
            catch
            {
                return null;
            }
        }

        private static void WriteKeyring(string keyringPath, UsbKeyringFile keyring)
        {
            if (keyring.Entries == null || keyring.Entries.Count == 0)
            {
                TryDeleteFile(keyringPath);
                return;
            }

            string json = JsonSerializer.Serialize(keyring, KeyringJsonOptions);
            string tempPath = keyringPath + ".tmp";

            TryDeleteFile(tempPath);
            File.WriteAllText(tempPath, json, Encoding.UTF8);

            if (File.Exists(keyringPath))
            {
                File.SetAttributes(keyringPath, FileAttributes.Normal);
            }

            File.Move(tempPath, keyringPath, overwrite: true);
            File.SetAttributes(keyringPath, FileAttributes.Hidden | FileAttributes.System);
        }

        private static void TryDeleteFile(string path)
        {
            if (!File.Exists(path))
                return;

            File.SetAttributes(path, FileAttributes.Normal);
            File.Delete(path);
        }

        private static byte[]? TryDecodeKeyBytes(string? base64)
        {
            if (string.IsNullOrWhiteSpace(base64))
                return null;

            try
            {
                byte[] bytes = Convert.FromBase64String(base64);
                return bytes.Length == KeySizeBytes ? bytes : null;
            }
            catch
            {
                return null;
            }
        }

        private static bool VerifyHashConstantTime(string computedBase64, string expectedBase64)
        {
            try
            {
                byte[] a = Convert.FromBase64String(computedBase64);
                byte[] b = Convert.FromBase64String(expectedBase64);
                return CryptographicOperations.FixedTimeEquals(a, b);
            }
            catch
            {
                return false;
            }
        }

        private static bool TryGetVolumeGuid(string rootPath, out string volumeGuid)
        {
            volumeGuid = string.Empty;
            string mountPoint = rootPath.EndsWith("\\", StringComparison.Ordinal) ? rootPath : rootPath + "\\";
            var sb = new StringBuilder(64);

            if (!GetVolumeNameForVolumeMountPointW(mountPoint, sb, (uint)sb.Capacity))
                return false;

            string raw = sb.ToString().Trim();
            int start = raw.IndexOf('{');
            int end = raw.IndexOf('}');
            volumeGuid = (start >= 0 && end > start)
                ? raw.Substring(start, end - start + 1).ToUpperInvariant()
                : raw.ToUpperInvariant();

            return !string.IsNullOrWhiteSpace(volumeGuid);
        }

        private static bool TryGetStorageDescriptor(string rootPath, out int busType, out string hardwareId)
        {
            string volumeDevice = @"\\.\" + rootPath.TrimEnd('\\');
            if (QueryStorageDescriptor(volumeDevice, out busType, out hardwareId))
                return true;

            if (TryGetPhysicalDriveNumber(volumeDevice, out uint deviceNumber))
            {
                string physicalPath = $@"\\.\PhysicalDrive{deviceNumber}";
                if (QueryStorageDescriptor(physicalPath, out busType, out hardwareId))
                    return true;
            }

            busType = 0;
            hardwareId = string.Empty;
            return false;
        }

        private static bool TryGetPhysicalDriveNumber(string volumeDevice, out uint deviceNumber)
        {
            deviceNumber = 0;
            IntPtr hVolume = CreateFileW(volumeDevice, 0, FileShareRead | FileShareWrite, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
            if (hVolume == IntPtr.Zero || hVolume == InvalidHandleValue)
                return false;

            try
            {
                bool ok = DeviceIoControl(
                    hVolume,
                    IoctlStorageGetDeviceNumber,
                    IntPtr.Zero,
                    0,
                    out STORAGE_DEVICE_NUMBER devNum,
                    (uint)Marshal.SizeOf<STORAGE_DEVICE_NUMBER>(),
                    out _,
                    IntPtr.Zero);

                if (ok)
                {
                    deviceNumber = devNum.DeviceNumber;
                    return true;
                }
            }
            finally
            {
                CloseHandle(hVolume);
            }

            return false;
        }

        private static bool QueryStorageDescriptor(string devicePath, out int busType, out string hardwareId)
        {
            busType = 0;
            hardwareId = string.Empty;

            IntPtr hDevice = CreateFileW(devicePath, 0, FileShareRead | FileShareWrite, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
            if (hDevice == IntPtr.Zero || hDevice == InvalidHandleValue)
                return false;

            try
            {
                var query = new STORAGE_PROPERTY_QUERY
                {
                    PropertyId = 0,
                    QueryType = 0
                };

                byte[] outBuffer = new byte[1024];
                bool ok = DeviceIoControl(
                    hDevice,
                    IoctlStorageQueryProperty,
                    ref query,
                    (uint)Marshal.SizeOf<STORAGE_PROPERTY_QUERY>(),
                    outBuffer,
                    (uint)outBuffer.Length,
                    out uint bytesReturned,
                    IntPtr.Zero);

                if (!ok || bytesReturned < 36)
                    return false;

                int vendorOffset = BitConverter.ToInt32(outBuffer, 12);
                int productOffset = BitConverter.ToInt32(outBuffer, 16);
                int serialOffset = BitConverter.ToInt32(outBuffer, 24);
                busType = BitConverter.ToInt32(outBuffer, 28);

                string vendor = ReadNullTerminatedAscii(outBuffer, vendorOffset, (int)bytesReturned);
                string product = ReadNullTerminatedAscii(outBuffer, productOffset, (int)bytesReturned);
                string serial = ReadNullTerminatedAscii(outBuffer, serialOffset, (int)bytesReturned);

                hardwareId = $"{vendor}|{product}|{serial}".ToUpperInvariant();
                return true;
            }
            finally
            {
                CloseHandle(hDevice);
            }
        }

        private static string ReadNullTerminatedAscii(byte[] buffer, int offset, int maxLength)
        {
            if (offset <= 0 || offset >= maxLength)
                return string.Empty;

            int end = offset;
            while (end < maxLength && buffer[end] != 0)
                end++;

            return Encoding.ASCII.GetString(buffer, offset, end - offset).Trim();
        }
    }
}