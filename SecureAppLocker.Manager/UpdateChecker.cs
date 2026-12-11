using System;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using SecureAppLocker.Core;

namespace SecureAppLocker.Manager
{
    public sealed class UpdateCheckResult
    {
        public bool Success { get; init; }
        public bool IsUpdateAvailable { get; init; }
        public string CurrentVersion { get; init; } = string.Empty;
        public string LatestVersion { get; init; } = string.Empty;
        public string ReleaseUrl { get; init; } = string.Empty;
        public string ErrorMessage { get; init; } = string.Empty;
    }

    public static class UpdateChecker
    {
        private const string LatestReleaseApiUrl = "https://api.github.com/repos/osmanonurkoc/SecureAppLocker/releases/latest";
        private const string ReleasesFallbackUrl = "https://github.com/osmanonurkoc/SecureAppLocker/releases/latest";

        private static readonly HttpClient _httpClient = new()
        {
            Timeout = TimeSpan.FromSeconds(8)
        };

        public static async Task<UpdateCheckResult> CheckLatestReleaseAsync(string currentVersionText, CancellationToken cancellationToken = default)
        {
            string normalizedCurrentText = CleanVersionTag(currentVersionText);

            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, LatestReleaseApiUrl);
                request.Headers.UserAgent.Add(new ProductInfoHeaderValue("SecureAppLocker", string.IsNullOrEmpty(normalizedCurrentText) ? "1.0.0" : normalizedCurrentText));
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));

                using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
                if (!response.IsSuccessStatusCode)
                {
                    return new UpdateCheckResult
                    {
                        Success = false,
                        CurrentVersion = normalizedCurrentText,
                        ErrorMessage = LocalizationManager.F("Update.HttpError", "Could not check for updates (HTTP {0}).", (int)response.StatusCode)
                    };
                }

                await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
                using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);

                string tagName = doc.RootElement.TryGetProperty("tag_name", out var tagProp)
                    ? tagProp.GetString() ?? string.Empty
                    : string.Empty;

                string releaseUrl = doc.RootElement.TryGetProperty("html_url", out var urlProp)
                    ? urlProp.GetString() ?? ReleasesFallbackUrl
                    : ReleasesFallbackUrl;

                string latestVersionText = CleanVersionTag(tagName);

                if (!TryParseNormalizedVersion(normalizedCurrentText, out var currentVer) ||
                    !TryParseNormalizedVersion(latestVersionText, out var latestVer))
                {
                    return new UpdateCheckResult
                    {
                        Success = false,
                        CurrentVersion = normalizedCurrentText,
                        ErrorMessage = LocalizationManager.T("Update.ParseError", "Failed to parse version information from GitHub.")
                    };
                }

                return new UpdateCheckResult
                {
                    Success = true,
                    IsUpdateAvailable = latestVer > currentVer,
                    CurrentVersion = normalizedCurrentText,
                    LatestVersion = latestVersionText,
                    ReleaseUrl = releaseUrl
                };
            }
            catch (TaskCanceledException)
            {
                return new UpdateCheckResult
                {
                    Success = false,
                    CurrentVersion = normalizedCurrentText,
                    ErrorMessage = LocalizationManager.T("Update.TimeoutError", "Update check timed out.")
                };
            }
            catch (Exception)
            {
                return new UpdateCheckResult
                {
                    Success = false,
                    CurrentVersion = normalizedCurrentText,
                    ErrorMessage = LocalizationManager.T("Update.NetworkError", "Unable to reach GitHub. Check your internet connection.")
                };
            }
        }

        private static string CleanVersionTag(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
                return string.Empty;

            string cleaned = raw.Trim();
            if (cleaned.StartsWith('v') || cleaned.StartsWith('V'))
                cleaned = cleaned.Substring(1);

            int suffixIndex = cleaned.IndexOfAny(new[] { '-', '+' });
            if (suffixIndex >= 0)
                cleaned = cleaned.Substring(0, suffixIndex);

            return cleaned.Trim();
        }

        private static bool TryParseNormalizedVersion(string versionText, out Version normalized)
        {
            normalized = new Version(0, 0, 0, 0);
            if (!Version.TryParse(versionText, out var parsed) || parsed == null)
                return false;

            normalized = new Version(
                Math.Max(0, parsed.Major),
                Math.Max(0, parsed.Minor),
                Math.Max(0, parsed.Build),
                Math.Max(0, parsed.Revision));
            return true;
        }
    }
}