using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Hd2Qd.License
{
    // (1.16.0) Member packages: the paid mods' own zips, from the authors signed in here, so the
    // manager's own update check and Update button update a member's mods that its library has (members
    // only, update only, and only through the manager's own update: this plugin has no button of its
    // own and works behind it).
    // The issuer's POST /packages {renew} answers every package's newest version, each with a link
    // good for 10 minutes to the zip of the member's own site (patreon / afdian) and its SHA-256.
    // The manager calls Packages (what there is) and PackageFetch (one zip, checked).
    public static partial class Plugin
    {
        /// <summary>A package's newest version: Guid (the mod's manifest Guid, lower case), name,
        /// version ("1.266.2"), the zip's name, size and SHA-256, the link, and the issuer.</summary>
        sealed class Package
        {
            public string Guid, Name, Version, File, Hash, Url, Issuer;
            public long Size;
        }

        static readonly Regex PackageGuid = new Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\z");
        static readonly Regex PackageVersion = new Regex("^\\d{1,6}(?:\\.\\d{1,6}){1,3}\\z");
        static readonly Regex Sha256Shape = new Regex("^[0-9a-f]{64}\\z");
        const long PackageMax = 512L * 1024 * 1024;

        /// <summary>How long a list is used before it is asked again, in seconds: its links last 600.</summary>
        public static long PackagesFor = 300;

        // issuer -> (when asked, the list, or the error)
        static readonly ConcurrentDictionary<string, (long At, List<Package> List, string Error)> packagesKept =
            new ConcurrentDictionary<string, (long, List<Package>, string)>();

        /// <summary>The packages one issuer hands this computer's member: the first renew token
        /// kept here that it answers. (list, null) or (null, error): "sign_in" when none is kept,
        /// else the issuer's refusal ("not_member", ...) or "network".</summary>
        static (List<Package> List, string Error) AskPackages(string home, string issuer)
        {
            var tokens = RenewTokens(IssuerRecord(home, issuer));
            if (tokens.Count == 0) return (null, "sign_in");
            string error = null;
            foreach (var (_, token) in tokens)
            {
                var (status, body) = Post(home, issuer, "/packages", new Dictionary<string, object> { ["renew"] = token });
                if (status == 200)
                {
                    var list = new List<Package>();
                    foreach (var o in Json.List(body, "packages") ?? new List<object>())
                    {
                        var p = o as Dictionary<string, object>;
                        var pkg = new Package
                        {
                            Guid = (Json.Str(p, "guid") ?? "").ToLowerInvariant(), Name = Json.Str(p, "name"), Version = Json.Str(p, "version"),
                            File = Json.Str(p, "file"), Hash = (Json.Str(p, "hash") ?? "").ToLowerInvariant(), Url = Json.Str(p, "url"),
                            Size = Json.Long(p, "size"), Issuer = issuer,
                        };
                        if (!PackageGuid.IsMatch(pkg.Guid) || string.IsNullOrWhiteSpace(pkg.Name) || pkg.Version == null || !PackageVersion.IsMatch(pkg.Version)
                            || !SafeZipName(pkg.File) || !Sha256Shape.IsMatch(pkg.Hash) || pkg.Size <= 0 || pkg.Size > PackageMax || !LinkOf(issuer, pkg.Url))
                            continue;
                        if (!list.Any(x => x.Guid == pkg.Guid)) list.Add(pkg);
                    }
                    return (list, null);
                }
                error = status == 0 || status >= 500 ? "network" : status == 404 ? "no_packages" : Json.Str(body, "error") ?? "unknown";
            }
            return (null, error);
        }

        /// <summary>A zip's name with no folder in it, nothing Windows refuses, ending in .zip.</summary>
        static bool SafeZipName(string name) =>
            name != null && name.Length >= 5 && name.Length <= 160 && name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)
            && name.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 && name.Trim() == name && !name.StartsWith(".");

        /// <summary>A link on the issuer's own site (https; http only for a test issuer on this computer).</summary>
        static bool LinkOf(string issuer, string url) =>
            url != null && url.StartsWith(Base(issuer) + "/", StringComparison.OrdinalIgnoreCase);

        /// <summary>Packages of every issuer signed in here, from what was asked in the last
        /// PackagesFor seconds when fresh is false.</summary>
        static List<Package> AllPackages(string home, bool fresh)
        {
            var all = new List<Package>();
            foreach (var d in SignedIn(home))
            {
                var issuer = Json.Str(d, "issuer");
                if (TestIssuer(issuer)) continue;
                if (fresh || !packagesKept.TryGetValue(issuer, out var kept) || Now() - kept.At >= PackagesFor)
                {
                    var (list, error) = AskPackages(home, issuer);
                    kept = (Now(), list, error);
                    packagesKept[issuer] = kept;
                }
                if (kept.List != null) all.AddRange(kept.List.Where(p => !all.Any(x => x.Guid == p.Guid)));
            }
            return all;
        }

        /// <summary>What the manager asks: every member package the authors signed in here hand
        /// this member, each {guid, name, version, file, size, issuer} (guid: the mod's manifest
        /// Guid, lower case; version: "1.266.2"). Asks the issuers, at most every PackagesFor
        /// seconds; empty when no author is signed in or none answers. Blocks: never on the
        /// window's thread.</summary>
        public static List<Dictionary<string, object>> Packages(Dictionary<string, object> host) =>
            AllPackages(Home(host), false).Select(p => new Dictionary<string, object>
            {
                ["guid"] = p.Guid, ["name"] = p.Name, ["version"] = p.Version, ["file"] = p.File, ["size"] = p.Size, ["issuer"] = p.Issuer,
            }).ToList();

        /// <summary>What the manager asks: the newest zip of the mod of this manifest Guid, downloaded
        /// into folder under the name it was published with (a number added when that name is taken),
        /// its SHA-256 checked; progress gets (bytes so far, bytes in all). Its path. Throws
        /// InvalidOperationException with the reason in the host's language: no author signed in, no
        /// package of that mod for this member, the membership refused, the download cut off.
        /// Blocks: never on the window's thread.</summary>
        public static string PackageFetch(string guid, string folder, Action<long, long> progress, Dictionary<string, object> host)
        {
            string home = Home(host), lang = Words.Lang(host);
            guid = (guid ?? "").ToLowerInvariant();
            var signed = SignedIn(home).Where(d => !TestIssuer(Json.Str(d, "issuer"))).ToList();
            if (signed.Count == 0) throw new InvalidOperationException(Words.Get(lang, "pkg_sign_in"));
            string error = null;
            Package pkg = null;
            // fresh links: a kept list's may have run out
            foreach (var d in signed)
            {
                var issuer = Json.Str(d, "issuer");
                var (list, e) = AskPackages(home, issuer);
                packagesKept[issuer] = (Now(), list, e);
                pkg = list?.FirstOrDefault(p => p.Guid == guid);
                if (pkg != null) break;
                error = error ?? e;
            }
            if (pkg == null)
                throw new InvalidOperationException(error == null || error == "no_packages" ? Words.Get(lang, "pkg_none")
                    : error == "sign_in" ? Words.Get(lang, "pkg_sign_in") : ErrorWords(error, null, lang));
            Directory.CreateDirectory(folder);
            var path = Path.Combine(folder, pkg.File);
            for (int n = 2; File.Exists(path); n++)
                path = Path.Combine(folder, Path.GetFileNameWithoutExtension(pkg.File) + " (" + n + ").zip");
            var part = path + ".part";
            string hash;
            try { hash = DownloadTo(home, pkg, part, progress); }
            catch (Exception e) when (e is IOException || e is HttpRequestException || e is OperationCanceledException || e is InvalidDataException || e is UnauthorizedAccessException)
            {
                TryDeleteFile(part);
                Log(home, pkg.Issuer, "GET /package/blob " + pkg.Guid + " " + pkg.Version + ": " + e.GetType().Name + " " + e.Message);
                throw new InvalidOperationException(Words.F(lang, "pkg_download_failed", pkg.Name, e.Message));
            }
            if (hash != pkg.Hash)
            {
                TryDeleteFile(part);
                Log(home, pkg.Issuer, "GET /package/blob " + pkg.Guid + " " + pkg.Version + ": SHA-256 " + hash + ", not the listed " + pkg.Hash);
                throw new InvalidOperationException(Words.F(lang, "pkg_download_failed", pkg.Name, "SHA-256"));
            }
            File.Move(part, path);
            Log(home, pkg.Issuer, "package " + pkg.Name + " " + pkg.Version + " downloaded (" + pkg.Size + " bytes)");
            return path;
        }

        /// <summary>The zip into path, as it comes; its SHA-256. No byte for StallMs, a size other
        /// than the listed one, or an answer other than 200 throws.</summary>
        static string DownloadTo(string home, Package pkg, string path, Action<long, long> progress)
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            using (var request = new HttpRequestMessage(HttpMethod.Get, pkg.Url))
            {
                request.Headers.TryAddWithoutValidation("X-HD2QD-License", PluginVersion);
                HttpResponseMessage answer;
                using (var head = new System.Threading.CancellationTokenSource(StallMs))
                {
                    try { answer = Download.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, head.Token).GetAwaiter().GetResult(); }
                    catch (OperationCanceledException) { throw new IOException("no answer in " + StallMs / 1000.0 + " s"); }
                }
                using (var r = answer)
                {
                    if ((int)r.StatusCode != 200) throw new IOException("HTTP " + (int)r.StatusCode);
                    using (var s = r.Content.ReadAsStreamAsync().GetAwaiter().GetResult())
                    using (var file = new FileStream(path, FileMode.Create, FileAccess.Write))
                    using (var sha = SHA256.Create())
                    {
                        var buf = new byte[81920];
                        long done = 0;
                        int n;
                        while ((n = ReadOrStall(s, buf, r, done)) > 0)
                        {
                            done += n;
                            if (done > pkg.Size) throw new InvalidDataException("larger than the listed " + pkg.Size + " bytes");
                            file.Write(buf, 0, n);
                            sha.TransformBlock(buf, 0, n, null, 0);
                            progress?.Invoke(done, pkg.Size);
                        }
                        if (done != pkg.Size) throw new IOException("broke off at " + done + " of " + pkg.Size + " bytes");
                        sha.TransformFinalBlock(new byte[0], 0, 0);
                        Log(home, pkg.Issuer, "GET /package/blob " + pkg.Guid + " " + pkg.Version + " -> 200, " + done + " bytes in " + clock.ElapsedMilliseconds + " ms");
                        return string.Concat(sha.Hash.Select(b => b.ToString("x2")));
                    }
                }
            }
        }
    }
}
