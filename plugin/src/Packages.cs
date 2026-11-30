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
    // manager updates a member's mods that its library has (the creator, 2026-11-30: members only;
    // 2026-12-01: update only, never a download of a mod not installed).
    // The issuer's POST /packages {renew} answers every package's newest version, each with a link
    // good for 10 minutes to the zip of the member's own site (patreon / afdian) and its SHA-256.
    // The manager calls Packages (what there is) and PackageFetch (one zip, checked); the card
    // shows the library's ones under the author's sign-in, with Update.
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

        // -- on the card -------------------------------------------------------------------

        /// <summary>A mod's version as its name or folder says it ("Super Holo HUD v1.262.0 sealed
        /// keyed (Patreon)" -> 1.262.0); null when neither does.</summary>
        static string VersionInName(string name, string path)
        {
            foreach (var s in new[] { name, path != null ? Path.GetFileName(path.TrimEnd('\\', '/')) : null })
            {
                var m = s == null ? null : Regex.Match(s, "(?:^|[\\s_(-])[vV](\\d{1,6}(?:\\.\\d{1,6}){1,3})(?![\\d.])");
                if (m != null && m.Success) return m.Groups[1].Value;
            }
            return null;
        }

        /// <summary>-1, 0 or 1 as version a is older, the same or newer than b.</summary>
        static int CompareVersions(string a, string b)
        {
            var x = a.Split('.').Select(long.Parse).ToArray();
            var y = b.Split('.').Select(long.Parse).ToArray();
            for (int i = 0; i < Math.Max(x.Length, y.Length); i++)
            {
                long p = i < x.Length ? x[i] : 0, q = i < y.Length ? y[i] : 0;
                if (p != q) return p < q ? -1 : 1;
            }
            return 0;
        }

        /// <summary>The library's mod of a manifest Guid: {name, path, version}; the newest when it
        /// has several; null when none.</summary>
        static (string Name, string Path, string Version)? InLibraryOf(Dictionary<string, object> host, string guid)
        {
            (string, string, string)? best = null;
            foreach (var m in LibraryOf(host))
            {
                var path = Json.Str(m, "path");
                // a member mod only: a build of the same mod for another game (HellForge) shares the Guid
                if (path == null || !string.Equals(ManifestGuid(path), guid, StringComparison.OrdinalIgnoreCase) || Declaration(path) == null) continue;
                var v = VersionInName(Json.Str(m, "name"), path);
                if (best == null || (v != null && (best.Value.Item3 == null || CompareVersions(v, best.Value.Item3) > 0))) best = (Json.Str(m, "name"), path, v);
            }
            return best;
        }

        static string ManifestGuid(string folder)
        {
            try
            {
                var p = Path.Combine(folder, "manifest.json");
                return File.Exists(p) ? Json.Str(Json.Parse(File.ReadAllText(p)) as Dictionary<string, object>, "Guid") : null;
            }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException || e is FormatException || e is ArgumentException) { return null; }
        }

        /// <summary>The issuer's packages as the card last saw them; null when not asked yet (then
        /// asked in the background, and the card drawn again).</summary>
        static List<Package> PackagesOnCard(string issuer, Dictionary<string, object> host)
        {
            if (packagesKept.TryGetValue(issuer, out var kept) && Now() - kept.At < PackagesFor) return kept.List ?? new List<Package>();
            if (packagesAsking.TryAdd(issuer, true))
            {
                string home = Home(host);
                System.Threading.Tasks.Task.Run(() =>
                {
                    try
                    {
                        var (list, error) = AskPackages(home, issuer);
                        packagesKept[issuer] = (Now(), list, error);
                        RefreshFromWorker(host);
                    }
                    catch (Exception x) when (x is IOException || x is UnauthorizedAccessException || x is CryptographicException) { }
                    finally { packagesAsking.TryRemove(issuer, out _); }
                });
            }
            return kept.List;
        }

        static readonly ConcurrentDictionary<string, bool> packagesAsking = new ConcurrentDictionary<string, bool>();

        /// <summary>The package being updated from the card, by Guid, and how far.</summary>
        static readonly ConcurrentDictionary<string, int> packageBusy = new ConcurrentDictionary<string, int>();

        /// <summary>The card's lines and buttons for one signed-in author's member mods that the
        /// library has: an older one (Update, when the manager can put a zip in a mod's place) or
        /// the newest. A mod the library lacks is not offered: the card updates, it does not
        /// install (the user, 2026-12-01).</summary>
        static void PackageLines(Card card, string issuer, Dictionary<string, object> host, string lang)
        {
            var list = PackagesOnCard(issuer, host);
            if (list == null || list.Count == 0) return;
            var replace = host.TryGetValue("replace_in_library", out var rf) ? rf as Func<string, string, string> : null;
            foreach (var p in list)
            {
                var have = InLibraryOf(host, p.Guid);
                if (have == null) continue;
                if (packageBusy.TryGetValue(p.Guid, out var pct))
                {
                    card.About.Add(Words.F(lang, pct < 0 ? "pkg_adding" : "pkg_downloading", p.Name + " v" + p.Version, Math.Max(0, pct)));
                    continue;
                }
                if (have.Value.Version != null && CompareVersions(have.Value.Version, p.Version) < 0)
                {
                    card.About.Add(Words.F(lang, "pkg_newer", p.Name, p.Version, have.Value.Version));
                    if (replace != null) card.Buttons.Add((Words.F(lang, "pkg_update", p.Name), true, packageBusy.IsEmpty, () => UpdatePackage(p, have.Value.Path, host)));
                }
                else card.About.Add(Words.F(lang, "pkg_current", p.Name, have.Value.Version ?? p.Version));
            }
        }

        /// <summary>The card's Update: the zip downloaded, then put in the place of the mod in that
        /// folder (its order, on/off and options kept). Said at the foot of the window.</summary>
        static async void UpdatePackage(Package p, string replacing, Dictionary<string, object> host)
        {
            string lang = Words.Lang(host);
            if (!packageBusy.TryAdd(p.Guid, 0)) return;
            Refresh(host);
            var temp = Path.Combine(Path.GetTempPath(), "hd2qd-package-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            string said = null, colour = "Blue";
            try
            {
                var zip = await System.Threading.Tasks.Task.Run(() => PackageFetch(p.Guid, temp, (done, all) =>
                {
                    int now = all > 0 ? (int)(done * 100 / all) : 0;
                    if (packageBusy.TryGetValue(p.Guid, out var was) && now / 10 != was / 10) { packageBusy[p.Guid] = now; RefreshFromWorker(host); }
                }, host));
                packageBusy[p.Guid] = -1;
                Refresh(host);
                await System.Threading.Tasks.Task.Run(() =>
                {
                    ((Func<string, string, string>)host["replace_in_library"])(replacing, zip);
                });
                said = Words.F(lang, "pkg_updated", p.Name, p.Version);
            }
            catch (InvalidOperationException e) { said = e.Message; colour = "Yellow"; }
            catch (Exception e) { said = Words.F(lang, "failed", e.Message); colour = "Yellow"; }
            finally
            {
                packageBusy.TryRemove(p.Guid, out _);
                try { if (Directory.Exists(temp)) Directory.Delete(temp, true); }
                catch (Exception x) when (x is IOException || x is UnauthorizedAccessException) { }
            }
            Foot(host, said, colour);
            Refresh(host);
        }
    }
}
