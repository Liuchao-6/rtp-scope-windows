using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using System.Windows.Forms;

// Executed from a per-session copy beside the application, so the JRE,
// launcher and updater can all be replaced after the parent JVM exits.
internal sealed class Updater {
    public class Blob {
        public long size { get; set; }
        public string sha256 { get; set; }
    }
    public class Entry : Blob { public string path { get; set; } }
    public class Asset : Blob {
        public string name { get; set; }
        public Entry[] files { get; set; }
    }
    public class Manifest {
        public int schema { get; set; }
        public string product { get; set; }
        public string version { get; set; }
        public Asset[] components { get; set; }
        public Asset full { get; set; }
    }

    const string Launcher = "ChaogeHuatan.exe";
    // The updater is launched from app/ and must not replace itself while it
    // is running.  Older manifests may still list this file, so ignore it in
    // both delta and full installs for backwards-compatible hot updates.
    const string Self = "app/HuatanUpdate.exe";
    const string Repository = "https://github.com/Liuchao-6/rtp-scope-windows/releases/download/";
    const long Limit = 512L * 1024 * 1024;
    readonly string root, stage, version;
    readonly Dictionary<string,Entry> inventory = new Dictionary<string,Entry>(StringComparer.OrdinalIgnoreCase);
    readonly List<Asset> changed = new List<Asset>();
    Manifest manifest;
    long downloaded;
    public Updater(string root, string stage, string version) {
        this.root = root; this.stage = stage; this.version = version;
    }
    static void Require(bool ok) {
        if (!ok) throw new InvalidDataException("Invalid update");
    }
    static bool Tag(string s) { return Regex.IsMatch(s, @"\A[0-9]{1,9}(\.[0-9]{1,9}){2,3}\z"); }
    static void Validate(Blob blob) {
        Require(blob.size >= 0 && blob.size <= Limit && Regex.IsMatch(blob.sha256, @"\A[a-f0-9]{64}\z"));
    }
    // Even a valid package may not write outside product-owned paths or through junctions.
    internal static string Safe(string dir, string name) {
        Require(name == Launcher || name == "使用说明.txt" || name == "第三方许可.txt" ||
                name.StartsWith("app/", StringComparison.Ordinal) || name.StartsWith("runtime/", StringComparison.Ordinal));
        string dest = dir;
        foreach (string part in name.Split('/')) {
            Require(part.Length > 0 && part.TrimEnd(' ','.') == part &&
                    part.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 &&
                    !Regex.IsMatch(part, @"^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)", RegexOptions.IgnoreCase));
            dest = Path.Combine(dest, part);
            if (File.Exists(dest) || Directory.Exists(dest))
                Require((File.GetAttributes(dest) & FileAttributes.ReparsePoint) == 0);
        }
        return dest;
    }
    internal static bool Matches(string path, Blob expected) {
        if (!File.Exists(path) || new FileInfo(path).Length != expected.size) return false;
        using (var input = File.OpenRead(path))
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(input)).Replace("-", "").ToLowerInvariant() == expected.sha256;
    }
    internal void Plan(byte[] body, byte[] signature, string publicKey, string installed) {
        using (var key = new RSACryptoServiceProvider(new CspParameters(24))) {
            key.PersistKeyInCsp = false;
            key.FromXmlString(publicKey);
            if (!key.VerifyData(body, "SHA256", signature)) throw new CryptographicException();
        }
        manifest = new JavaScriptSerializer().Deserialize<Manifest>(Encoding.UTF8.GetString(body));
        Require(Tag(version) && Tag(installed) && new Version(version) > new Version(installed) &&
                manifest.schema == 1 && manifest.product == "ChaogeHuatan-win-x64" && manifest.version == version);
        Validate(manifest.full);
        Require(manifest.full.name == "ChaogeHuatan-" + version + "-win-x64.zip");
        var names = new HashSet<string>();
        long total = 0;
        foreach (Asset asset in manifest.components) {
            Validate(asset);
            Require(names.Add(asset.name) && Regex.IsMatch(asset.name, @"\A[a-z0-9]+-" + Regex.Escape(version) + @"\.zip\z"));
            bool needed = false;
            foreach (Entry file in asset.files) {
                Validate(file);
                if (file.path == Self) continue;
                total += file.size;
                Require(total <= 2*Limit && !inventory.ContainsKey(file.path));
                inventory.Add(file.path, file);
                if (!Matches(Safe(root, file.path), file)) needed = true;
            }
            if (needed) changed.Add(asset);
        }
        foreach (string path in new[]{Launcher,"app/chaoge-huatan.jar","runtime/bin/javaw.exe"})
            Require(inventory.ContainsKey(path));
        Require(changed.Count > 0);
    }
    internal long Size(bool full) { return full ? manifest.full.size : changed.Sum(a => a.size); }
    internal bool UseFull { get { return Size(false) >= Size(true); } }

    internal static bool Allowed(Uri u) {
        return u.Scheme == "https" && u.IsDefaultPort && u.UserInfo.Length == 0 &&
            (u.Host == "github.com" || u.Host == "release-assets.githubusercontent.com" ||
             u.Host == "objects.githubusercontent.com" || u.Host == "github-releases.githubusercontent.com");
    }
    static void Download(string tag, string name, Stream output, long limit, Action<int> progress) {
        Uri uri = new Uri(Repository + tag + "/" + name);
        for (int redirects=0; redirects<5; redirects++) {
            Require(Allowed(uri));
            var request = (HttpWebRequest)WebRequest.Create(uri);
            request.AllowAutoRedirect = false;
            request.UserAgent = "ChaogeHuatan-Windows";
            request.Timeout = 15000;
            request.ReadWriteTimeout = 20000;
            using (var response = (HttpWebResponse)request.GetResponse()) {
                int status = (int)response.StatusCode;
                if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                    uri = new Uri(uri, response.Headers["Location"]);
                    continue;
                }
                Require(status == 200 && response.ContentLength <= limit);
                using (var input = response.GetResponseStream()) {
                    byte[] buffer = new byte[65536];
                    int n;
                    while ((n=input.Read(buffer,0,buffer.Length)) > 0) {
                        limit -= n;
                        Require(limit >= 0);
                        output.Write(buffer,0,n);
                        if (progress != null) progress(n);
                    }
                }
                return;
            }
        }
        throw new WebException();
    }
    static byte[] Metadata(string tag, string file, long limit) {
        using (var stream = new MemoryStream()) {
            Download(tag, file, stream, limit, null);
            return stream.ToArray();
        }
    }
    internal void Prepare(bool full, Action<Asset,string> fetch) {
        downloaded = 0;
        foreach (Asset asset in full ? new[]{manifest.full} : changed.ToArray()) {
            string archive = Path.Combine(stage, asset.name);
            fetch(asset,archive);
            Require(Matches(archive,asset));
            var entries = (full ? inventory.Values : asset.files.Where(f => f.path != Self)).ToArray();
            var expected = entries.ToDictionary(f => f.path);
            string prefix = full ? Path.GetFileNameWithoutExtension(asset.name) + "/" : "";
            using (var zip = ZipFile.OpenRead(archive)) {
                foreach (var member in zip.Entries) {
                    Require(member.FullName.StartsWith(prefix,StringComparison.Ordinal));
                    string name = member.FullName.Substring(prefix.Length);
                    // A legacy archive can contain the helper.  It is already
                    // running from app/ and is intentionally left untouched.
                    if (name == Self) continue;
                    Entry entry;
                    Require(expected.TryGetValue(name,out entry) && entry.size == member.Length);
                    expected.Remove(name);
                    string target = Safe(Path.Combine(stage,"new"),name);
                    Directory.CreateDirectory(Path.GetDirectoryName(target));
                    using (var input = member.Open())
                    using (var output = new FileStream(target,FileMode.CreateNew,FileAccess.Write)) {
                        long left = entry.size;
                        byte[] buffer = new byte[65536];
                        int n;
                        while ((n=input.Read(buffer,0,buffer.Length)) > 0) {
                            left -= n;
                            Require(left >= 0);
                            output.Write(buffer,0,n);
                        }
                    }
                    Require(Matches(target,entry));
                }
                Require(expected.Count == 0);
            }
            File.Delete(archive);
        }
    }
    static void Retry(Action action) {
        for (int i=0;;i++) {
            try { action(); return; }
            catch (IOException) { if (i>=10) throw; System.Threading.Thread.Sleep(200); }
        }
    }
    internal bool KeepBackup { get; private set; }
    internal void Install(Action probe) {
        var undo = new Stack<Action>();
        try {
            foreach (Entry file in inventory.Values) {
                string next = Safe(Path.Combine(stage,"new"),file.path);
                string dest = Safe(root,file.path);
                if (!File.Exists(next)) { Require(Matches(dest,file)); continue; }
                Require(Matches(next,file));
                if (Matches(dest,file)) continue;
                string old = Safe(Path.Combine(stage,"backup"),file.path);
                Directory.CreateDirectory(Path.GetDirectoryName(dest));
                if (File.Exists(dest)) {
                    Directory.CreateDirectory(Path.GetDirectoryName(old));
                    Retry(delegate { File.Replace(next,dest,old); });
                    undo.Push(delegate { File.Replace(old,dest,null); });
                } else {
                    File.Move(next,dest);
                    undo.Push(delegate { File.Delete(dest); });
                }
            }
            probe();
        } catch {
            while (undo.Count > 0) {
                try { Retry(undo.Pop()); } catch { KeepBackup = true; }
            }
            throw;
        }
    }
    internal void Probe() {
        string result = Path.Combine(stage,"check.txt");
        var start = new ProcessStartInfo(Path.Combine(root, Launcher), "--diagnostics \""+result+"\"");
        start.WorkingDirectory = root;
        start.UseShellExecute = false;
        using (var process = Process.Start(start)) {
            Require(process.WaitForExit(60000) && process.ExitCode == 0 &&
                    File.ReadAllText(result).StartsWith("version="+version+"\n",StringComparison.Ordinal));
        }
    }
    internal static string Key() {
        using (var reader = new StreamReader(typeof(Updater).Assembly.GetManifestResourceStream("UpdatePublicKey")))
            return reader.ReadToEnd();
    }
    static readonly StreamWriter output = new StreamWriter(Console.OpenStandardOutput(),new UTF8Encoding(false)){AutoFlush=true};
    static void Send(string line) { output.WriteLine(line); }
    internal static string Current(string root) {
        var info = FileVersionInfo.GetVersionInfo(Path.Combine(root, Launcher));
        return info.FileMajorPart+"."+info.FileMinorPart+"."+info.FileBuildPart;
    }
    void Run(string tag, Process parent, string installed) {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        Plan(Metadata(tag,"update.json",1024*1024), Metadata(tag,"update.json.sig",1024), Key(), installed);
        bool full = UseFull;
        Send("PLAN "+Size(full)+" "+Size(true)+" "+(full?"FULL":"PART"));
        string command = Console.ReadLine();
        if (command == "FULL") full = true;
        else if (command != "FETCH") return;
        try {
            var timer = Stopwatch.StartNew();
            Prepare(full,delegate(Asset asset,string archive) {
                using (var file = new FileStream(archive,FileMode.CreateNew,FileAccess.Write))
                    Download(tag,asset.name,file,asset.size,delegate(int n) {
                        downloaded += n;
                        if (timer.ElapsedMilliseconds>120 || downloaded==Size(full)) {
                            Send("PROGRESS "+downloaded);
                            timer.Restart();
                        }
                    });
            });
        } catch (WebException) {
            Send(full ? "ERROR network" : "ERROR component");
            return;
        }
        Send("READY");
        command = Console.ReadLine();
        if (command != "EXIT" && command != "RESTART") return;
        try {
            if (!parent.WaitForExit(90000)) throw new IOException();
            // Only one upgrader may commit changes in this installation at once.
            using (new FileStream(Path.Combine(root,".huatan-install.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None,1,FileOptions.DeleteOnClose)) {
                Require(Current(root) == installed);
                Install(Probe);
            }
            if (command=="RESTART") Process.Start(new ProcessStartInfo(Path.Combine(root,Launcher)){WorkingDirectory=root,UseShellExecute=false});
        } catch {
            MessageBox.Show(KeepBackup ? "未能完整恢复，请保留备份并手动安装完整包：\n"+stage :
                "更新未完成。请关闭其他话探窗口，检查目录权限后重新打开软件。", "超哥话探", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }
    static int Main(string[] args) {
        var stage = new DirectoryInfo(AppDomain.CurrentDomain.BaseDirectory);
        Updater updater = null;
        try {
            Require(args.Length==3 && Regex.IsMatch(stage.Name,@"\A\.huatan-update-[0-9]+\z") &&
                    (stage.Attributes & FileAttributes.ReparsePoint)==0);
            string root = stage.Parent.FullName;
            string tag = args[0], version = tag.StartsWith("v") ? tag.Substring(1) : tag;
            Require(Tag(version) && args[1]==Current(root));
            updater = new Updater(root,stage.FullName,version);
            using (var parent = Process.GetProcessById(int.Parse(args[2]))) {
                Require(String.Equals(parent.MainModule.FileName, Path.Combine(root,@"runtime\bin\javaw.exe"), StringComparison.OrdinalIgnoreCase));
                updater.Run(tag,parent,args[1]);
            }
            return 0;
        } catch (CryptographicException) { Send("ERROR signature"); }
          catch (InvalidDataException) { Send("ERROR invalid"); }
          catch (WebException) { Send("ERROR network"); }
          catch (Exception) { Send("ERROR local"); }
        finally {
            if (updater!=null && !updater.KeepBackup) {
                try {
                    foreach (var part in new[]{"new","backup"}) {
                        var folder = new DirectoryInfo(Path.Combine(stage.FullName,part));
                        if (folder.Exists && (folder.Attributes & FileAttributes.ReparsePoint)==0) folder.Delete(true);
                    }
                    foreach (var file in stage.GetFiles("*.zip")) file.Delete();
                    File.Delete(Path.Combine(stage.FullName,"check.txt"));
                    File.WriteAllText(Path.Combine(stage.FullName,"finished"),"");
                } catch (IOException) {} catch (UnauthorizedAccessException) {}
            }
        }
        return 1;
    }
}
