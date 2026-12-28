using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Security.Cryptography;
using System.Web.Script.Serialization;

internal static class UpdaterTest {
    static int checks;
    static void Check(bool ok,string label) { if (!ok) throw new Exception(label); checks++; }
    static void Reject(Action action,string label) {
        try { action(); } catch (Exception) { checks++; return; }
        throw new Exception("Accepted: "+label);
    }
    static string Hash(byte[] bytes) {
        using(var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();
    }
    static void Put(string root,string path,string text) {
        string file=Path.Combine(root,path);
        Directory.CreateDirectory(Path.GetDirectoryName(file));
        File.WriteAllText(file,text);
    }
    static string Read(string root,string path){return File.ReadAllText(Path.Combine(root,path));}
    static Updater.Asset Zip(string dir,string name,string[] paths,string prefix) {
        string file=Path.Combine(dir,name);
        using(var zip=ZipFile.Open(file,ZipArchiveMode.Create)) {
            foreach(var path in paths)
                using(var output=new StreamWriter(zip.CreateEntry(prefix+path).Open(),new UTF8Encoding(false)))
                    output.Write("next:"+path);
        }
        return new Updater.Asset { name=name,sha256=Hash(File.ReadAllBytes(file)),size=new FileInfo(file).Length,
            files=paths.Select(path=>new Updater.Entry{path=path,sha256=Hash(Encoding.UTF8.GetBytes("next:"+path)),size=5+path.Length}).ToArray() };
    }
    static void Simulate(string root) {
        foreach(string name in new[]{"../outside","app/../outside","app/aux.txt","runtime/x:ads","app/./x","app//x","app/a\\b","app/space. "})
            Reject(()=>Updater.Safe(root,name),"path "+name);
        Check(!Updater.Allowed(new Uri("http://github.com/a"))&&!Updater.Allowed(new Uri("https://github.com.invalid/a"))&&
              Updater.Allowed(new Uri("https://release-assets.githubusercontent.com/file")),"redirect scope");
        string jar="app/chaoge-huatan.jar", exe="ChaogeHuatan.exe", helper="app/HuatanUpdate.exe", java="runtime/bin/javaw.exe";
        string[] app={exe,jar,helper};
        var delta=Zip(root,"app-1.1.0.zip",app,"");
        var runtime=Zip(root,"runtime-1.1.0.zip",new[]{java},"");
        var full=Zip(root,"ChaogeHuatan-1.1.0-win-x64.zip",app.Concat(new[]{java}).ToArray(),"ChaogeHuatan-1.1.0-win-x64/");
        var m=new Updater.Manifest{schema=1,version="1.1.0",product="ChaogeHuatan-win-x64",components=new[]{delta,runtime},full=full};
        Put(root,java,"next:"+java);
        Put(root,exe,"old"); Put(root,jar,"old"); Put(root,helper,"old"); Put(root,"personal.txt","keep");
        byte[] body=Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(m));
        using(var key=new RSACryptoServiceProvider(2048,new CspParameters(24))) {
            key.PersistKeyInCsp=false;
            string pin=key.ToXmlString(false);
            byte[] sig=key.SignData(body,"SHA256");
            Func<Updater> make=()=>{string stage=Path.Combine(root,Guid.NewGuid().ToString());Directory.CreateDirectory(stage);return new Updater(root,stage,m.version);};
            Reject(()=>make().Plan(body,new byte[sig.Length],pin,"1.0.0"),"signature");
            Reject(()=>make().Plan(body,sig,pin,"1.1.0"),"same version");
            Reject(()=>make().Plan(body,sig,pin,"2.0.0"),"downgrade");
            Func<Updater> plan=()=>{var u=make();u.Plan(body,sig,pin,"0.1.0");return u;};
            Action<Updater.Asset,string> fetch=(a,file)=>File.Copy(Path.Combine(root,a.name),file);
            var update=plan();
            Check(!update.UseFull && update.Size(false)==delta.size,"skip unchanged runtime");
            Reject(()=>plan().Prepare(false,(a,f)=>File.WriteAllText(f,"broken")),"damaged download");
            update.Prepare(false,fetch);
            Check(Read(root,jar)=="old","no replacement before exit");
            Reject(()=>update.Install(()=>{throw new IOException("probe failed");}),"failed startup");
            Check(!update.KeepBackup && Read(root,exe)=="old" && Read(root,jar)=="old" && Read(root,helper)=="old","restore replaced and keep running updater");
            update=plan();update.Prepare(false,fetch);
            using(File.Open(Path.Combine(root,jar),FileMode.Open,FileAccess.Read,FileShare.Read))
                Reject(()=>update.Install(()=>{}),"locked component");
            Check(Read(root,exe)=="old" && Read(root,jar)=="old","rollback after partial replacement");
            update=plan();update.Prepare(true,fetch);
            update.Install(()=>Check(Read(root,jar)=="next:"+jar,"full package"));
            Check(Read(root,"personal.txt")=="keep","preserve unrelated files");
            Check(Read(root,helper)=="old","full package leaves running updater untouched");
        }
    }
    static void Integration(string root,string source) {
        string stage=Path.Combine(root,"stage");
        Directory.CreateDirectory(stage);
        string version=Updater.Current(source);
        string dist=Path.GetFullPath("dist");
        var update=new Updater(root,stage,version);
        foreach(string file in Directory.GetFiles(source,"*",SearchOption.AllDirectories)) {
            string name=file.Substring(source.Length+1);
            string target=Path.Combine(root,name);
            Directory.CreateDirectory(Path.GetDirectoryName(target));
            File.Copy(file,target);
        }
        Put(root,"app/chaoge-huatan.jar","earlier version");
        update.Plan(File.ReadAllBytes(Path.Combine(dist,"update.json")),File.ReadAllBytes(Path.Combine(dist,"update.json.sig")),Updater.Key(),"0.1.0");
        Check(!update.UseFull,"signed delta plan");
        update.Prepare(false,(a,f)=>{Check(a.name=="app-"+version+".zip","only the changed component");File.Copy(Path.Combine(dist,a.name),f);});
        update.Install(update.Probe);
        Check(Updater.Current(root)==version,"native launch diagnostic after upgrade");
    }
    static void Main(string[] args) {
        string root=Path.GetFullPath(Path.Combine("build","升级验证 "+Guid.NewGuid().ToString("N")));
        Directory.CreateDirectory(root);
        try {
            if(args.Length==0) Simulate(root); else Integration(root,Path.GetFullPath(args[0]));
            Console.WriteLine("PASS: "+checks+" Windows updater checks");
        } finally {Directory.Delete(root,true);}
    }
}
