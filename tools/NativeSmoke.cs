using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using FastShare.Windows;

class NativeSmoke {
    static string engine=EngineLocator.Resolve();
    static string Pin(string dir) {
        using (var p = Process.Start(new ProcessStartInfo(engine,"identity --identity \""+dir+"\"") {
            UseShellExecute=false, RedirectStandardOutput=true, CreateNoWindow=true })) {
            var pin=p.StandardOutput.ReadToEnd().Trim();p.WaitForExit();return pin;
        }
    }
    static void Check(bool ok,string detail) {if(!ok)throw new Exception(detail);}
    static void Main(){
        string root=Directory.CreateDirectory(Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString())).FullName;
        try{
            string a=Path.Combine(root,"a"),b=Path.Combine(root,"b"),outDir=Path.Combine(root,"dest");
            var sender=Pin(a);var receiver=Pin(b);
            string folder=Directory.CreateDirectory(Path.Combine(root,"Album","sub")).Parent.FullName;
            File.WriteAllText(Path.Combine(folder,"sub","photo.txt"),"test");
            foreach(string choice in new[]{"cancel","decline","accept"}){
                var ready=new TaskCompletionSource<string>();
                var rx=new EngineOutputParser();
                using(var r=new FtxSession(new FtxCommand(engine,new[]{"receive","--listen","127.0.0.1:0","--tls","--peer",new string('a',64)+","+sender,"--identity",b,"--confirm-offer","--out",outDir},true),root,true)){
                    Check(r.Start()&&r.ProcessId==0,"receiver did not use DLL");
                    var rt=r.ReadAsync(rx,e=>{
                        if(e.Kind==EngineEventKind.Listening)ready.TrySetResult(e.Text);
                        if(e.Kind==EngineEventKind.Offer)r.WriteInputLine(e.AuthenticatedPin==sender ? choice : "decline");
                    });
                    Check(ready.Task.Wait(5000),rt.IsCompleted?"receiver failed to start":"no listener callback");
                    if(choice=="cancel"){
                        r.Cancel();Check(rt.Wait(3000)&&rt.Result.WasCancelled,"cancel failed");continue;
                    }
                    using(var s=new FtxSession(new FtxCommand(engine,new[]{"send","--connect",ready.Task.Result,"--tls","--peer",receiver,"--identity",a,"--folder","--",folder},true),root)){
                        var tx=new EngineOutputParser();
                        Check(s.Start()&&s.ProcessId==0,"sender did not use DLL");
                        var st=s.ReadAsync(tx,e=>{});
                        Check(Task.WaitAll(new Task[]{st,rt},15000),"timeout");
                        var target=Path.Combine(outDir,"Album","sub","photo.txt");
                        if(choice=="decline"){
                            Check(!File.Exists(target)&&st.Result.ExitCode!=0&&rt.Result.ExitCode!=0,"decline failed");
                        }else{
                            Check(rt.Result.ExitCode==0&&st.Result.ExitCode==0&&File.ReadAllText(target)=="test","transfer failed");
                            Check(tx.SignedReceipt!=null&&tx.SignedReceipt==rx.SignedReceipt,"missing proof");
                            Check(rx.TransferCompleteSeen&&tx.TransferCompleteSeen&&rx.Files.Count==1,"missing events");
                        }
                    }
                }
            }
            Console.WriteLine("PASS in-process sender/receiver, cancel, decline, accept, multi-pin sender, nested file, signed receipt");
        }finally{Directory.Delete(root,true);}
    }
}