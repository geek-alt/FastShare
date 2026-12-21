package com.fastshare.app;
import java.io.*;
import java.util.concurrent.*;
import java.nio.file.*;
public final class PhoneGuest {
    public static void main(String[] args) throws Exception {
        String adb=args[0],root=args[1],ip=args[2],prefix=args[3],pc=args[4];
        String guest=NativeBridge.identity("guest");
        String cmd="cd "+root+" && exec dalvikvm -Djava.library.path="+root+" -cp "+root+"/classes.dex com.fastshare.app.PhoneHost "+ip+" "+prefix+" "+pc+" "+guest;
        var proc=new ProcessBuilder(adb,"-d","shell","-T",cmd).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try(var in=proc.inputReader();var out=proc.outputWriter()){
            String line=in.readLine();
            if(line==null||!line.startsWith("INVITE "))throw new AssertionError("no invite");
            String uri=PhonePeerCheck.scan(line.substring(7));
            var parsed=PairInvitation.parse(uri);
            if(!parsed.host().equals(ip)||!parsed.name().equals("Test Android"))throw new AssertionError("unexpected invitation");
            var result=PairingResult.parse(NativeBridge.joinInvitation(uri,"guest","Guest Android",code->{
                try{
                    if(!("CODE "+code).equals(in.readLine()))return false;
                    out.write("MATCH\n");out.flush();return true;
                }catch(IOException ex){return false;}
            }));
            if(!result.ok||!result.pin.equals(parsed.fingerprintHex())||!"PAIRED".equals(in.readLine()))throw new AssertionError("pair");
            System.out.println("PASS: actual ARM64 host, QR image decode, both codes, both names and pins");
            byte[] data=new byte[4000003]; new java.util.Random(23).nextBytes(data);
            Files.write(Path.of("test-payload.bin"),data);
            long until=System.nanoTime()+TimeUnit.SECONDS.toNanos(3);
            String sent;
            do {
                sent=NativeBridge.send(ip,19442,result.pin,"guest","sender.sqlite",new String[]{"test-payload.bin"});
            }while(sent.startsWith("ERR") && sent.toLowerCase().contains("connect") && System.nanoTime()<until);
            if(!sent.startsWith("OK")||!"VERIFIED".equals(in.readLine()))throw new AssertionError("transfer");
            System.out.println("PASS: 4,000,003 bytes sent over Wi-Fi and accepted by Android JNI");
        } finally {if(proc.isAlive()&&!proc.waitFor(3,TimeUnit.SECONDS))proc.destroyForcibly();}
    }
}