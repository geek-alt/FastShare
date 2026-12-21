package com.fastshare.app;

import android.os.ParcelFileDescriptor;
import java.io.*;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Arrays;

/** Disposable shell harness. Never reads the installed app's state. */
public class FolderTrial {
    static String hex(byte[] bytes) {
        StringBuilder text=new StringBuilder();
        for(byte b:bytes) text.append(String.format(java.util.Locale.US,"%02x",b&255));
        return text.toString();
    }
    static String digest(File file) throws Exception {
        MessageDigest sha=MessageDigest.getInstance("SHA-256");
        try(InputStream in=new FileInputStream(file)){
            byte[] buf=new byte[1048576];
            for(int n;(n=in.read(buf))>0;) sha.update(buf,0,n);
        }
        return hex(sha.digest());
    }
    public static void main(String[] args)throws Exception {
        String pin=NativeBridge.identity("id");
        System.out.println("ID "+pin);
        if(args.length==0)return;
        String pc=args[1];
        int port=Integer.parseInt(args[2]);
        String first="Trial/a/sample.bin",second="Trial/b/sample.bin";
        long[] start={0};
        String result;
        if(args[0].equals("receive")){
            result=NativeBridge.receiveApproved(port,"out","id","receive.sqlite",
                args[3]+","+pc,false,(name,count,size)->{
                if(!NativeBridge.authenticatedPin().equals(pc)||!name.equals(first)||count!=2||size!=Long.parseLong(args[4]))return false;
                start[0]=System.nanoTime();
                System.out.println("ACCEPT "+count+" "+size);
                return true;
            });
        }else{
            start[0]=System.nanoTime();
            result=NativeBridge.sendSelection(args[0],port,pc,"id","send.sqlite",new String[]{first,second},
                index->{try(ParcelFileDescriptor fd=ParcelFileDescriptor.open(new File("out",index==0?first:second),ParcelFileDescriptor.MODE_READ_ONLY)){return fd.detachFd();}});
        }
        System.out.println("ELAPSED "+(System.nanoTime()-start[0]));
        if(!result.startsWith("OK"))throw new IOException(result);
        System.out.println("HASH "+digest(new File("out",first))+" "+digest(new File("out",second)));
        System.out.println("SIGNED "+NativeBridge.signedReceipt());
    }
}