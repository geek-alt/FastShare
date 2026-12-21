package com.fastshare.app;
import java.io.*;
public final class PhoneHost {
    private static final BufferedReader in=new BufferedReader(new InputStreamReader(System.in));
    private static void write(String s){System.out.println(s); System.out.flush();}
    public static void main(String[] args) throws Exception {
        String ip=args[0],pc=args[2],guest=args[3];
        int prefix=Integer.parseInt(args[1]);
        String pin=NativeBridge.identity("local");
        if(!pin.matches("[a-f0-9]{64}")) throw new AssertionError("identity");
        String bad=NativeBridge.hostInvitation("127.0.0.1",8,"local","Test Android",90,
            uri->{throw new AssertionError("loopback advertised");},code->false);
        if(!bad.startsWith("ERR\n"))throw new AssertionError("released loopback");
        String result=NativeBridge.hostInvitation(ip,prefix,"local","Test Android",90,
            uri->write("INVITE "+uri),code->{
                write("CODE "+code);
                try{return "MATCH".equals(in.readLine());}catch(Exception e){return false;}
            });
        if(!result.equals("OK\n"+guest+"\n"+pc+"\nGuest Android"))throw new AssertionError("host result invalid");
        write("PAIRED");
        String received=NativeBridge.receiveApproved(19442,"received","local","receiver.sqlite",guest,false,
            (name,count,size)->count==1 && "test-payload.bin".equals(name) && size==4000003);
        if(!received.startsWith("OK"))throw new AssertionError("file not received");
        write("VERIFIED");
    }
}