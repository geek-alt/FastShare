package com.fastshare.app;

import java.io.*;
import java.nio.file.*;
import java.security.MessageDigest;

/** Disposable Android runtime peer. Standard I/O is a private control channel, not the file path. */
public final class EmulatorPeer {
    static final BufferedReader input=new BufferedReader(new InputStreamReader(System.in));
    static void send(String s) {System.out.println(s); System.out.flush();}
    static String read() {
        try {
            String message=input.readLine();
            if(message==null)throw new IOException();
            return message;
        }catch(IOException e){throw new IllegalStateException("control disconnected");}
    }
    static void expect(boolean v,String stage){if(!v)throw new IllegalStateException(stage);}
    static boolean confirm(String sas){send("CODE "+sas);return "MATCH".equals(read());}
    static String scan(String uri) {
        PairQrCode matrix=PairQrCode.encode(uri);
        int module=PairQrCode.integerModuleSize(640,matrix.size);
        int w=module*matrix.size;
        byte[] image=new byte[w*w];
        for(int p=0;p<image.length;p++) image[p]=(byte)(matrix.isDark((p%w)/module,(p/w)/module)?0:255);
        String decoded=QrLuminanceDecoder.decode(new QrLuminanceDecoder.Frame(image,w,w));
        expect(uri.equals(decoded),"decode");
        return decoded;
    }
    static String digest(File file)throws Exception{
        byte[] value=MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file.toPath()));
        StringBuilder text=new StringBuilder();
        for(byte b:value)text.append(String.format("%02x",b&255));
        return text.toString();
    }
    public static void main(String[] args)throws Exception{
        boolean host="host".equals(args[0]);
        String myName=host?"Android A":"Android B";
        String other=host?"Android B":"Android A";
        String ip=args[1], peer=args[2], pin;
        send("IDENTITY "+NativeBridge.identity("id"));
        if(host){
            String result=NativeBridge.hostInvitation(ip,Integer.parseInt(args[3]),"id",myName,90,
                u->send("URI "+u), EmulatorPeer::confirm);
            HostInvitationSupport.Result r=HostInvitationSupport.parse(result);
            expect(r.ok && other.equals(r.displayName) && peer.equals(r.host),"host");
            pin=r.pin;
        }else{
            String line=read();
            expect(line.startsWith("URI "),"uri");
            String uri=scan(line.substring(4));
            PairInvitation invitation=PairInvitation.parse(uri);
            expect(invitation.host().equals(peer)&&other.equals(invitation.name()),"invitation");
            PairingResult r=PairingResult.parse(NativeBridge.joinInvitation(uri,"id",myName,EmulatorPeer::confirm));
            expect(r.ok && r.pin.equals(invitation.fingerprintHex()),"join");
            pin=r.pin;
        }
        TrustedPeers.Store store=new TrustedPeers.Store(){
            String data;
            public String get(String key){return data;}
            public void put(String key,String text){data=text;}
        };
        new TrustedPeers(store).remember(pin,other,PeerAddress.format(peer,9440),1);
        expect(new TrustedPeers(store).find(pin).name.equals(other),"saved");
        send("PAIRED "+pin);
        for(int round=0;round<4;round++){
            final boolean accept=round!=0;
            final String tag="trial"+round;
            final boolean tree=round==3;
            final String name=tree?"Album/one/photo.bin":tag+".bin";
            final String second="Album/two/photo.bin";
            final int size=tree ? 131_079 : 4_194_317+round;
            int port=19832+round;
            if(host==(round==2)){
                File f=new File(tag+".bin");
                byte[] data=new byte[size];
                new java.util.Random(81+round).nextBytes(data);
                Files.write(f.toPath(),data);
                send("READY "+digest(f));
                expect("SEND".equals(read()),"send gate");
                String response;
                if(tree) {
                    File otherFile = new File(tag+"-2.bin");
                    Files.write(otherFile.toPath(), new byte[]{1,2,3});
                    int[] opens = new int[2];
                    response=NativeBridge.sendSelection(peer,port,pin,"id",tag+".sqlite",
                        new String[]{name,second},index->{
                            opens[index]++;
                            try(android.os.ParcelFileDescriptor fd = android.os.ParcelFileDescriptor.open(
                                index==0?f:otherFile, android.os.ParcelFileDescriptor.MODE_READ_ONLY)) {
                                return fd.detachFd();
                            }
                        });
                    expect(opens[0]>=2 && opens[1]>=2,"reopened documents");
                } else {
                    response=NativeBridge.send(peer,port,pin,"id",tag+".sqlite",new String[]{f.getAbsolutePath()});
                }
                expect(response.startsWith(accept?"OK":"ERR"),"sender");
                if(accept && !tree) expect(response.contains("receipt X25519MLKEM768 "+digest(f)+" "+pin+"\n"),"send receipt");
                send("SENT");
            }else{
                File out=new File(tag);
                expect(out.mkdir(),"mkdir");
                send("LISTEN");
                boolean[] offered={false};
                String response=NativeBridge.receiveApproved(port,tag,"id",tag+".sqlite",pin,false,(n,c,s)->{
                    offered[0]=name.equals(n)&&c==(tree?2:1)&&s==(tree?size+3:size);
                    return offered[0]&&accept;
                });
                File output=new File(out,name);
                expect(offered[0] && response.startsWith(accept?"OK":"ERR") && output.exists()==accept,"receive");
                if(accept && !tree) expect(response.contains("receipt X25519MLKEM768 "+digest(output)+" "+pin+"\n"),"receive receipt");
                if(tree) expect(java.util.Arrays.equals(Files.readAllBytes(new File(out,second).toPath()),new byte[]{1,2,3}),"nested file");
                send("RECEIVED "+(accept?digest(output):"DECLINED"));
            }
        }
        send("DONE");
    }
}