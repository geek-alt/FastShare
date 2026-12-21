package com.fastshare.app;

import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** Desktop-only integration test. Run in an empty scratch directory with ftx_jni on java.library.path. */
public final class PhonePeerCheck {
    private static final String LOCAL = "127.0.0.1";
    private static final class Store implements TrustedPeers.Store {
        String data;
        public String get(String key) { return data; }
        public void put(String key, String value) { data = value; }
    }
    private static void check(boolean ok, String context) {
        if (!ok) throw new AssertionError(context);
    }
    static String scan(String uri) throws Exception {
        var matrix = PairQrCode.encode(uri);
        int module = PairQrCode.integerModuleSize(600, matrix.size);
        int width = matrix.size * module;
        byte[] image = new byte[width * width];
        for (int i=0; i<image.length; i++) {
            image[i]=(byte)(matrix.isDark((i%width)/module,(i/width)/module)?0:255);
        }
        String result = QrLuminanceDecoder.decode(new QrLuminanceDecoder.Frame(image,width,width));
        check(uri.equals(result), "QR decode");
        return result;
    }
    private static void pair(boolean hostYes, boolean guestYes) throws Exception {
        var shown = new CompletableFuture<String>();
        var comparison = new Exchanger<String>();
        var host = CompletableFuture.supplyAsync(() -> NativeBridge.hostInvitation(
            LOCAL, 8, "one", "Test Android A", 90, shown::complete,
            code -> matches(comparison,code) && hostYes));
        String uri = scan(shown.get(5,TimeUnit.SECONDS));
        var parsed = PairInvitation.parse(uri);
        check(parsed.host().equals(LOCAL) && parsed.name().equals("Test Android A"), "host metadata");
        String response = NativeBridge.joinInvitation(uri,"two","Test Android B",
            code -> matches(comparison,code) && guestYes);
        String result = host.get(8,TimeUnit.SECONDS);
        if (!hostYes || !guestYes) {
            check(result.startsWith("ERR\n") && response.startsWith("ERR\n"),"pair decline");
            return;
        }
        var guest = PairingResult.parse(response);
        var remote = HostInvitationSupport.parse(result);
        check(guest.ok && guest.pin.equals(NativeBridge.identity("one")), "guest pin");
        check(remote.ok && remote.pin.equals(NativeBridge.identity("two"))
            && remote.host.equals(LOCAL) && remote.displayName.equals("Test Android B"), "host result");
        Store a = new Store(), b = new Store();
        new TrustedPeers(a).remember(remote.pin,remote.displayName,HostInvitationSupport.savedAddress(remote.host),1);
        new TrustedPeers(b).remember(guest.pin,parsed.name(),PeerAddress.format(guest.host,9440),1);
        check(new TrustedPeers(a).find(remote.pin).name.equals("Test Android B")
            && new TrustedPeers(b).find(guest.pin).name.equals("Test Android A"),"reload");
        check(NativeBridge.joinInvitation(uri,"two","Test Android B",s -> true).startsWith("ERR\n"),"replay");
    }
    private static boolean matches(Exchanger<String> comparison,String code) {
        try {
            return code.matches("[A-Z0-9]{5}-[A-Z0-9]{5}") &&
                code.equals(comparison.exchange(code,5,TimeUnit.SECONDS));
        } catch(Exception e) {return false;}
    }
    private static void transfer(String from,String to,boolean accept) throws Exception {
        String tag=from+"-"+accept;
        Path out=Files.createDirectory(Path.of(tag));
        Path file=Path.of("fixture.bin").toAbsolutePath();
        long bytes=Files.size(file);
        String a=NativeBridge.identity(from), b=NativeBridge.identity(to);
        int port;
        try (var socket=new ServerSocket(0,1,java.net.InetAddress.getByName(LOCAL))) {
            port=socket.getLocalPort();
        }
        AtomicBoolean offered=new AtomicBoolean();
        var receiver=CompletableFuture.supplyAsync(() -> NativeBridge.receiveApproved(
            port,out.toString(),to,tag+"-rx.db",a,true,(name,count,total)-> {
                offered.set(name.equals("fixture.bin") && count==1 && bytes==total);
                return offered.get() && accept;
            }));
        String response="";
        long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(3);
        do {
            response=NativeBridge.send(LOCAL,port,b,from,tag+"-tx.db",new String[]{file.toString()});
            if (!response.startsWith("ERR") || offered.get() || receiver.isDone()) break;
            Thread.yield();
        } while (System.nanoTime()<deadline);
        String received=receiver.get(20,TimeUnit.SECONDS);
        check(offered.get() && received.startsWith(accept?"OK":"ERR") && response.startsWith(accept?"OK":"ERR"),"consent");
        Path returned=out.resolve("fixture.bin");
        check(Files.exists(returned)==accept,"destination");
        if (accept) {
            var hash=MessageDigest.getInstance("SHA-256");
            check(Arrays.equals(hash.digest(Files.readAllBytes(file)),hash.digest(Files.readAllBytes(returned))),"payload hash");
        }
    }
    public static void main(String[] args) throws Exception {
        try {
            var ready = new CompletableFuture<String>();
            var pending=CompletableFuture.supplyAsync(() -> NativeBridge.hostInvitation(
                LOCAL,8,"one","Test Android A",90,ready::complete,code -> false));
            ready.get(5,TimeUnit.SECONDS);
            var duplicate = CompletableFuture.supplyAsync(() -> NativeBridge.hostInvitation(
                LOCAL,8,"one","Test Android A",5,uri -> {throw new AssertionError("second QR");},code -> false));
            check(duplicate.get(2,TimeUnit.SECONDS).startsWith("ERR\n"),"overlapping host rejected");
            NativeBridge.cancelHostInvitation();
            check(pending.get(3,TimeUnit.SECONDS).startsWith("ERR\n"),"cancel");
            System.out.println("PASS: cancel pending QR");
            var shown = new CompletableFuture<String>();
            var timed = CompletableFuture.supplyAsync(() -> NativeBridge.hostInvitation(
                LOCAL,8,"one","Test Android A",2,shown::complete,code -> false));
            int port = PairInvitation.parse(shown.get(2,TimeUnit.SECONDS)).port();
            try (var silent = new java.net.Socket(LOCAL,port)) {
                check(timed.get(5,TimeUnit.SECONDS).startsWith("ERR\n"),"silent peer deadline");
            }
            System.out.println("PASS: duplicate invitation blocked and silent peer deadline enforced");
            pair(false,true); pair(true,false); pair(true,true);
            System.out.println("PASS: both declines, decoded QR, two confirmations, named saved pins and replay rejection");
            byte[] data=new byte[8_388_617];
            new java.util.Random(90).nextBytes(data);
            Files.write(Path.of("fixture.bin"),data);
            transfer("one","two",false);
            transfer("one","two",true);
            transfer("two","one",true);
            System.out.println("PASS: declined file, two 8388617-byte verified directions");
        } finally {NativeBridge.cancelHostInvitation();}
    }
}