package com.fastshare.app;

import android.app.Instrumentation;
import android.content.ContentResolver;
import android.database.*;
import android.net.Uri;
import android.os.*;
import android.provider.DocumentsContract;
import android.provider.DocumentsContract.Document;
import android.provider.DocumentsProvider;
import java.io.*;
import java.nio.file.Files;
import java.util.Arrays;

/** Test APK only. Isolated, generated files and no network/storage permissions. */
public final class ProviderTrial extends Instrumentation {
    private static final String AUTH = "com.fastshare.providertrial.documents";
    private static final String[] COLUMNS = {Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_MIME_TYPE, Document.COLUMN_SIZE};
    public static final class Fixture extends DocumentsProvider {
        @Override public boolean onCreate() { return true; }
        @Override public Cursor queryRoots(String[] projection) {
            return new MatrixCursor(new String[]{DocumentsContract.Root.COLUMN_ROOT_ID});
        }
        @Override public boolean isChildDocument(String parent, String child) {
            return child.startsWith(parent+"/");
        }
        private void add(MatrixCursor cursor,String id) {
            boolean dir=!id.endsWith(".bin");
            MatrixCursor.RowBuilder row=cursor.newRow();
            for(String col:cursor.getColumnNames()) {
                if(Document.COLUMN_DISPLAY_NAME.equals(col))row.add(id.substring(id.lastIndexOf('/')+1));
                else if(Document.COLUMN_DOCUMENT_ID.equals(col))row.add(id);
                else if(Document.COLUMN_MIME_TYPE.equals(col))row.add(dir?Document.MIME_TYPE_DIR:"application/octet-stream");
                else if(Document.COLUMN_SIZE.equals(col))row.add(dir?null:3L);
                else row.add(null);
            }
        }
        @Override public Cursor queryDocument(String id,String[] projection) {
            MatrixCursor c=new MatrixCursor(projection==null?COLUMNS:projection);add(c,id);return c;
        }
        @Override public Cursor queryChildDocuments(String id,String[] projection,String order) {
            MatrixCursor c=new MatrixCursor(projection==null?COLUMNS:projection);
            if(id.equals("Album")) {add(c,"Album/one");add(c,"Album/two");}
            else if(id.equals("Album/one")||id.equals("Album/two"))add(c,id+"/same.bin");
            return c;
        }
        @Override public ParcelFileDescriptor openDocument(String id,String mode,CancellationSignal signal) throws FileNotFoundException {
            if(!mode.equals("r")||!(id.equals("Album/one/same.bin")||id.equals("Album/two/same.bin")))throw new FileNotFoundException();
            return ParcelFileDescriptor.open(new File(getContext().getFilesDir(),id.split("/")[1]),ParcelFileDescriptor.MODE_READ_ONLY);
        }
    }
    @Override public void onCreate(Bundle args) { start(); }
    @Override public void onStart(){
        Bundle result=new Bundle();
        try {
            File dir=getTargetContext().getFilesDir();
            for(String name:new String[]{"one","two"}) Files.write(new File(dir,name).toPath(),name.getBytes("UTF-8"));
            ContentResolver resolver=getTargetContext().getContentResolver();
            Uri tree=DocumentsContract.buildTreeDocumentUri(AUTH,"Album");
            LocalStager.PreparedSource source=LocalStager.stage(getTargetContext(),null,
                new LocalStager.BundleSource(null,tree,null),false,()->false,null);
            LocalStager.DocumentPlan plan=source.documents;
            if(source.file!=null||source.size!=6||!Arrays.equals(plan.names(),new String[]{"Album/one/same.bin","Album/two/same.bin"}))
                throw new IOException("unexpected plan "+plan.paths);
            for(int round=0;round<3;round++)for(int i=0;i<2;i++){
                try(InputStream in=new ParcelFileDescriptor.AutoCloseInputStream(ParcelFileDescriptor.adoptFd(plan.detachReadFd(i)))){
                    byte[] data=new byte[3];
                    if(in.read(data)!=3||!new String(data,"UTF-8").equals(i==0?"one":"two"))throw new IOException("bad bytes");
                }
            }
            Files.write(new File(dir,"two").toPath(),new byte[]{0});
            try { int fd=plan.detachReadFd(1); ParcelFileDescriptor.adoptFd(fd).close(); throw new AssertionError("accepted size change"); }
            catch(IOException expected) { }
            Files.delete(new File(dir,"one").toPath());
            try { int fd=plan.detachReadFd(0); ParcelFileDescriptor.adoptFd(fd).close(); throw new AssertionError("accepted missing document"); }
            catch(IOException expected) { }
            result.putString("result","PASS nested provider: metadata, 6 reopens, duplicate leaves, changed size, missing file");
            finish(-1,result);
        } catch(Throwable failure) {result.putString("failure",android.util.Log.getStackTraceString(failure));finish(0,result);}
    }
}