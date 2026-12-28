package com.liuchao.rtpscope.desktop;

import java.io.*;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.function.LongConsumer;

/** A single signed release, with a private command pipe to its Windows installer. */
class UpdateSession implements AutoCloseable {
    static final class Plan {
        final long bytes,fullBytes;
        final boolean full;
        Plan(long bytes,long fullBytes,boolean full){this.bytes=bytes;this.fullBytes=fullBytes;this.full=full;}
    }
    private Path stage;
    private Process process;
    private BufferedReader status;
    private Writer commands;
    private boolean closed,handedOff;

    synchronized void begin(String tag)throws Exception {
        if(closed)throw new InterruptedIOException();
        Path jar=Paths.get(DesktopApp.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        Path root=jar.getParent().getParent();
        Path updater=jar.resolveSibling("HuatanUpdate.exe");
        if(!Files.isRegularFile(updater)||!Files.isRegularFile(root.resolve("ChaogeHuatan.exe")))throw new IOException("local");
        // Run the installed helper in place.  Copying an unsigned updater into a
        // random hidden directory and executing the copy is a common Defender
        // behaviour-protection trigger (IDP.Generic).  The helper is excluded
        // from delta installation, so it is safe for this process to remain in
        // the application directory while the other files are replaced.
        stage=Files.createTempDirectory(root,".huatan-update-");
        String pid=ManagementFactory.getRuntimeMXBean().getName().split("@",2)[0];
        process=new ProcessBuilder(updater.toString(),tag,DesktopApp.VERSION,pid).directory(root.toFile()).start();
        commands=new OutputStreamWriter(process.getOutputStream(),StandardCharsets.US_ASCII);
        status=new BufferedReader(new InputStreamReader(process.getInputStream(),StandardCharsets.UTF_8));
    }
    private String receive()throws IOException {
        String line=status.readLine();
        if(line==null)throw new IOException("local");
        if(line.startsWith("ERROR "))throw new IOException(line.substring(6));
        return line;
    }
    Plan plan(String tag)throws Exception {
        begin(tag);
        String[] row=receive().split(" ");
        if(row.length!=4||!row[0].equals("PLAN"))throw new IOException("invalid");
        return new Plan(Long.parseLong(row[1]),Long.parseLong(row[2]),"FULL".equals(row[3]));
    }
    private synchronized void send(String command)throws IOException {
        if(closed||process==null||!process.isAlive())throw new IOException("local");
        commands.write(command+"\n");commands.flush();
    }
    void download(boolean full,LongConsumer progress)throws IOException {
        send(full?"FULL":"FETCH");
        for(;;){
            String line=receive();
            if(line.equals("READY"))return;
            if(!line.startsWith("PROGRESS "))throw new IOException("invalid");
            progress.accept(Long.parseLong(line.substring(9)));
        }
    }
    synchronized void apply(boolean restart)throws IOException {
        send(restart?"RESTART":"EXIT");
        handedOff=true;
    }
    public synchronized void close(){
        if(closed||handedOff)return;
        closed=true;
        final Process child=process;
        final Path dir=stage;
        if(dir==null)return;
        // Never wait for network reads, file locks or recursive cleanup on the EDT.
        Thread cleanup=new Thread(()->{
            try {
                if(child!=null){child.destroy();child.waitFor();}
                if(!Files.isSymbolicLink(dir)){
                    try(java.util.stream.Stream<Path> files=Files.walk(dir)){
                        files.sorted(java.util.Comparator.reverseOrder()).forEach(path->{
                            try{Files.deleteIfExists(path);}catch(IOException ignored){}
                        });
                    }
                }
            }catch(IOException ignored){}catch(InterruptedException e){Thread.currentThread().interrupt();}
        },"huatan-cancel-update");
        cleanup.start();
    }
}
