package com.liuchao.rtpscope.core;

import java.io.*;
import java.util.*;
import com.liuchao.rtpscope.core.CaptureEngine.*;

/** One full reference direction, with detached snapshots so each target capture can be closed immediately. */
public final class MediaRoute {
    private static final int NONE=-1, MANY=-2;
    public static final int MAX_PACKETS=400000;
    private final RtpStream reference;
    private final Map<Long,Integer> index=new HashMap<>();
    private final boolean[] repeated;
    private Energy sourceAudio;
    public final Point origin;
    public final int size;

    public MediaRoute(RtpStream source)throws IOException{this(RtpDiagnostics.inspect(source,null));}
    public MediaRoute(RtpDiagnostics data)throws IOException{
        RtpStream source=data.stream;
        if(!eligible(source)||source.packets.size()>MAX_PACKETS)throw new IOException("参考方向须可解码且不超过 40 万包");
        reference=source;size=source.packets.size();repeated=new boolean[size];
        int[] identity=new int[size];
        for(int i=0;i<size;i++){
            check();identity[i]=i;
            long key=fingerprint(source.packets.get(i).payload());
            Integer old=index.putIfAbsent(key,i);
            if(old!=null)repeated[old]=repeated[i]=true;
        }
        origin=new Point(source,identity,false,1,"参考方向",source.quality==null||source.quality.reliableTimestamps,data);
    }
    public static boolean eligible(RtpStream s){return s.playable()&&s.clockKnown&&!s.packets.isEmpty()&&s.clock>0;}
    public static String name(RtpStream s){return s.src+" → "+s.dst+" · "+s.codec+" · "+s.packets.size()+" 包 · SSRC "+s.ssrc;}
    private static void check()throws InterruptedIOException{
        if(Thread.currentThread().isInterrupted())throw new InterruptedIOException("已停止媒体对照");
    }
    // Only a lookup key: verify payload bytes before admitting an exact anchor.
    private static long fingerprint(byte[] data){
        long h=0xcbf29ce484222325L;
        for(byte b:data)h=(h^(b&255))*0x100000001b3L;
        return h;
    }
    private boolean sameEncoding(RtpStream s){
        return reference.codec.equals(s.codec)&&reference.clock==s.clock&&Objects.equals(reference.fmtp,s.fmtp);
    }
    private static final class Candidate {
        final RtpStream stream;
        int ordinal,anchors,ordered;
        double score;
        Energy.Alignment alignment;
        Candidate(RtpStream s,int i){stream=s;ordinal=i;}
        String label(){
            String proof=alignment==null?"唯一载荷 "+anchors+" · 顺序一致 "+ordered:"能量窗口 "+alignment.votes+" · 平均相关 "+decimal(alignment.mean);
            return ordinal+" · "+name(stream)+" · "+proof;
        }
    }
    private static String decimal(double v){return String.format(Locale.ROOT,"%.2f",v);}
    private int[] exact(Candidate c)throws IOException{
        int[] map=new int[size];Arrays.fill(map,NONE);
        if(!sameEncoding(c.stream))return map;
        for(int i=0;i<size;i++)if(repeated[i])map[i]=MANY;
        int pos=0;
        for(RtpPacket p:c.stream.packets){
            check();byte[] payload=p.payload();
            Integer i=index.get(fingerprint(payload));
            if(i!=null&&map[i]!=MANY&&Arrays.equals(reference.packets.get(i).payload(),payload))
                map[i]=map[i]==NONE?pos:MANY;
            pos++;
        }
        return map;
    }
    private void rank(Candidate c)throws IOException{
        if(!sameEncoding(c.stream))return;
        Set<Integer> seen=new HashSet<>(),multiple=new HashSet<>();
        List<Integer> hits=new ArrayList<>();
        for(RtpPacket p:c.stream.packets){
            check();byte[] payload=p.payload();
            Integer i=index.get(fingerprint(payload));
            if(i==null||repeated[i]||multiple.contains(i))continue;
            if(!Arrays.equals(reference.packets.get(i).payload(),payload))continue;
            if(seen.add(i))hits.add(i);else multiple.add(i);
        }
        c.anchors=seen.size()-multiple.size();
        int[] tails=new int[c.anchors];
        for(int i:hits)if(!multiple.contains(i)){
            int k=Arrays.binarySearch(tails,0,c.ordered,i);
            if(k<0)k=~k;
            tails[k]=i;
            if(k==c.ordered)c.ordered++;
        }
        if(c.anchors>0)c.score=c.ordered/(double)size*c.ordered/c.anchors;
    }
    private boolean strong(Candidate c){
        return c.ordered>=Math.max(5,Math.min(24,size/5))&&c.ordered>=.8*c.anchors&&
               (c.ordered>=size*.08||c.ordered>=250);
    }
    /** An ordinal is a deliberate manual override, never inferred from the order of streams. */
    public Point match(Analysis capture,int ordinal)throws IOException{
        List<Candidate> list=new ArrayList<>();int i=0,skipped=0;
        for(RtpStream s:capture.streams){
            if(!eligible(s))continue;
            Candidate c=new Candidate(s,++i);
            if(ordinal>0&&ordinal!=i)continue;
            if(s.packets.size()>MAX_PACKETS){skipped++;continue;}
            rank(c);list.add(c);
        }
        if(list.isEmpty())return new Point(skipped>0?"候选超过 40 万包":"未找到可用方向");
        list.sort(Comparator.comparingDouble((Candidate c)->c.score).reversed());
        Candidate best=list.get(0);
        boolean soft=false;
        String note=skipped==0?"":" · 已跳过 "+skipped+" 路超长流";
        if(!strong(best)){
            // Never silently select from a truncated shortlist when no exact direction stands out.
            if(list.size()>24&&ordinal==0)return uncertain("精确证据不足，超过 24 路请手选",list);
            if(sourceAudio==null)try{sourceAudio=new Energy(reference);}
            catch(InterruptedIOException e){throw e;}
            catch(IOException|IllegalArgumentException e){
                if(ordinal==0)return uncertain("无法进行能量对齐，请手选",list);
                return new Point(best.stream,exact(best),false,best.ordinal,"手选 · 仅核对载荷",capture.reliableTimestamps);
            }
            List<Candidate> softMatches=new ArrayList<>();
            for(Candidate c:list){
                try{
                    Energy.Alignment a=sourceAudio.align(new Energy(c.stream));
                    if(a!=null){c.alignment=a;softMatches.add(c);}
                }catch(InterruptedIOException ex){throw ex;}
                catch(IOException|IllegalArgumentException ex){note=" · 有候选无法解码";}
            }
            softMatches.sort(Comparator.comparingDouble((Candidate c)->c.alignment.score()).reversed());
            if(!softMatches.isEmpty()){
                best=softMatches.get(0);soft=true;
                if(ordinal==0&&softMatches.size()>1&&softMatches.get(1).alignment.score()>=best.alignment.score()*.88)
                    return uncertain("多个相似方向，请手选",softMatches);
            }else if(ordinal==0)return uncertain("证据不足，请核对方向"+note,list);
        }else if(ordinal==0&&list.size()>1&&list.get(1).score>=best.score*.88)
            return uncertain("多个方向载荷相近，请手选",list);
        int[] map=soft?sourceAudio.track(new Energy(best.stream),best.alignment):exact(best);
        String why=ordinal>0?(soft?"手选 · 近似":"手选"):soft?"近似 · 能量相关 "+decimal(best.alignment.mean):"自动 · 有序载荷 "+best.ordered;
        return new Point(best.stream,map,soft,best.ordinal,why+note,capture.reliableTimestamps);
    }
    /** A manual choice refers to a stream in this one file, never to another point. */
    public static String identity(RtpStream s){
        return s.transportKey()+"|"+s.pt+"|"+s.codec+"|"+s.firstUs()+"|"+s.packets.get(0).frameNumber;
    }
    public Point matchSelected(Analysis a,String id)throws IOException{
        if(id==null)return match(a,0);
        int n=0,chosen=0;
        for(RtpStream s:a.streams)if(eligible(s)){
            n++;
            if(identity(s).equals(id)){
                if(chosen!=0)return new Point("方向标识重复，请复核抓包");
                chosen=n;
            }
        }
        return chosen==0?new Point("所选方向不存在，请重新选择"):match(a,chosen);
    }
    /** Read points one at a time. Retain no payloads, file handles or key material in the result. */
    public RouteReport analyze(List<File> files,String[] picks,TlsKeyLog keys,TlsRsaKeys rsa,java.util.function.IntConsumer progress)throws IOException{
        if(files.size()!=picks.length)throw new IllegalArgumentException("点位与方向不匹配");
        List<Point> targets=new ArrayList<>();
        for(int i=0;i<files.size();i++){
            check();
            if(progress!=null)progress.accept(i);
            Point p;
            try(InputStream in=new FileInputStream(files.get(i));
                Analysis a=CaptureEngine.readLargeSignaling(in,null,null,keys,rsa).signaling){
                p=matchSelected(a,picks[i]);
                if(a.partial)p.status=p.brief()+" · 抓包不完整"+p.status.substring(p.brief().length());
            }catch(InterruptedIOException e){throw e;}
            catch(IOException|RuntimeException e){
                check();
                p=new Point("读取或分析失败 · "+e.getClass().getSimpleName());
            }
            targets.add(p);
        }
        check();
        return new RouteReport(origin,targets);
    }
    private static Point uncertain(String status,List<Candidate> list){
        StringBuilder b=new StringBuilder(status);
        for(int i=0;i<Math.min(3,list.size());i++)b.append("\n").append(list.get(i).label());
        return new Point(b.toString());
    }

    /** Compact per-point evidence, indexed by the original packet position, never by Seq. */
    public static final class Point {
        static final int MARK=1,CLOCK=2,REUSE=4,ORDER=8,COMP=16;
        public final int ordinal;
        public final boolean approx;
        public final String label;
        private String status;
        public String details(){return status;}
        final int[] at,frames,seq,ts,step,expected;
        final byte[] flags;
        final int clock;
        final long[] arrivalUs;
        // Only the reference direction needs decoding. Its exact matches share codec and payload.
        final int[] ticks;
        final double[] db;
        public final RtpDiagnostics.Summary summary;
        public int hits,ambiguous,first=-1,last=-1,firstBad=-1;
        private Point(String reason){
            ordinal=0;approx=false;status=reason;label="";
            at=frames=seq=ts=step=expected=null;flags=null;summary=null;clock=0;arrivalUs=null;ticks=null;db=null;
        }
        Point(RtpStream s,int[] mapping,boolean soft,int number,String why,boolean reliable)throws IOException{
            this(s,mapping,soft,number,why,reliable,null);
        }
        Point(RtpStream s,int[] mapping,boolean soft,int number,String why,boolean reliable,RtpDiagnostics data)throws IOException{
            ordinal=number;approx=soft;status=why;label=name(s);at=mapping;
            int n=s.packets.size();
            frames=new int[n];seq=new int[n];ts=new int[n];flags=new byte[n];step=new int[n];expected=new int[n];
            clock=s.clock;arrivalUs=reliable?new long[n]:null;
            db=data==null?null:new double[n];ticks=data==null?null:new int[n];
            java.util.function.Consumer<RtpDiagnostics.Row> save=r->{
                int i=r.index;
                if(reliable)arrivalUs[i]=r.us;
                if(data!=null){db[i]=r.db;ticks[i]=r.ticks;}
                frames[i]=r.frame;seq[i]=r.seq;ts[i]=(int)r.ts;step[i]=r.step;expected[i]=r.expected;
                flags[i]=(byte)((r.marker?MARK:0)|(r.bad?CLOCK:0)|(r.order?ORDER:0)|(r.reuse>=0?REUSE:0)|(r.comparable&&r.expected>0?COMP:0));
                if(firstBad<0&&timing(i))firstBad=i;
            };
            if(data==null)summary=RtpDiagnostics.visit(s,reliable,save);
            else{summary=data.summary;data.rows.forEach(save);}
            for(int i=0;i<at.length;i++){
                if(at[i]>=0){hits++;if(first<0)first=i;last=i;}
                if(at[i]==MANY)ambiguous++;
            }
        }
        public boolean matched(){return at!=null;}
        public int position(int i){return matched()?at[i]:NONE;}
        boolean timing(int j){return j>=0&&(flags[j]&(CLOCK|REUSE))!=0;}
        boolean alarm(int j){return j>=0&&(flags[j]&(CLOCK|REUSE|ORDER))!=0;}
        boolean marker(int j){return j>=0&&(flags[j]&MARK)!=0;}
        public String brief(){int end=status.indexOf('\n');return end<0?status:status.substring(0,end);}
        public String stats(){
            if(!matched())return brief();
            return (approx?"近似 ":"定位 ")+hits+"/"+at.length+" · 时钟异常 "+summary.anomalies()+
                " · 回退 "+summary.back+" · 复用 "+summary.reused+" · M "+summary.markers;
        }
        public String packet(int j){
            String msg="#"+frames[j]+" Seq "+seq[j]+" TS "+Integer.toUnsignedLong(ts[j])+" M="+(marker(j)?1:0);
            if(j>0)msg+=" ΔTS "+step[j]+((flags[j]&COMP)!=0?"/"+expected[j]:"");
            if((flags[j]&CLOCK)!=0)msg+=step[j]<0?" 回退":step[j]==0?" 相邻重复":step[j]>expected[j]?" 前跳":" 增量不足";
            if((flags[j]&REUSE)!=0)msg+=" 时间戳复用";
            if((flags[j]&ORDER)!=0)msg+=" 序号异常";
            return msg;
        }
        public String cell(int i){
            if(!matched())return "待确认";
            int j=at[i];
            if(j<0)return j==MANY?"重复待定":describe(i);
            return (approx?"≈ ":"")+"#"+frames[j]+" / "+seq[j]+(marker(j)?" M":"")+(alarm(j)?" !":"");
        }
        public String describe(int i){
            if(!matched())return brief();
            if(at[i]==MANY)return "重复载荷，无法唯一定位";
            if(at[i]<0)return first<0?"未匹配":i<first||i>last?"覆盖范围外":"未匹配";
            return (approx?"约 ":"")+packet(at[i]);
        }
    }

    /** 5 ms log energy. Use distributed windows to estimate one lag, then verify locally. */
    private static final class Energy {
        static final int LIMIT=400000*4,WINDOW=100;
        final int[] offsets;
        float[] db=new float[2048];
        int count;
        Energy(RtpStream stream)throws IOException{
            offsets=new int[stream.packets.size()+1];
            int i=0,n=0;double power=0;
            try(MediaDecoder decoder=new MediaDecoder(stream,8000)){
                for(RtpPacket packet:stream.packets){
                    check();offsets[i++]=count;
                    for(short sample:decoder.decode(packet.payload())){
                        power+=(double)sample*sample;
                        if(++n==40){
                            if(count==LIMIT)throw new IOException("音频过长");
                            if(count==db.length)db=Arrays.copyOf(db,Math.min(LIMIT,db.length*2));
                            db[count++]=(float)(10*Math.log10(1+power/40));
                            power=0;n=0;
                        }
                    }
                }
            }
            offsets[i]=count;
        }
        static final class Alignment {
            int lag,votes;
            double mean;
            double score(){return mean*votes;}
        }
        double correlation(int from,Energy other,int to,int stride){
            double x=0,y=0,xx=0,yy=0,xy=0;
            for(int i=0;i<WINDOW;i+=stride){
                double a=db[from+i],b=other.db[to+i];x+=a;y+=b;xx+=a*a;yy+=b*b;xy+=a*b;
            }
            int n=WINDOW/stride;
            xx-=x*x/n;yy-=y*y/n;
            if(xx<n*9||yy<n*9||x<28*n||y<28*n)return -1;
            return (xy-x*y/n)/Math.sqrt(xx*yy);
        }

        Alignment align(Energy other)throws IOException{
            int windows=Math.min(10,count/WINDOW);
            if(windows<2||other.count<2*WINDOW)return null;
            int[] lag=new int[windows];double[] score=new double[windows];
            int used=0;
            for(int w=0;w<windows;w++){
                int start=(int)((w+.5)*count/windows)-WINDOW/2;
                if(correlation(start,this,start,1)<.99)continue;
                int best=-1,second=-1;
                double top=-1,next=-1;
                for(int j=0;j<=other.count-WINDOW;j++){
                    if((j&4095)==0)check();
                    if(correlation(start,other,j,5)<.55)continue;
                    double r=correlation(start,other,j,1);
                    if(r>top){
                        if(best<0||j-best>12){second=best;next=top;}
                        best=j;top=r;
                    }else if(j-best>12&&r>next){next=r;second=j;}
                }
                if(top<.85||second>=0&&next>top-.06)continue;
                lag[used]=best-start;score[used++]=top;
            }
            Alignment best=null;
            for(int i=0;i<used;i++){
                Alignment a=new Alignment();a.lag=lag[i];
                for(int j=0;j<used;j++)if(Math.abs(lag[j]-a.lag)<=3){
                    a.votes++;a.mean+=score[j];
                }
                if(a.votes<2||a.votes*2<=used)continue;
                a.mean/=a.votes;
                if(best==null||a.score()>best.score())best=a;
            }
            return best;
        }
        int[] track(Energy other,Alignment a)throws IOException{
            int[] map=new int[offsets.length-1];Arrays.fill(map,NONE);
            int left=Math.max(0,-a.lag),right=Math.min(count,other.count-a.lag);
            if(right-left<WINDOW)return map;
            int pos=0;
            for(int i=0;i<map.length;i++){
                check();
                int x=offsets[i],y=x+a.lag;
                if(x<left||x>=right||offsets[i+1]==x)continue;
                int start=Math.max(left,Math.min(x-WINDOW/2,right-WINDOW));
                if(correlation(start,other,start+a.lag,1)<.81)continue;
                while(pos+1<other.offsets.length&&other.offsets[pos+1]<=y)pos++;
                if(db[x]>=30&&other.db[y]>=30)map[i]=pos;
            }
            return map;
        }
    }
}
