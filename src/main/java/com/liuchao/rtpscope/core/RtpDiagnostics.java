package com.liuchao.rtpscope.core;

import java.io.*;
import java.util.*;
import com.liuchao.rtpscope.core.CaptureEngine.*;

/** Per-PT audio clock evidence. Sequence loss remains the cross-PT QualityAnalyzer's job. */
public final class RtpDiagnostics {
    private static final int HISTORY=512, MAX_EVENTS=256;
    public static final String[] FILTERS={"全部","异常","Marker","静音","低能量","时间戳复用","发包间隔","重复载荷","语音候选"};
    public static final String[] COLUMNS={"帧号","抓包时间","相对 ms","Seq","时间戳","ΔTS","预期","M","字节","到包 ms","Skew ms","dBFS","能量","说明"};
    public static final class Summary implements Serializable {
        public int back,equal,forward,shortStep,resets,reused,markers,firstMarker,pauses,atMarker;
        public final List<Point> points=new ArrayList<>();
        public int anomalies(){return back+equal+forward+shortStep+resets;}
        public String text(){
            return "时间戳异常 "+anomalies()+"（回退 "+back+"，相邻重复 "+equal+"，前跳 "+forward+"，增量不足 "+shortStep+"，基准跳变 "+resets+"）"
                +"\n跨包复用 "+reused+" · Marker "+markers+"（首包 "+firstMarker+"，同时异常 "+atMarker+"） · 疑似停发 "+pauses;
        }
        public String evidence(){
            StringBuilder b=new StringBuilder(text());
            int n=0;
            for(Point p:points)if(p.alarm&&n++<5)b.append("\n").append(CallHealth.time(p.us)).append(" · ").append(p.label);
            return b.toString();
        }
    }
    public static final class Point implements Serializable {
        public int index; public long us,ts; public String label; public boolean alarm;
        Point(Row r){index=r.index;us=r.us;ts=r.ts;alarm=r.abnormal();
            label="#"+r.frame+" Seq "+r.seq+" · "+r.note+" · ΔTS "+r.stepText()+" / "+r.expected+" · M="+(r.marker?1:0);}
    }
    public static final class Row {
        public long us,ts;
        public int index,frame,seq,step,expected,bytes,ticks,reuse=-1;
        public boolean marker,bad,interval,repeated,order,conflict,comparable;
        public double arrival,skew,db=Double.NaN;
        public String note="";
        void mark(String message){note=note.isEmpty()?message:note+"；"+message;}
        public boolean abnormal(){return bad||order||conflict||reuse>=0;}
        public boolean quiet(){return db<=-50;}
        public boolean voice(){return db>=-38;}
        public String energy(){return Double.isNaN(db)?"未知":quiet()?"静音":voice()?"语音候选":"低能量";}
        public String stepText(){return index==0?"—":Integer.toString(step);}
        public boolean matches(int filter,String q){
            if(filter==1&&!abnormal()||filter==2&&!marker||filter==3&&!quiet()||filter==4&&!(db>-50&&db<-38)
                ||filter==5&&reuse<0||filter==6&&!interval||filter==7&&!repeated||filter==8&&!voice())return false;
            return q.isEmpty()||(frame+" "+seq+" "+ts+" "+step+" "+note+" "+energy()).contains(q)||CallHealth.time(us).contains(q);
        }
        public String value(int col,long start){
            switch(col){
                case 0:return Integer.toString(frame);
                case 1:return CallHealth.time(us);
                case 2:return fmt((us-start)/1000.);
                case 3:return Integer.toString(seq);
                case 4:return Long.toString(ts);
                case 5:return stepText();
                case 6:return !comparable||expected<=0?"—":Integer.toString(expected);
                case 7:return marker?"1":"0";
                case 8:return Integer.toString(bytes);
                case 9:return fmt(arrival);
                case 10:return fmt(skew);
                case 11:return fmt(db);
                case 12:return energy();
                default:return note;
            }
        }
        public String description(long start){
            return "#"+frame+" · Seq "+seq+" · TS "+ts+" · M="+(marker?1:0)+"\n"+CallHealth.time(us)+" · +"+value(2,start)+" ms\nΔTS "+stepText()+" / 预期 "+value(6,start)
                +" · "+bytes+" B · 到包 "+fmt(arrival)+" ms · Skew "+fmt(skew)+" ms\n"+energy()+" "+fmt(db)+" dBFS"+(note.isEmpty()?"":" · "+note);
        }
    }
    private static String fmt(double d){return Double.isNaN(d)?"—":String.format(Locale.ROOT,"%.2f",d);}
    public final List<Row> rows=new ArrayList<>();
    public final RtpStream stream;
    public final Summary summary=new Summary();
    public final long start;
    private int voice,quiet,low,repeats,conflicts,midMarkers,resumeMarkers,unknown;
    private long leadingUs,zeroTicks; private int zeroPackets;
    private final StringBuilder intervals=new StringBuilder(),keys=new StringBuilder();
    private RtpDiagnostics(RtpStream s){stream=s;start=s.packets.isEmpty()?0:s.firstUs();}
    public static Summary summary(RtpStream s,boolean reliable){
        if(!s.playable()||!s.clockKnown||s.clock<=0||s.isDtmf())return null;
        RtpDiagnostics d=new RtpDiagnostics(s);
        try{d.scan(reliable,null);}catch(IOException e){throw new UncheckedIOException(e);}
        return d.summary;
    }
    public static RtpDiagnostics inspect(RtpStream s,Analysis a)throws IOException{
        if(!s.playable()||!s.clockKnown||s.clock<=0||s.packets.isEmpty())throw new IOException("请选择一条可解码的音频流");
        if(s.packets.size()>400000)throw new IOException("逐包查看限单路 40 万包，请先按时间分段。全程时钟统计仍可查看。");
        RtpDiagnostics d=new RtpDiagnostics(s);
        try(MediaDecoder decoder=new MediaDecoder(s,8000)){d.scan(s.quality==null||s.quality.reliableTimestamps,decoder);}
        if(a!=null)d.context(a);
        return d;
    }
    private static double level(short[] pcm){
        if(pcm.length==0)return Double.NaN;
        double sum=0;for(short sample:pcm)sum+=(double)sample*sample;
        return 10*Math.log10(Math.max(1e-12,sum/(pcm.length*1073741824.0)));
    }
    // Stream observations to multi-point comparisons without keeping all Row objects alive.
    static Summary visit(RtpStream s,boolean reliable,java.util.function.Consumer<Row> observer)throws IOException{
        RtpDiagnostics d=new RtpDiagnostics(s);
        d.scan(reliable,null,observer);
        return d.summary;
    }
    private void scan(boolean reliable,MediaDecoder decoder)throws IOException{scan(reliable,decoder,null);}
    private void scan(boolean reliable,MediaDecoder decoder,java.util.function.Consumer<Row> observer)throws IOException{
        final boolean deep=decoder!=null;
        Map<Long,Row> recent=new LinkedHashMap<Long,Row>(){
            protected boolean removeEldestEntry(Map.Entry<Long,Row> e){return size()>HISTORY;}
        };
        Row prev=null,high=null;
        long baseUs=start,elapsed=0;
        byte[] last=null;
        int silence=-1,n=0;
        List<Point> ordinary=new ArrayList<>();
        for(RtpPacket p:stream.packets){
            if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
            Row r=new Row();r.index=n++;r.frame=p.frameNumber;r.seq=p.sequence;r.ts=p.timestamp;r.us=p.timeUs;
            r.bytes=p.payloadSize();r.marker=p.marker;
            try{r.ticks=AudioRenderer.sampleCount(stream,p);}catch(IllegalArgumentException|IndexOutOfBoundsException ex){r.ticks=0;}
            r.arrival=!reliable||prev==null?Double.NaN:(r.us-prev.us)/1000.;
            int ahead=high==null?1:(short)(r.seq-high.seq);
            boolean restart=Math.abs(ahead)>3000;
            if(prev!=null){
                r.expected=prev.ticks;r.step=(int)(r.ts-prev.ts);
                r.comparable=ahead==1&&prev==high;
                if(restart){r.order=true;r.mark("序号基准跳变");}
                else if(ahead<=0){r.order=true;r.mark(ahead==0?"序号重复":"乱序到达");}
                else if(!r.comparable){r.mark("序号不相邻或跨 PT，跳过步长判断");}
                else if(RtpTimeline.discontinuity(r.step,reliable?r.us-prev.us:0,stream.clock)){
                    r.bad=true;summary.resets++;r.mark("时钟基准跳变");restart=true;
                }else if(r.step!=r.expected&&r.expected>0){
                    double ms=r.step*1000./stream.clock;
                    if(r.step>r.expected&&reliable&&Math.abs(r.arrival-ms)<=Math.min(40,(r.step-r.expected)*500./stream.clock)){
                        summary.pauses++;r.interval=true;r.mark("到包与时钟同步间歇，可能为静音抑制");
                    }else{
                        r.bad=true;
                        if(r.step<0){summary.back++;r.mark("时间戳回退 "+fmt(-ms)+" ms");}
                        else if(r.step==0){summary.equal++;r.mark("时间戳相邻重复");}
                        else if(r.step>r.expected){summary.forward++;r.mark("时间戳前跳");}
                        else{summary.shortStep++;r.mark("增量不足");}
                    }
                }
                if(r.arrival>=Math.max(80,prev.ticks*1500./stream.clock)&&!r.interval){r.interval=true;r.mark("到包间隔较长");}
            }
            if(restart){recent.clear();baseUs=r.us;elapsed=0;}
            else if(prev!=null)elapsed+=r.step;
            r.skew=reliable?(r.us-baseUs)/1000.-elapsed*1000./stream.clock:Double.NaN;
            if(deep){
                byte[] payload=p.payload();
                try{r.db=level(decoder.decode(payload));}catch(InterruptedIOException e){throw e;}
                catch(IOException|IllegalArgumentException|IndexOutOfBoundsException ex){r.mark("本包解码失败");}
                if(r.index==zeroPackets&&r.db<=-110){zeroPackets++;zeroTicks+=r.ticks;}
                if(r.voice())voice++;else if(r.quiet())quiet++;else if(!Double.isNaN(r.db))low++;else unknown++;
                if(Arrays.equals(last,payload)){repeats++;r.repeated=true;r.mark("相邻载荷相同");}
                last=payload;
                if(silence>=0&&(!r.quiet()||r.interval||!r.comparable)){silence(silence,prev.index);silence=-1;}
                if(r.quiet()&&silence<0)silence=r.index;
                if(prev!=null&&prev.quiet()&&r.voice())r.mark("静音转有声");
                if(prev!=null&&prev.voice()&&r.quiet())r.mark("有声转静音");
                if(r.interval&&intervals.length()<24000)intervals.append("\n#").append(r.frame).append(" · 到包间隔 ").append(fmt(r.arrival)).append(" ms · ").append(r.note);
            }
            Row old=recent.get(r.ts);
            if(old!=null&&old.seq!=r.seq&&ahead>0){
                summary.reused++;r.reuse=old.index;r.mark("复用 #"+old.frame+" Seq "+old.seq+" 的时间戳");
                if(deep&&(old.voice()&&r.quiet()||old.quiet()&&r.voice())){
                    conflicts++;r.conflict=true;r.mark("静音/有声冲突");
                }
            }
            if(ahead>0||restart){high=r;recent.put(r.ts,r);}
            if(r.marker){
                summary.markers++;
                if(prev==null){summary.firstMarker++;r.mark("首包 M");}
                else if(r.interval||deep&&prev.quiet()&&r.voice()){resumeMarkers++;r.mark("间歇/静音后 M");}
                else if(deep&&prev.voice()&&r.voice()){midMarkers++;r.mark("有声段中 M");}
                else r.mark("Marker");
                if(r.bad)summary.atMarker++;
            }
            if(r.abnormal()&&summary.points.size()<MAX_EVENTS)summary.points.add(new Point(r));
            else if(r.marker&&ordinary.size()<64)ordinary.add(new Point(r));
            if(observer!=null)observer.accept(r);
            if(deep)rows.add(r);
            prev=r;
        }
        if(silence>=0)silence(silence,prev.index);
        summary.points.addAll(ordinary);
    }
    private long endUs(Row r){return r.us+Math.round(r.ticks*1000000./stream.clock);}
    private void silence(int from,int to){
        Row first=rows.get(from),last=rows.get(to);
        long duration=endUs(last)-first.us;
        if(from==0)leadingUs=duration;
        if(intervals.length()<24000)intervals.append("\n#").append(first.frame).append(" — #").append(last.frame)
            .append(" · 静音 ").append(to-from+1).append(" 包 · ").append(CallHealth.duration(duration));
    }
    private int lower(long time){
        int l=0,h=rows.size();
        while(l<h){int m=(l+h)>>>1;if(rows.get(m).us<time)l=m+1;else h=m;}
        return l;
    }
    private void signal(String label,long time){
        if(time<0)return;
        keys.append(label).append(" · ").append(CallHealth.time(time)).append("\n");
        int i=lower(time);
        if(i<rows.size())keys.append("随后首包 #").append(rows.get(i).frame).append(" · +").append(fmt((rows.get(i).us-time)/1000.)).append(" ms\n");
        for(int j=lower(time-500000);j<rows.size()&&rows.get(j).us<=time+500000;j++){
            Row r=rows.get(j);if(r.bad||r.marker)keys.append("  #").append(r.frame).append(" · ").append(r.note).append("\n");
        }
    }
    private void context(Analysis a){
        if(stream.callId==null||stream.callId.isEmpty())return;
        for(Call c:a.calls)if(stream.callId.equals(c.id)){
            CallHealth h=CallHealth.inspect(a,c.id);signal("INVITE 成功响应",h.answerUs);signal("ACK",h.ackUs);break;
        }
        for(DtmfParser.Event e:a.events){
            if(!stream.callId.equals(e.callId))continue;
            long at=e.firstSeenUs,end=at+(e.durationKnown?Math.round(e.durationMs()*1000):0);
            int markers=0,bad=0;Row before=null,after=null;
            for(int i=lower(at-3000000);i<rows.size()&&rows.get(i).us<=end+3000000;i++){
                Row r=rows.get(i);if(r.marker)markers++;if(r.abnormal())bad++;
                if(r.voice()&&r.us<at)before=r;
                if(r.voice()&&after==null&&r.us>=end)after=r;
            }
            keys.append("\n按键 ").append(e.key).append(" · ").append(e.typeCode()).append(" · ").append(CallHealth.time(at))
                .append("\n前一有声包 ").append(before==null?"未见":"#"+before.frame+" "+CallHealth.time(before.us))
                .append("\n后一有声包 ").append(after==null?"未见":"#"+after.frame+" "+CallHealth.time(after.us))
                .append(e.durationKnown?" · 距按键结束 ":" · 距按键开始 ").append(after==null?"未知":fmt((after.us-end)/1000.)+" ms")
                .append("\nMarker ").append(markers).append(" · 异常 ").append(bad).append("\n");
            if(keys.length()>48000){keys.append("其余按键请查看按键列表。");break;}
        }
    }
    public String overview(){
        return summary.text()+"\n有声段中 M "+midMarkers+" · 间歇/静音后 M "+resumeMarkers+" · 静音/有声冲突 "+conflicts+
            "\nMarker 仅作定位。Skew = 分段内抓包经过时间 − RTP 经过时间，单位 ms。";
    }
    public String levels(){
        return "开头近零电平 "+zeroPackets+" 包 · "+fmt(zeroTicks*1000./stream.clock)+" ms（≤ −110 dBFS）\n前导静音 "+CallHealth.duration(leadingUs)+" · 相邻相同载荷 "+repeats+" 包\n静音 "+quiet+" · 低能量 "+low+" · 语音候选 "+voice+" · 未知 "+unknown+
            "\n按解码 RMS 估计：≤ −50 dBFS 静音，≥ −38 dBFS 有声。音乐、按键音和噪声也可能有声。\n下列时长按抓包时间估算。"+
            intervals+(intervals.length()>=24000?"\n更多记录见逐包列表。":"");
    }
    public String ivr(){
        return "当前方向 · 接通前后各 500 ms / 同通话按键前后各 3 秒\n按能量估计，不能确认是 IVR 应答。\n\n"+(keys.length()==0?"未见关联接通信令或按键":keys.toString());
    }
    public int[] filter(int filter,String query){
        int[] indices=new int[rows.size()];int count=0;String q=query.trim();
        for(Row r:rows)if(r.matches(filter,q))indices[count++]=r.index;
        return Arrays.copyOf(indices,count);
    }
    public void csv(OutputStream out,int[] indices)throws IOException{
        Writer writer=new BufferedWriter(new OutputStreamWriter(out,"UTF-8"));
        writer.write("\ufeff"+String.join(",",COLUMNS)+"\r\n");
        for(int index:indices){
            Row row=rows.get(index);
            for(int i=0;i<COLUMNS.length;i++){if(i>0)writer.write(',');writer.write("\""+row.value(i,start).replace("\"","\"\"")+"\"");}
            writer.write("\r\n");
        }
        writer.flush();
    }
}
