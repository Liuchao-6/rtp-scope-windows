package com.liuchao.rtpscope.core;

import java.io.*;
import java.util.*;
import com.liuchao.rtpscope.core.CaptureEngine.*;

/** Compare one selected packet and its neighbours across capture points, without assuming shared RTP clocks. */
public final class MediaTrace {
    private static final int RADIUS=10;
    public static final class Source {
        private final RtpStream stream;
        public final int index,from,to;
        public Source(RtpStream s,int selected){
            stream=s;index=selected;from=Math.max(0,index-RADIUS);to=Math.min(s.packets.size(),index+RADIUS+1);
        }
        public String describe(int i){
            RtpPacket p=stream.packets.get(i);
            return (i==index?"▶ ":"")+"#"+p.frameNumber+" Seq "+p.sequence+" TS "+p.timestamp+" M="+(p.marker?1:0);
        }
    }
    private final Source source;
    public final String[] results;
    public final String summary;
    public MediaTrace(Source src,RtpStream target)throws IOException{
        source=src;
        RtpStream s=src.stream;
        int size=src.to-src.from;
        results=new String[size];
        int[] hits=new int[size],first=new int[size];
        byte[][] packets=new byte[size][];
        Map<Integer,List<Integer>> hashes=new HashMap<>();
        for(int i=0;i<size;i++){
            packets[i]=s.packets.get(i+src.from).payload();
            hashes.computeIfAbsent(Arrays.hashCode(packets[i]),k->new ArrayList<>()).add(i);
        }
        if(s.codec.equals(target.codec)&&s.clock==target.clock){
            int pos=0;
            for(RtpPacket p:target.packets){
                check();
                byte[] data=p.payload();List<Integer> candidates=hashes.get(Arrays.hashCode(data));
                if(candidates!=null)for(int i:candidates)if(Arrays.equals(data,packets[i])){hits[i]++;first[i]=pos;}
                pos++;
            }
        }
        int exact=0,ambiguous=0;
        for(int i=0;i<size;i++){
            if(hits[i]==1){results[i]="载荷唯一相同 · "+label(target,first[i]);exact++;}
            else if(hits[i]>1){results[i]="相同载荷 "+hits[i]+" 处，无法唯一定位";ambiguous++;}
            else results[i]="未匹配";
        }
        int selected=src.index-src.from;
        if(hits[selected]==0)results[selected]=similar(src,target);
        summary=target.codec+" · 附近 "+size+" 包：唯一相同 "+exact+"，多候选 "+ambiguous+"，未精确命中 "+(size-exact-ambiguous);
    }
    private static void check()throws IOException{if(Thread.currentThread().isInterrupted())throw new InterruptedIOException("已取消对照");}
    private static String label(RtpStream s,int pos){
        RtpPacket p=s.packets.get(pos);
        return "#"+p.frameNumber+" Seq "+p.sequence+" TS "+p.timestamp+" M="+(p.marker?1:0)
            +(pos==0?"":" ΔTS "+(int)(p.timestamp-s.packets.get(pos-1).timestamp));
    }
    // 8 kHz, 5 ms log-energy envelope. Compare context, not just one short (often silent) packet.
    private static final class Envelope {
        final int[] offset;
        final double[] db=new double[240001];
        int count;
        Envelope(RtpStream stream)throws IOException{
            offset=new int[stream.packets.size()+1];
            int n=0,samples=0;double sum=0;
            try(MediaDecoder decoder=new MediaDecoder(stream,8000)){
                for(RtpPacket packet:stream.packets){
                    check();offset[n++]=count;
                    for(short sample:decoder.decode(packet.payload())){
                        sum+=(double)sample*sample;
                        if(++samples==40){
                            if(count>=db.length)throw new IOException("相似度对照限 20 分钟音频");
                            db[count++]=10*Math.log10(1+sum/40);samples=0;sum=0;
                        }
                    }
                }
            }
            offset[n]=count;
        }
    }
    private static String similar(Source src,RtpStream target)throws IOException{
        Envelope a,b;
        try{a=new Envelope(src.stream);b=new Envelope(target);}
        catch(InterruptedIOException e){throw e;}
        catch(IOException e){return "未精确命中；无法估算相似度："+e.getMessage();}
        int mid=a.offset[src.index],lo=Math.max(0,mid-60),hi=Math.min(a.count,mid+60),n=hi-lo;
        if(n<24||b.count<n)return "未精确命中；上下文不足";
        double mean=0,power=0;
        for(int i=lo;i<hi;i++)mean+=a.db[i]/n;
        for(int i=lo;i<hi;i++){a.db[i]-=mean;power+=a.db[i]*a.db[i];}
        if(power<n*4||mean<20)return "未精确命中；静音或能量变化不足";
        double best=-1,second=-1;int at=0;
        double[] scores=new double[b.count-n+1];
        for(int j=0;j<scores.length;j++){
            if(j%1024==0)check();
            double sum=0,sq=0,dot=0;
            for(int k=0;k<n;k++){
                double y=b.db[j+k];sum+=y;sq+=y*y;dot+=a.db[k+lo]*y;
            }
            double v=sq-sum*sum/n;
            scores[j]=v<n*4?-1:dot/Math.sqrt(power*v);
            if(scores[j]>best){at=j;best=scores[j];}
        }
        for(int i=0;i<scores.length;i++)if(Math.abs(i-at)>12)second=Math.max(second,scores[i]);
        if(best<0.8)return "未匹配 · 波形相似度不足";
        String score=String.format(Locale.ROOT,"上下文相关 %.2f",best);
        if(second>best-.06)return score+" · 多个相似位置";
        int bin=at+mid-lo;
        int pos=Arrays.binarySearch(b.offset,bin);
        pos=Math.min(b.offset.length-2,pos<0?-pos-2:pos);
        return score+(best>=.93?" · 较高":" · 一般")+" · 约 "+label(target,Math.max(0,pos));
    }
    public String report(){
        StringBuilder b=new StringBuilder(summary).append("\n");
        for(int i=0;i<results.length;i++)b.append("\n").append(source.describe(i+source.from)).append("    →    ").append(results[i]);
        return b.toString();
    }
}
