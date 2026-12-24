package com.liuchao.rtpscope.core;

import com.liuchao.rtpscope.core.MediaRoute.Point;
import java.util.*;
import java.util.concurrent.CancellationException;

/** Unmatched reference payloads between two exact, ordered observations. Not a packet-loss counter. */
public final class RouteGaps {
    public static final String[] COLUMNS={"相邻点","P1 序号","入口声音","音频时长","平均 dBFS","上游跨度","下游跨度","时间判断"};
    public static final String GUIDE="按 P1 每包 RMS 估计：≥ −38 dBFS 有声，≤ −50 dBFS 静音，其余低能量。有声可能包括按键音或噪声。跨度取前后共同定位包的 RTP 时间差。";
    private final List<Point> points;
    private final Point ref;
    private final List<Pair> pairs=new ArrayList<>();
    private int size;
    private final Totals all=new Totals();

    private static final class Totals {
        int count,voice,silent,low,unknown,invalid;
        long ticks,voicedTicks;
        double power;
        void add(Point ref,int i){
            count++;
            double level=ref.db[i];int duration=ref.ticks[i];
            boolean sound=level>=-38;
            if(Double.isNaN(level))unknown++;
            else if(sound)voice++;
            else if(level<=-50)silent++;
            else low++;
            if(duration<=0){invalid++;return;}
            ticks+=duration;
            if(sound)voicedTicks+=duration;
            if(!Double.isNaN(level))power+=Math.pow(10,level/10)*duration;
        }
        String type(){
            if(voice>0)return voice==count?"有声":"含有声";
            if(unknown>0)return "能量不全";
            return silent==count?"静音":"低能量";
        }
        String breakdown(){
            return "有声 "+voice+" · 静音 "+silent+" · 低能量 "+low+" · 未知 "+unknown;
        }
        String duration(int clock){return invalid==0?ms(ticks,clock):"时长不全";}
        String db(){
            if(unknown!=0||invalid!=0||ticks==0)return "未知";
            return number(10*Math.log10(power/ticks));
        }
    }
    private static String number(double d){
        return d==Math.rint(d)?Long.toString(Math.round(d)):String.format(Locale.ROOT,"%.1f",d);
    }
    private static String ms(long ticks,int clock){return number(ticks*1000./clock)+" ms";}
    static String level(Point ref,int i){
        double db=ref.db[i];
        return (Double.isNaN(db)?"能量未知":(db>=-38?"有声 ":db<=-50?"静音 ":"低能量 ")+number(db)+" dBFS")+
            " · "+(ref.ticks[i]>0?ms(ref.ticks[i],ref.clock):"时长未知");
    }
    private static final class Pair {
        final Totals totals=new Totals();
        int[] bounds=new int[8];
        int length;
        void append(int i){
            if(length==bounds.length)bounds=Arrays.copyOf(bounds,length*2);
            bounds[length++]=i;
        }
    }
    static boolean missing(Point a,Point b,int i){
        return a.at[i]>=0&&b.at[i]==-1&&i>b.first&&i<b.last;
    }
    RouteGaps(List<Point> points){
        this.points=points;ref=points.get(0);
        pairs.add(new Pair());
        for(int k=1;k<points.size();k++){
            Point a=points.get(k-1),b=points.get(k);
            Pair pair=new Pair();pairs.add(pair);
            if(!a.matched()||!b.matched()||a.approx||b.approx)continue;
            boolean open=false;
            for(int i=0;i<ref.at.length;i++){
                if((i&4095)==0&&Thread.currentThread().isInterrupted())throw new CancellationException();
                boolean gap=missing(a,b,i);
                if(gap!=open){pair.append(i);open=gap;}
                if(gap){pair.totals.add(ref,i);all.add(ref,i);}
            }
            // The final frame is never inside the overlap. Bounds are [start, end).
            size+=pair.length/2;
        }
    }
    public int size(){return size;}
    public String summary(){
        if(size==0)return "未发现可比较的区间内未匹配段";
        return "未匹配 "+size+" 段 / "+all.duration(ref.clock)+" · "+all.breakdown()+"（帧）· 按相邻点分别统计";
    }
    public String pairSummary(int k){
        Pair p=pairs.get(k);Totals t=p.totals;
        return t.count==0?"":"未匹配 "+p.length/2+" 段 / "+t.duration(ref.clock)+" · "+t.breakdown()+
            (t.voice>0&&t.invalid==0?" · 有声 "+ms(t.voicedTicks,ref.clock):"");
    }

    public Segment get(int index){
        if(index<0||index>=size)throw new IndexOutOfBoundsException();
        for(int k=1;k<pairs.size();k++){
            Pair p=pairs.get(k);
            if(index<p.length/2)return new Segment(k,p.bounds[2*index],p.bounds[2*index+1]);
            index-=p.length/2;
        }
        throw new IndexOutOfBoundsException();
    }
    public int indexOf(int refIndex){
        int base=0;
        for(Pair p:pairs){
            int i=Arrays.binarySearch(p.bounds,0,p.length,refIndex);
            if(i<0)i=-i-2;
            if(i>=0&&i%2==0)return base+i/2;
            base+=p.length/2;
        }
        return -1;
    }
    public final class Segment {
        public final int point,start,end;
        private final Totals t=new Totals();
        private final Point up,down;
        private final int u0,u1,d0,d1;
        private final boolean ordered;
        private int seenAgain;
        public final String verdict;
        Segment(int k,int from,int to){
            point=k;start=from;end=to;
            up=points.get(k-1);down=points.get(k);
            u0=up.at[from-1];u1=up.at[to];d0=down.at[from-1];d1=down.at[to];
            boolean ok=u0>=0&&d0>=0&&u1>u0&&d1>d0;
            for(int i=start;i<end;i++){
                t.add(ref,i);
                for(int j=k+1;j<points.size();j++){
                    Point later=points.get(j);
                    if(!later.approx&&later.position(i)>=0){seenAgain++;break;}
                }
                if(up.at[i]!=u0+i-start+1)ok=false;
            }
            ordered=ok&&u1==u0+end-start+1;
            verdict=judge();
        }
        private int delta(Point p,int left,int right){return p.ts[right]-p.ts[left];}
        private String span(Point p,int left,int right){
            if(left<0||right<=left)return "—";
            return ms(delta(p,left,right),p.clock);
        }
        private String judge(){
            if(!ordered)return "前后定位不足";
            if(d1!=d0+1)return "下游另有包";
            if((down.flags[d1]&Point.COMP)==0)return "下游序号不连续";
            for(int j=u0+1;j<=u1;j++){
                if((up.flags[j]&Point.COMP)==0)return "上游序号不连续";
                if(up.step[j]!=up.expected[j])return "上游时钟不规则";
            }
            int a=delta(up,u0,u1),b=delta(down,d0,d1);
            if(a<=0||b<=0||up.clock!=down.clock||t.invalid!=0)return "时钟不可比";
            if(down.alarm(d1))return "下游时钟异常";
            if(a==b)return "跨度保留";
            if(a-b==t.ticks)return "疑似时间压缩";
            return a>b?"跨度缩短":"跨度增大";
        }
        private String anchors(int k,Point p,int left,int right){
            String prefix="P"+k+" ";
            if(left<0||right<=left)return prefix+"前后缺少有序的唯一匹配包";
            String arrival=p.arrivalUs==null?"未知":ms(p.arrivalUs[right]-p.arrivalUs[left],1000000);
            return prefix+"#"+p.frames[left]+"/Seq "+p.seq[left]+" → #"+p.frames[right]+"/Seq "+p.seq[right]+" · ΔTS "+delta(p,left,right)+" ("+
                span(p,left,right)+") · 到包跨度 "+arrival+" · 后包 M="+(p.marker(right)?1:0);
        }
        public int voiceFrames(){return t.voice;}
        public String value(int col){
            switch(col){
                case 0:return "P"+point+" → P"+(point+1);
                case 1:return ref.seq[start]+(end>start+1?"–"+ref.seq[end-1]:"");
                case 2:return t.type();
                case 3:return t.duration(ref.clock);
                case 4:return t.db();
                case 5:return span(up,u0,u1);
                case 6:return span(down,d0,d1);
                default:return verdict;
            }
        }
        public String detail(){
            return value(0)+" · P1 Seq "+value(1)+" · "+t.count+" 帧 / "+value(3)+" · "+t.breakdown()+" · 平均 "+value(4)+" dBFS\n"+
                anchors(point,up,u0,u1)+"\n"+anchors(point+1,down,d0,d1)+"\n"+
                verdict+"。"+(seenAgain>0?seenAgain+" 帧在后续点再次匹配，请核对点位顺序或路径。":"")+(t.voice>0?"入口含有声帧，建议循环试听核对。":t.silent==t.count?"入口为静音。":"音量较低或证据不足。")+
                (d0>=0&&d1>d0+1?"下游中间还有 "+(d1-d0-1)+" 包，可能存在重打包或载荷变化。":"")+
                "未匹配不能单独证明丢包。";
        }
    }
}
