package com.liuchao.rtpscope.core;

import com.liuchao.rtpscope.core.MediaRoute.Point;
import java.io.*;
import java.util.*;

/** Ordered by the operator, not by unrelated capture clocks. */
public final class RouteReport {
    public final List<Point> points;
    public final int count;
    public final String conclusion;
    public final RouteGaps gaps;
    public final int commonFrames;
    private final byte[] events;
    private final String[] segment;
    private static final int ISSUE=1,CHANGE=2,GAP=4,MARKER=8;
    public static final String[] FILTERS={"重点帧","时钟 / 序号异常","Marker 变化","中间未匹配","全部帧"};
    public RouteReport(Point origin,List<Point> targets){
        List<Point> p=new ArrayList<>();p.add(origin);p.addAll(targets);
        points=Collections.unmodifiableList(p);
        gaps=new RouteGaps(points);
        count=origin.at.length;events=new byte[count];segment=new String[p.size()];
        int first=-1,unknown=0,soft=0;
        for(int k=0;k<p.size();k++){
            Point b=p.get(k),a=k==0?null:p.get(k-1);
            if(!b.matched()){unknown++;segment[k]="方向未确认，跳过相邻点判断";continue;}
            if(b.approx)soft++;
            if(first<0&&b.firstBad>=0)first=k;
            int common=0,added=0,removed=0,gap=0,newClock=0;
            boolean pair=a!=null&&a.matched()&&!a.approx&&!b.approx;
            for(int i=0;i<count;i++){
                if((i&4095)==0&&Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
                int j=b.at[i];
                if(b.alarm(j))events[i]|=ISSUE;
                if(b.marker(j))events[i]|=MARKER;
                if(!pair||a.at[i]<0)continue;
                int prev=a.at[i];
                if(j>=0){
                    common++;
                    if(a.marker(prev)!=b.marker(j)){
                        events[i]|=CHANGE;
                        if(b.marker(j))added++;else removed++;
                    }
                    if(b.timing(j)&&!a.timing(prev)&&(a.flags[prev]&Point.COMP)!=0)newClock++;
                }else if(RouteGaps.missing(a,b,i)){events[i]|=GAP;gap++;}
            }
            segment[k]=k==0?"参考方向":!pair?"相邻点未确认或仅近似，不推断区间变化":
                "P"+k+" → P"+(k+1)+"：共同定位 "+common+" · 新见时钟异常/复用 "+newClock+
                " · Marker 新增 "+added+" / 消失 "+removed+" · 区间内未匹配 "+gap;
        }
        int across=0;
        if(unknown==0&&soft==0&&p.size()>1){
            frame:for(int i=0;i<count;i++){
                for(Point point:p)if(point.at[i]<0)continue frame;
                across++;
            }
        }
        commonFrames=across;
        String result;
        if(first<0)result="已选方向未见时钟异常或复用";
        else{
            Point b=p.get(first);
            result=(first==0?"参考入口已见时钟异常或复用":"按点位顺序，P"+(first+1)+" 首次观察到时钟异常或复用")+"："+
                b.packet(b.firstBad);
            if(first>0){
                int i=-1;
                for(int j=0;j<count;j++)if(b.at[j]==b.firstBad){i=j;break;}
                Point a=p.get(first-1);
                if(i>=0&&a.matched()&&!a.approx&&!b.approx&&a.at[i]>=0&&(a.flags[a.at[i]]&Point.COMP)!=0)
                    result+="；P"+first+" 同载荷帧时钟正常，重点核对 P"+first+" → P"+(first+1);
                else result+="；上一个点缺少可比证据，无法定位具体区间";
            }
        }
        if(unknown==targets.size()&&!targets.isEmpty()&&first<0)result="仅参考方向可用，请确认其他点位";
        conclusion=result+(unknown==0&&soft==0&&p.size()>1?" · 全部点位唯一匹配 "+commonFrames+"/"+count+" 帧":"")+(unknown>0?" · "+unknown+" 个点未确认":"")+(soft>0?" · "+soft+" 个点近似对齐":"");
    }
    public String segment(int k){return segment[k];}
    public String point(int k){
        Point p=points.get(k);
        String result="P"+(k+1)+" · "+p.brief();
        if(!p.matched())return result;
        result+=" · "+p.frames.length+" 包 · "+p.stats();
        if(k>0)result+=" · 重复待定 "+p.ambiguous+" · 未匹配 "+(count-p.hits-p.ambiguous)+
            (p.first>=0?" · 首末定位范围外 "+(p.first+count-1-p.last)+" 帧（含重复）":"");
        return result;
    }
    public String evidence(int i){
        StringBuilder b=new StringBuilder();
        b.append("入口 · ").append(RouteGaps.level(points.get(0),i)).append('\n');
        for(int k=0;k<points.size();k++){
            if(k>0)b.append('\n');
            b.append("P").append(k+1).append("   ").append(points.get(k).describe(i));
        }
        return b.toString();
    }
    public String reason(int i){
        int mask=events[i];
        if(mask==0)return "";
        StringJoiner j=new StringJoiner(" · ");
        if((mask&ISSUE)!=0)j.add("异常");
        if((mask&CHANGE)!=0)j.add("M 变化");
        else if((mask&MARKER)!=0)j.add("Marker");
        if((mask&GAP)!=0)j.add("未匹配");
        return j.toString();
    }
    /** Locate the next mapped occurrence, wrapping only after the last reference row. */
    public int find(String query,int after){
        String q=query.trim().toUpperCase(Locale.ROOT);
        boolean frame=q.startsWith("#"),time=q.startsWith("TS");
        long number;
        try{number=Long.parseLong(q.substring(frame?1:time?2:0).trim());}
        catch(NumberFormatException e){return -1;}
        if(number<0||number>(time?0xffffffffL:frame?Integer.MAX_VALUE:65535))return -1;
        for(int n=1;n<=count;n++){
            int i=(after+n)%count;
            for(Point p:points){
                int j=p.position(i);
                if(j>=0&&(frame?p.frames[j]:time?Integer.toUnsignedLong(p.ts[j]):p.seq[j])==number)return i;
            }
        }
        return -1;
    }
    public int[] filter(int mode){
        int[] rows=new int[count];int n=0;
        for(int i=0;i<count;i++)if(mode==4||mode==0&&events[i]!=0||mode>=1&&mode<=3&&(events[i]&(1<<(mode-1)))!=0)rows[n++]=i;
        return Arrays.copyOf(rows,n);
    }
    public static final String LIMITS="仅当前方向，按指定顺序核对。重复载荷无法唯一定位；未匹配不等于丢包，Marker 变化不代表故障。";
    /** Export only generated, non-identifying evidence. Candidate labels and file names stay in the UI. */
    public void html(OutputStream output)throws IOException{
        Writer w=new BufferedWriter(new OutputStreamWriter(output,"UTF-8"));
        w.write("<!doctype html><meta charset=utf-8><title>超哥话探 · RTP 链路报告</title>"+
            "<style>body{max-width:1180px;margin:32px auto;padding:0 18px;color:#18324e;font:15px/1.7 sans-serif}"+
            "h2{color:#146c77}pre{white-space:pre-wrap;background:#f1f6fa;padding:12px}</style><h1>RTP 多点链路报告</h1>");
        w.write("<h2>"+CallHealth.escape(conclusion)+"</h2><p>"+LIMITS+"</p>");
        for(int k=0;k<points.size();k++){
            Point p=points.get(k);
            w.write("<h3>"+CallHealth.escape(point(k))+"</h3>"+CallHealth.escape(segment[k]));
            if(p.matched()){
                w.write("<pre>"+CallHealth.escape(p.summary.text()));
                int total=0;
                for(int j=0;j<p.frames.length;j++)if(p.alarm(j)){
                    if(total++<100)w.write("\n"+CallHealth.escape(p.packet(j)));
                }
                if(total>100)w.write("\n共 "+total+" 个异常包，以上为前 100 个");
                w.write("</pre>");
            }
        }
        w.write("<h2>未匹配分段</h2><p>"+gaps.summary()+"</p><p>"+RouteGaps.GUIDE+"</p>");
        for(int k=1;k<points.size();k++){
            String summary=gaps.pairSummary(k);
            if(!summary.isEmpty())w.write("<p>P"+k+" → P"+(k+1)+" · "+summary+"</p>");
        }
        for(int i=0;i<Math.min(1000,gaps.size());i++)
            w.write("<pre>"+CallHealth.escape(gaps.get(i).detail())+"</pre>");
        if(gaps.size()>1000)w.write("列出前 1000 段，完整分段请在应用内查看。");
        int[] rows=filter(0);
        w.write("<h2>重点帧对照 · "+rows.length+" 条</h2>");
        for(int j=0;j<Math.min(1000,rows.length);j++){
            int i=rows[j];
            w.write(reason(i)+"<pre>"+CallHealth.escape(evidence(i))+"</pre>");
        }
        if(rows.length>1000)w.write("展示前 1000 条，完整对照请在应用内查看。");
        w.flush();
    }
}
