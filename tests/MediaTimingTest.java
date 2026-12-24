import com.liuchao.rtpscope.core.*;
import com.liuchao.rtpscope.core.CaptureEngine.*;
import java.io.*;
import java.util.*;

final class MediaTimingTest {
    static RtpStream stream(){
        RtpStream s=new RtpStream();s.src="a";s.dst="b";s.codec="PCMU";s.clockKnown=true;
        return s;
    }
    static RtpPacket packet(RtpStream s,int seq,long ts,int ms,boolean marker,int value){
        RtpPacket p=new RtpPacket();p.frameNumber=100+s.packets.size();p.sequence=seq;
        p.timestamp=ts&0xffffffffL;p.timeUs=ms*1000L;p.marker=marker;p.payload=new byte[160];Arrays.fill(p.payload,(byte)value);
        s.packets.add(p);return p;
    }
    static void require(boolean ok,String msg){if(!ok)throw new AssertionError(msg);}
    static RtpStream direction(int n,int seed){
        RtpStream s=stream();Random rng=new Random(seed);
        for(int i=0;i<n;i++){
            RtpPacket p=packet(s,i+200,i*160,i*20,false,rng.nextInt(110)+4);
            p.payload[0]=(byte)i;p.payload[1]=(byte)(i>>>8);
        }
        return s;
    }
    static Analysis capture(RtpStream... streams){
        Analysis a=new Analysis();Collections.addAll(a.streams,streams);return a;
    }
    static RouteReport gapCase(boolean compress,boolean seqHole,boolean extra)throws Exception{
        RtpStream src=direction(70,11),dst=stream();
        for(int i=0;i<src.packets.size();i++){
            RtpPacket p=src.packets.get(i);
            // The gap spans TS and sequence wrap. It contains 10 + 20 ms of voiced audio.
            p.sequence=(65535-19+i)&65535;
            p.timestamp=(0x100000000L-3200+i*160-(i>20?80:0))&0xffffffffL;
            p.timeUs=(i*20-(i>20?10:0))*1000L;
            if(i==20||i==21){
                p.payload=new byte[i==20?80:160];Arrays.fill(p.payload,(byte)0);
                if(extra&&i==20)packet(dst,30,p.timestamp,400,false,12);
                continue;
            }
            if(i==30||i==40){
                Arrays.fill(p.payload,i==30?(byte)255:(byte)229);
                continue;
            }
            int shrink=i>=22&&compress?240:0;
            int seq=10+dst.packets.size()+(seqHole&&i>=22?1:0);
            RtpPacket copy=packet(dst,seq,p.timestamp-shrink,(int)(p.timeUs/1000)-shrink/8,i==22,0);
            copy.payload=p.payload.clone();
        }
        MediaRoute m=new MediaRoute(src);
        return new RouteReport(m.origin,Arrays.asList(m.match(capture(dst),0),m.match(capture(src),0)));
    }
    static void gapAnalysis()throws Exception{
        RouteReport report=gapCase(false,false,false);
        RouteGaps g=report.gaps;
        require(g.size()==3&&g.indexOf(19)==-1&&g.indexOf(20)==0&&g.indexOf(21)==0&&g.indexOf(22)==-1,"gap boundaries");
        RouteGaps.Segment v=g.get(0);
        require(v.value(3).equals("30 ms")&&v.voiceFrames()==2&&v.value(4).startsWith("-0."),"variable audio duration and RMS");
        require(v.value(5).equals("50 ms")&&v.value(6).equals("50 ms")&&v.verdict.equals("跨度保留"),"wrap-safe anchor deltas");
        require(v.detail().contains("后包 M=1")&&v.detail().contains("再次匹配"),"marker and later match");
        require(g.get(1).value(2).equals("静音")&&g.get(2).value(2).equals("低能量"),"energy bands");
        require(gapCase(true,false,false).gaps.get(0).verdict.equals("疑似时间压缩"),"reclocked compressed audio");
        require(gapCase(false,true,false).gaps.get(0).verdict.contains("序号不连续"),"no timing attribution on sequence hole");
        require(gapCase(false,false,true).gaps.get(0).verdict.equals("下游另有包"),"replacement payload not inferred lost");
        ByteArrayOutputStream html=new ByteArrayOutputStream();report.html(html);
        String body=html.toString("UTF-8");
        require(body.contains("未匹配分段")&&body.contains("ΔTS 400")&&body.contains("30 ms")&&body.contains("后包 M=1"),"gap evidence in HTML");
    }
    static void routes(File fixtures,File dir)throws Exception{
        gapAnalysis();
        RtpStream src=direction(300,1),reverse=direction(300,9),dest=direction(300,1);
        src.src="192.0.2.17";dest.src="198.51.100.31";dest.ssrc=62876;
        dest.callId="private-call";src.callId="different-call";
        for(int i=0;i<2;i++)Arrays.fill(src.packets.get(i).payload,(byte)255);
        for(RtpPacket p:dest.packets){p.sequence+=500;p.timestamp+=800;}
        dest.packets.get(240).timestamp-=480;dest.packets.get(245).marker=true;
        dest.packets.remove(115);
        MediaRoute route=new MediaRoute(src);
        MediaRoute.Point pick=route.match(capture(reverse,dest),0);
        require(pick.ordinal==2&&!pick.approx&&pick.position(240)==239,"full direction even when not first");
        require(pick.ambiguous==2&&pick.describe(0).contains("无法唯一")&&pick.describe(115).equals("未匹配"),"silence and missing");
        RouteReport report=new RouteReport(route.origin,Arrays.asList(pick));
        require(report.conclusion.contains("P1 → P2")&&report.evidence(240).contains("Seq 940"),"late clock error localized");
        require(Arrays.equals(report.filter(2),new int[]{245})&&Arrays.equals(report.filter(3),new int[]{115}),"marker and gap");
        require(report.find("940",-1)==240&&report.find("#340",-1)==240&&report.find("TS 38400",-1)==235
            &&report.find("TS 4294967296",-1)==-1&&report.find("940",240)==240,"cross-point frame search");
        require(report.commonFrames==297,"exclude duplicate and missing content from common count");
        String identity=MediaRoute.identity(dest);
        require(route.matchSelected(capture(dest,reverse),identity).ordinal==1
            &&route.matchSelected(capture(reverse,dest),identity).ordinal==2
            &&!route.matchSelected(capture(reverse),identity).matched(),"manual choice follows stream identity");
        MediaRoute.Point tie=route.match(capture(dest,dest),0);
        require(!tie.matched()&&route.match(capture(dest,dest),2).ordinal==2,"ambiguous direction or explicit override");
        require(!route.match(capture(reverse),0).matched(),"unrelated call");
        RouteReport indirect=new RouteReport(route.origin,Arrays.asList(tie,pick));
        require(indirect.conclusion.contains("无法定位")&&!indirect.segment(2).contains("P2 → P3"),"no blame across unknown");
        RouteReport swapped=new RouteReport(route.origin,Arrays.asList(route.match(capture(src),0),pick));
        require(swapped.conclusion.contains("P2 → P3"),"respects point order");
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();indirect.html(bytes);String html=bytes.toString("UTF-8");
        require(html.contains("Seq 940")&&!html.contains(src.src)&&!html.contains(dest.src)&&!html.contains(dest.callId),"redacted HTML");
        RtpStream silent=stream();
        for(int i=0;i<150;i++)packet(silent,i,i*160,i*20,false,255);
        require(!new MediaRoute(silent).match(capture(silent),0).matched(),"no match based on silence");
        RtpStream packed=stream();
        for(int i=0;i<300;i+=2){
            RtpPacket p=packet(packed,i/2,i*160,20*i,false,0);p.payload=new byte[320];
            for(int j=0;j<2;j++)System.arraycopy(src.packets.get(i+j).payload,0,p.payload,j*160,160);
        }
        MediaRoute.Point soft=route.match(capture(reverse,packed),0);
        require(soft.ordinal==2&&soft.approx&&soft.position(152)==76&&soft.describe(152).startsWith("约 "),"repacked approximate mapping");
        RouteReport cross=new RouteReport(route.origin,Arrays.asList(soft,pick));
        require(cross.gaps.size()==0&&indirect.gaps.size()==0,"unknown or approximate direction must not introduce gaps");
        require(cross.conclusion.contains("无法定位")&&cross.filter(2).length==0,"no exact conclusions from approximate audio");
        File demo=new File(fixtures,"demo.pcap");
        try(InputStream in=new FileInputStream(demo);Analysis a=CaptureEngine.read(in)){
            MediaRoute r=new MediaRoute(a.streams.get(0));
            RouteReport mixed=r.analyze(Arrays.asList(new File(dir,"nonexistent-route.pcap"),demo),
                new String[]{null,MediaRoute.identity(a.streams.get(0))},TlsKeyLog.empty(),TlsRsaKeys.empty(),null);
            require(!mixed.points.get(1).matched()&&mixed.points.get(2).matched(),"one failed file must not stop the next point");
        }
        System.out.println("Media route tests passed");
    }
    static void run(File fixtures,File dir)throws Exception{
        routes(fixtures,dir);
        RtpStream s=stream();
        packet(s,100,0,0,true,255);packet(s,101,800,20,true,255);packet(s,102,960,40,false,255);
        packet(s,103,640,60,false,24);packet(s,104,800,80,false,12);packet(s,105,960,100,false,11);
        QualityAnalyzer.attach(Arrays.asList(s),Arrays.asList(s),true);
        RtpDiagnostics d=RtpDiagnostics.inspect(s,null);
        require(s.quality.lost==0&&d.summary.back==1&&d.summary.forward==1&&d.summary.reused==2,"RTP clock vs sequence");
        require(d.rows.get(4).conflict&&d.rows.get(4).reuse==1&&d.summary.atMarker==1,"non-adjacent conflict");
        ByteArrayOutputStream out=new ByteArrayOutputStream();d.csv(out,d.filter(2,"101"));
        require(out.toString("UTF-8").contains("时间戳前跳")&&!out.toString("UTF-8").contains("回退"),"filtered CSV");
        File wav=new File(dir,"clock-test.wav");
        for(int i=0;i<RtpTimeline.MODES.length;i++){
            RtpTimeline tl=RtpTimeline.preview(s,i);
            AudioRenderer.render(Arrays.asList(s),wav,tl);
            WaveformData wave=WaveformData.load(wav,Arrays.asList(s),tl);
            require(wave.samples==tl.samples&&wave.markers.size()>=4,"waveform timing "+i);
            require(tl.packetMs(3)==(i==2||i==3?60:80),"packet alignment "+i);
        }
        RtpStream clean=stream();
        packet(clean,65535,0xffffff60L,0,true,2);packet(clean,0,0,20,false,3).payload=new byte[80];
        packet(clean,1,80,30,false,4);packet(clean,2,8080,1030,true,5);
        RtpDiagnostics.Summary normal=RtpDiagnostics.summary(clean,true);
        require(normal.anomalies()==0&&normal.pauses==1,"wrap, variable ptime, DTX");
        packet(clean,4,8400,1070,false,1);packet(clean,3,8240,1090,false,1);
        require(RtpDiagnostics.summary(clean,true).back==0,"reorder");
        clean.codec="telephone-event";require(RtpDiagnostics.summary(clean,true)==null,"event isolation");
        RtpStream late=stream();
        packet(late,1,0,0,true,2);packet(late,2,160,70,false,3);packet(late,3,320,71,false,4);
        require(RtpTimeline.preview(late,4).late==2&&RtpTimeline.preview(late,6).late==0,"fixed deadline");
        require(RtpTimeline.preview(late,3).packetMs(1)==70,"arrival timing");
        Analysis a=new Analysis();s.callId="ivr";DtmfParser.Event key=new DtmfParser.Event();
        key.callId="ivr";key.key="5";key.firstSeenUs=20000;a.events.add(key);
        require(RtpDiagnostics.inspect(s,a).ivr().contains("40.00 ms"),"key-to-voice wait");
        MediaTrace match=new MediaTrace(new MediaTrace.Source(s,3),s);
        require(match.results[0].contains("无法唯一")&&match.results[3].contains("Seq 103"),"ambiguous silence and exact payload");
        RtpStream ref=stream(),repacked=stream();
        for(int i=0;i<40;i++){
            int code=10+(i*i*31%112);
            packet(ref,i,i*160,i*20,false,code);
            if(i%2==0)packet(repacked,i/2,i*160,i*20,false,code).payload=new byte[320];
            Arrays.fill(repacked.packets.get(i/2).payload,(i%2)*160,(i%2+1)*160,(byte)code);
        }
        MediaTrace soft=new MediaTrace(new MediaTrace.Source(ref,20),repacked);
        require(soft.results[10].contains("上下文相关")&&soft.results[10].contains("Seq 10"),"repacketized context");
        System.out.println("Media timing tests passed");
    }
}
