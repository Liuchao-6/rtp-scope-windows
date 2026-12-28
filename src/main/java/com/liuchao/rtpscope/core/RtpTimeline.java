package com.liuchao.rtpscope.core;

import com.liuchao.rtpscope.core.CaptureEngine.*;
import java.util.*;

/** RTP clock segments, with capture-time recovery for restarts and persistent clock lag. */
public final class RtpTimeline {
    // A timestamp jump that disagrees with capture time by more than two seconds
    // is treated as a clock discontinuity.  The old five-second floor allowed
    // the 2.7-second forward half of a forward/backward RTP excursion to look
    // like real silence; the following rollback then started a new segment and
    // inflated the rendered audio repeatedly.
    private static final double DISCONTINUITY_MIN_MS=2000;
    private static final long LAG_TOLERANCE_US=80000, LAG_REPAIR_TOLERANCE_US=20000, LAG_CONFIRMATION_US=500000;
    private static final int LAG_LOOKAHEAD=512;
    public static boolean discontinuity(long timestampDelta,long arrivalUs,int clock){
        double mediaMs=timestampDelta*1000.0/clock,arrivalMs=arrivalUs/1000.0;
        return Math.abs(mediaMs-arrivalMs)>Math.max(DISCONTINUITY_MIN_MS,Math.abs(arrivalMs)*0.1)
            || mediaMs < -1000 && arrivalMs>=0;
    }
    private static final class Segment {
        long timestamp,ticks,timeUs,low,high;int id;
        Segment(RtpPacket p,long ticks,long sequence,int id){timestamp=p.timestamp;this.ticks=ticks;timeUs=p.timeUs;low=high=sequence;this.id=id;}
    }
    private static final class Clock {
        final RtpStream stream;final List<Segment> segments=new ArrayList<>();
        Segment segment;RtpPacket reference;long high,referenceTicks,referenceEnd,min,max,sequence,originUs;int segmentId,lagRepairs;
        Clock(RtpStream stream){this.stream=stream;}
        long captureTicks(RtpPacket p){return Math.round((p.timeUs-originUs)*stream.clock/1000000.0);}
        long sustainedLag(RtpPacket p,int index,long ticks){
            if(!stream.clockKnown||!stream.playable()||stream.quality!=null&&!stream.quality.reliableTimestamps)return 0;
            long toleranceUs=lagRepairs==0?LAG_TOLERANCE_US:LAG_REPAIR_TOLERANCE_US;
            long tolerance=Math.max(1,Math.round(toleranceUs*stream.clock/1000000.0));
            long minimum=captureTicks(p)-ticks;if(minimum<tolerance)return 0;
            int count=1,lastSequence=0;long span=0;
            int end=Math.min(stream.packets.size(),index+LAG_LOOKAHEAD);
            // A delay that is followed by a catch-up burst must keep its original RTP timing.
            // Use the lowest lag across subsequent unique packets, rather than one late arrival.
            for(int n=index+1;n<end;n++){
                if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException("媒体时间轴分析已取消");
                RtpPacket next=stream.packets.get(n);int sequenceDelta=(short)(next.sequence-p.sequence);
                if(sequenceDelta<=lastSequence)continue;
                long delta=(int)(next.timestamp-p.timestamp);
                if(sequenceDelta>3000||delta<0||discontinuity(delta,next.timeUs-p.timeUs,stream.clock))return 0;
                lastSequence=sequenceDelta;count++;span=delta;
                minimum=Math.min(minimum,captureTicks(next)-(ticks+delta));
                if(minimum<tolerance)return 0;
                if(count>=4&&span>=LAG_CONFIRMATION_US*stream.clock/1000000)return minimum;
            }
            // After confirmed repairs, a short stable tail may carry the last accumulated pause.
            // An isolated late last packet (or an entirely short capture) is not enough evidence.
            return end==stream.packets.size()&&lagRepairs>0&&count>=4&&span>=stream.clock/25?minimum:0;
        }
        long add(RtpPacket p,int index){
            if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException("媒体时间轴分析已取消");
            if(reference==null)originUs=p.timeUs;
            sequence=reference==null?p.sequence:high+(short)(p.sequence-(int)high);
            boolean restart=reference!=null&&(Math.abs(sequence-high)>3000 || sequence>high&&discontinuity((int)(p.timestamp-reference.timestamp),p.timeUs-reference.timeUs,stream.clock));
            int duration=duration(stream,p);long ticks;
            if(reference==null||restart){
                ticks=reference==null?0:Math.max(referenceEnd,referenceTicks+Math.round(Math.max(0,p.timeUs-reference.timeUs)*stream.clock/1000000.0));
                segment=new Segment(p,ticks,sequence,segments.size());segments.add(segment);high=sequence;
                lagRepairs=0;
            }else{
                Segment chosen=segment;
                // A late packet from the preceding clock segment must not start another restart.
                if(sequence<high)for(int n=segments.size()-2;n>=0;n--){Segment candidate=segments.get(n);if(sequence>=candidate.low&&sequence<=candidate.high){chosen=candidate;break;}}
                segmentId=chosen.id;ticks=sequence==high?referenceTicks:chosen.ticks+(int)(p.timestamp-chosen.timestamp);
                if(sequence>high){long lag=sustainedLag(p,index,ticks);if(lag>0){ticks+=lag;segment=new Segment(p,ticks,sequence,segments.size());segments.add(segment);lagRepairs++;}}
            }
            if(reference==null||restart||sequence>high){reference=p;referenceTicks=ticks;referenceEnd=ticks+duration;high=sequence;segment.high=Math.max(segment.high,sequence);segment.low=Math.min(segment.low,sequence);segmentId=segment.id;}
            min=Math.min(min,ticks);max=Math.max(max,ticks+duration);return ticks;
        }
    }
    public static final class Frame {
        public final int index,segment;public final long ticks,sequence;
        Frame(int index,long ticks,long sequence,int segment){this.index=index;this.ticks=ticks;this.sequence=sequence;this.segment=segment;}
        public String identity(){return segment+"/"+sequence;}
    }
    private final RtpStream stream;private final Clock clock;
    public final List<Frame> frames;
    public final long samples;
    public final int repairs;
    private RtpTimeline(RtpStream stream){
        mode=0;this.stream=stream;clock=new Clock(stream);List<Frame> raw=new ArrayList<>();int index=0;
        for(RtpPacket p:stream.packets){long ticks=clock.add(p,index);raw.add(new Frame(index++,ticks,clock.sequence,clock.segmentId));}
        frames=raw;for(int n=0;n<frames.size();n++){Frame f=frames.get(n);frames.set(n,new Frame(f.index,f.ticks-clock.min,f.sequence,f.segment));}
        frames.sort(Comparator.comparingLong((Frame f)->f.ticks).thenComparingLong(f->f.sequence));
        samples=clock.max-clock.min;repairs=Math.max(0,clock.segments.size()-1);
    }
    public static final String[] MODES={"智能修复","原始 RTP 时间戳","序号连续","抓包到达","模拟缓冲 20 ms","模拟缓冲 40 ms","模拟缓冲 60 ms","模拟缓冲 100 ms","模拟缓冲 200 ms"};
    private static final int[] BUFFER={20,40,60,100,200};
    private long[] positions;
    public int late;
    public final int mode;
    public static RtpTimeline preview(RtpStream s,int mode){
        return mode==0?of(s):new RtpTimeline(s,mode);
    }
    /** Fixed playout deadline simulation: no PLC or adaptive buffer. Keep late frames on the axis as gaps. */
    private RtpTimeline(RtpStream s,int mode){
        if(mode<1||mode>=MODES.length)throw new IllegalArgumentException("时间轴模式无效");
        if((mode>=3)&&s.quality!=null&&!s.quality.reliableTimestamps)throw new IllegalArgumentException("缺少可靠抓包时间，无法使用此模式");
        this.mode=mode;stream=s;clock=null;repairs=0;
        positions=new long[s.packets.size()];frames=new ArrayList<>();
        long high=0,lastTs=0,base=0,min=0,max=0;
        int segment=0,index=0;
        for(RtpPacket p:s.packets){
            if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
            long seq=index==0?p.sequence:high+(short)(p.sequence-high);
            if(Math.abs(seq-high)>3000){segment++;high=seq;}
            high=Math.max(high,seq);
            if(index>0)base+=(int)(p.timestamp-lastTs);
            lastTs=p.timestamp;
            long arrival=Math.round((p.timeUs-s.firstUs())*s.clock/1000000.);
            long ticks=mode==3?arrival:base;
            positions[index]=ticks;
            if(mode>=4&&arrival>ticks+BUFFER[mode-4]*s.clock/1000L)late++;
            else frames.add(new Frame(index,ticks,seq,segment));
            min=Math.min(min,ticks);max=Math.max(max,ticks+duration(s,p));index++;
        }
        if(mode==2){
            frames.sort(Comparator.comparingInt((Frame f)->f.segment).thenComparingLong(f->f.sequence));
            min=max=0;long at=0;Frame previous=null;
            for(Frame f:frames){
                if(previous==null||previous.segment!=f.segment||previous.sequence!=f.sequence){
                    at=max;max+=duration(s,s.packets.get(f.index));previous=f;
                }
                positions[f.index]=at;
            }
        }
        for(int i=0;i<positions.length;i++)positions[i]-=min;
        for(int i=0;i<frames.size();i++){
            Frame f=frames.get(i);frames.set(i,new Frame(f.index,positions[f.index],f.sequence,f.segment));
        }
        frames.sort(Comparator.comparingLong((Frame f)->f.ticks).thenComparingLong(f->f.sequence));
        samples=max-min;
    }
    public double packetMs(int index){
        if(positions==null){positions=new long[stream.packets.size()];for(Frame f:frames)positions[f.index]=f.ticks;}
        return positions[index]*1000./stream.clock;
    }
    public double atArrival(long us){
        int lo=0,hi=stream.packets.size();
        while(lo<hi){int m=(lo+hi)>>>1;if(stream.packets.get(m).timeUs<us)lo=m+1;else hi=m;}
        if(lo==hi&&lo>0)lo--;
        return hi==0&&stream.packets.isEmpty()?0:packetMs(lo)+(us-stream.packets.get(lo).timeUs)/1000.;
    }
    public static RtpTimeline of(RtpStream stream){return new RtpTimeline(stream);}
    public static double seconds(RtpStream stream){Clock c=new Clock(stream);int index=0;for(RtpPacket p:stream.packets)c.add(p,index++);return (c.max-c.min)/(double)stream.clock;}
    private static int duration(RtpStream s,RtpPacket p){return s.playable()?AudioRenderer.sampleCount(s,p):0;}
    public double milliseconds(long timestamp,long timeUs){
        if(mode!=0)return atArrival(timeUs);
        if(clock.segments.isEmpty())return 0;Segment chosen=clock.segments.get(0);
        for(Segment s:clock.segments)if(s.timeUs<=timeUs)chosen=s;else break;
        return (chosen.ticks+(int)(timestamp-chosen.timestamp)-clock.min)*1000.0/stream.clock;
    }
    public long firstTimestamp(){return stream.packets.isEmpty()?0:stream.packets.get(0).timestamp+(mode==0?clock.min:0);}
}
