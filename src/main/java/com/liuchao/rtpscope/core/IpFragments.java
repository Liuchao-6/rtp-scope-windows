package com.liuchao.rtpscope.core;

import java.io.IOException;
import java.util.*;

/** Per-import reassembly. Offsets include the transport header and are always in bytes. */
final class IpFragments {
    interface Receiver { void receive(Group group) throws IOException; }
    private static final int MAX_GROUPS=1024, MAX_BYTES=8*1024*1024, MAX_PARTS=8192;
    private static final long LIFETIME_US=60000000L;
    private final LinkedHashMap<String,Group> pending=new LinkedHashMap<>();
    private int bytes,parts;
    private final Receiver receiver;
    IpFragments(Receiver receiver){this.receiver=receiver;}

    static final class Piece {
        final byte[] frame;
        byte[] captureBlock; // optional original EPB for per-call live snapshots
        final int link,start,offset,size,wire;
        final long number,time;
        final boolean more;
        Piece(byte[] raw,int link,int start,int end,int offset,boolean more,long number,long time){
            this.frame=raw;this.link=link;this.start=start;this.offset=offset;this.more=more;
            this.number=number;this.time=time;size=Math.min(end,raw.length)-start;wire=end-start;
        }
        boolean same(Piece other){
            if(offset!=other.offset||more!=other.more||wire!=other.wire||size!=other.size)return false;
            for(int i=0;i<size;i++)if(frame[start+i]!=other.frame[other.start+i])return false;
            return true;
        }
    }

    static final class Group {
        final String src,dst;
        final int version,protocol;
        final long id,created;
        final TreeMap<Integer,Piece> ranges=new TreeMap<>();
        final List<Piece> frames=new ArrayList<>();
        int total=-1,covered,memory,duplicates;
        boolean truncated,conflict;
        String stop="";
        Group(int version,String src,String dst,int protocol,long id,long time){
            this.version=version;this.src=src;this.dst=dst;this.protocol=protocol;this.id=id;created=time;
        }
        void add(Piece part){
            frames.add(part);memory+=part.frame.length+(part.captureBlock==null?0:part.captureBlock.length);
            int start=part.offset, end=start+part.wire;
            Piece prev=ranges.get(start);
            if(prev!=null&&part.same(prev)){duplicates++;return;}
            Map.Entry<Integer,Piece> before=ranges.floorEntry(start);
            Integer next=ranges.ceilingKey(start);
            if((before!=null&&before.getKey()+before.getValue().wire>start)||(next!=null&&next<end)
                    ||(total>=0&&(end>total||!part.more||end==total))
                    ||(!part.more&&ranges.size()>0&&ranges.lastKey()>=end)){
                conflict=true;return;
            }
            if(!part.more)total=end;
            if(part.wire!=part.size)truncated=true;
            ranges.put(start,part);covered+=part.size;
        }
        boolean complete(){return !conflict&&!truncated&&total>=0&&covered==total&&stop.isEmpty();}
        String state(){
            if(conflict)return "分片重叠或冲突";
            if(!stop.isEmpty())return stop;
            if(truncated)return "抓包截断";
            if(!ranges.containsKey(0))return "未见首片";
            if(total<0)return "未见尾片";
            return complete()?"分片重组 "+ranges.size()+" 片":"缺少中间片";
        }
        // Never bridge a hole with zeros, or treat bytes beyond it as part of SIP.
        byte[] prefix(){
            int length=0;
            for(Piece p:ranges.values()){
                if(p.offset!=length)break;
                length+=p.size;
            }
            byte[] data=new byte[length];
            for(Piece p:ranges.values()){
                if(p.offset>=length)break;
                System.arraycopy(p.frame,p.start,data,p.offset,p.size);
            }
            return data;
        }
        String identity(){
            return "IPv"+version+" · ID 0x"+Long.toHexString(id).toUpperCase(Locale.ROOT);
        }
        String detail(int udpStart,int udpLength){
            StringBuilder b=new StringBuilder(identity()).append(" · ").append(state());
            if(duplicates>0)b.append(" · 重复片 ").append(duplicates);
            if(udpLength>=8)b.append("\nUDP 声明 ").append(udpLength).append(" 字节");
            b.append(" · 已捕获分片载荷 ").append(covered).append(" 字节");
            int at=0,count=0,limit=total>=0?total:udpLength>=8?udpStart+udpLength:-1;
            for(Piece p:ranges.values()){
                if(p.offset>at&&count<32)gap(b,at,p.offset);
                at=p.offset+p.size;
                if(++count<=32)b.append("\n帧 #").append(p.number).append(" · 偏移 ").append(p.offset)
                        .append(" · ").append(p.size).append(" 字节 · MF=").append(p.more?1:0);
            }
            if(count>32)b.append("\n仅列出前 32 片");
            if(limit>at)gap(b,at,limit);
            if(!complete())b.append("\n报文不完整，仅展示连续内容。请核对抓包范围和端口过滤条件。");
            return b.toString();
        }
        private void gap(StringBuilder b,int from,int to){
            b.append("\n缺失字节 ").append(from).append("–").append(to-1).append("（").append(to-from).append(" 字节）");
        }
    }

    void accept(int version,int iface,String src,String dst,int proto,long id,Piece p)throws IOException{
        String key=iface+"/"+src+">"+dst+"/"+proto+"/"+id;
        while(!pending.isEmpty()){
            String oldest=pending.keySet().iterator().next();
            if(p.time-pending.get(oldest).created<=LIFETIME_US)break;
            release(oldest,"");
        }
        Group g=pending.get(key);
        if(g!=null&&Math.abs(g.created-p.time)>LIFETIME_US){release(key,"");g=null;}
        if(g==null){g=new Group(version,src,dst,proto,id,p.time);pending.put(key,g);}
        g.add(p);bytes+=p.frame.length+(p.captureBlock==null?0:p.captureBlock.length);parts++;
        if(g.complete())release(key,"");
        while(pending.size()>MAX_GROUPS||bytes>MAX_BYTES||parts>MAX_PARTS)
            release(pending.keySet().iterator().next(),"分片缓存已达上限");
    }
    private void release(String key,String reason)throws IOException{
        Group g=pending.remove(key);
        bytes-=g.memory;parts-=g.frames.size();g.stop=reason;
        receiver.receive(g);
    }
    void finish()throws IOException{
        while(!pending.isEmpty())release(pending.keySet().iterator().next(),"");
    }
}
