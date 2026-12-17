import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import com.liuchao.rtpscope.core.*;
import com.liuchao.rtpscope.core.CaptureEngine.*;

final class IpFragmentTest {
    private static int checks;
    private static void check(boolean ok,String what){checks++;if(!ok)throw new AssertionError(what);}
    private static final String ID="frag@lab";
    private static String message(){
        StringBuilder body=new StringBuilder("v=0\r\no=- 0 0 IN IP4 192.0.2.1\r\ns=demo\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n");
        for(int i=0;i<100;i++)body.append("a=x:0123456789012345\r\n");
        return "INVITE sip:200@lab SIP/2.0\r\nCall-ID: "+ID+"\r\nFrom: <sip:100@lab>;tag=a\r\nTo: <sip:200@lab>\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: "+body.length()+"\r\n\r\n"+body;
    }
    private static byte[] udp(byte[] payload,int port){
        return ByteBuffer.allocate(8+payload.length).putShort((short)port).putShort((short)port)
            .putShort((short)(8+payload.length)).putShort((short)0).put(payload).array();
    }
    private static byte[] frame(int v,byte[] data,int start,int end,int id){
        int n=end-start;boolean more=end<data.length;
        ByteBuffer b=ByteBuffer.allocate((v==4?20:48)+n);
        if(v==4)b.putShort((short)0x4500).putShort((short)(20+n)).putShort((short)id)
            .putShort((short)((start/8)|(more?8192:0))).putInt(0x40110000).putInt(0xc0000201).putInt(0xc0000202);
        else b.putInt(0x60000000).putShort((short)(8+n)).putShort((short)0x2c40)
            .putLong(0).putLong(1).putLong(0).putLong(2).putShort((short)0x1100)
            .putShort((short)(start|(more?1:0))).putInt(id);
        return b.put(data,start,n).array();
    }
    private static byte[] file(byte[]... frames)throws IOException{
        ByteArrayOutputStream out=new ByteArrayOutputStream();DataOutputStream b=new DataOutputStream(out);
        b.writeInt(0xa1b2c3d4);b.writeInt(0x00020004);b.writeLong(0);b.writeInt(65535);b.writeInt(101);
        int i=0;
        for(byte[] packet:frames){
            b.writeInt(1700000000);b.writeInt(i++*100);b.writeInt(packet.length);b.writeInt(packet.length);b.write(packet);
        }
        return out.toByteArray();
    }
    private static Analysis parse(byte[]... frames)throws Exception{return CaptureEngine.read(new ByteArrayInputStream(file(frames)));}
    static int run(File output)throws Exception{
        byte[] data=udp(message().getBytes(StandardCharsets.US_ASCII),5060);
        for(int v:new int[]{4,6}){
            int id=v==4?1234:0x89012345;
            byte[] a=frame(v,data,0,1024,id),b=frame(v,data,1024,1600,id),c=frame(v,data,1600,data.length,id);
            byte[] tail=frame(v,data,1024,data.length,id);
            for(byte[][] input:new byte[][][]{{a,tail},{tail,a},{a,b,c},{c,a,b},{a,a,b,c}}){
                Analysis good=parse(input);
                check(good.sip.size()==1&&good.calls.size()==1&&good.packets==input.length,"reassembled exactly once");
                SipMessage m=good.sip.get(0);
                check(!m.incomplete&&m.raw().equals(message()),"exact raw SIP");
                check(m.timeUs==1700000000000000L+(input[0]==a?0:100),"first fragment time");
                check(!good.calls.get(0).mediaIps.isEmpty()&&m.fragmentDetail.contains("偏移 1024"),"SDP and offsets");
                check(CallFlow.sipTitle(m).contains("分片重组"),"flow");
            }
            Analysis missing=parse(a);
            SipMessage m=missing.sip.get(0);
            check(m.incomplete&&m.callId.equals(ID)&&m.fragmentLabel.equals("未见尾片"),"missing final");
            check(m.raw().equals(message().substring(0,1016))&&missing.calls.get(0).mediaIps.isEmpty(),"prefix only");
            check(missing.calls.get(0).requestTarget.contains("200")&&CallFlow.build(missing,ID,"未见尾片").entries.size()==1,"search");
            check(CallHealth.inspect(missing,ID).findings.stream().anyMatch(f->f.title.contains("未见尾片")&&f.evidence==m),"health");
            check(parse(a,c).sip.get(0).fragmentDetail.contains("1024–1599"),"hole");
            check(parse(c).warnings.toString().contains("未见首片")&&parse(c).sip.isEmpty(),"missing start");
            check(parse(a,frame(v,data,1016,data.length,id)).warnings.toString().contains("冲突"),"overlap");
            check(parse(Arrays.copyOf(a,a.length-2),tail).sip.get(0).fragmentLabel.equals("抓包截断"),"snaplen");
            check(parse(frame(v,data,0,48,id)).calls.isEmpty(),"partial Call-ID not used");
            check(parse(frame(v,data,0,80,id)).calls.size()==1,"complete headers before cut");
            check(parse(a,frame(v,data,1024,data.length,id+1)).sip.get(0).incomplete,"different ids");
            check(parse(a,tail,a,tail).sip.size()==2,"ID reuse");
            byte[] original=file(c,a,b);
            ByteArrayOutputStream out=new ByteArrayOutputStream();
            check(CallExport.capture(new ByteArrayInputStream(original),parse(c,a,b),ID,out)==3,"export original fragments");
            check(CaptureEngine.read(new ByteArrayInputStream(out.toByteArray())).sip.get(0).raw().equals(message()),"PCAPNG reimport");
            AnalysisCache cache=new AnalysisCache(new File(output,"ip-fragment-test"));
            String key=cache.key(new ByteArrayInputStream(file(a)));cache.save(key,missing);
            try(Analysis restored=cache.load(key)){
                check(restored.sip.get(0).incomplete&&restored.sip.get(0).fragmentDetail.equals(m.fragmentDetail),"cache restore");
            }
            byte[][] media=new byte[8][];
            for(int i=0;i<4;i++){
                byte[] rtp=udp(ByteBuffer.allocate(172).putShort((short)0x8000).putShort((short)i).putInt(i*160).putInt(99).array(),20000);
                media[2*i]=frame(v,rtp,0,80,id+i);media[2*i+1]=frame(v,rtp,80,rtp.length,id+i);
            }
            Analysis streams=parse(media);
            check(streams.streams.size()==1&&streams.streams.get(0).packets.size()==4,"fragmented RTP");
            check(parse(media[0]).streams.isEmpty(),"no partial RTP");
        }
        System.out.println("PASS: "+checks+" IP fragment checks");return checks;
    }
}
