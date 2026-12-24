package com.liuchao.rtpscope.core;

import java.util.*;

/** Preserve short spikes when several thousand packets share a small viewport. */
public final class ClockPlot {
    public static final int BINS=640;
    public static final String[] TITLES={"到包间隔","RTP 时间戳增量","Skew · 到包 − 媒体"};
    public static final int[] COLORS={0x167baf,0xa45a11,0x8349ae};
    public final double[][] low=new double[3][BINS],high=new double[3][BINS];
    public final double[] min=new double[3],max=new double[3];
    public final int count;
    public ClockPlot(RtpDiagnostics d){
        count=d.rows.size();
        for(int k=0;k<3;k++){
            Arrays.fill(low[k],Double.POSITIVE_INFINITY);Arrays.fill(high[k],Double.NEGATIVE_INFINITY);
            for(RtpDiagnostics.Row r:d.rows){
                double v=k==0?r.arrival:k==1?(r.index==0?Double.NaN:r.step*1000./d.stream.clock):r.skew;
                if(Double.isNaN(v))continue;
                int bin=bin(r.index);
                low[k][bin]=Math.min(low[k][bin],v);high[k][bin]=Math.max(high[k][bin],v);
                min[k]=Math.min(min[k],v);max[k]=Math.max(max[k],v);
            }
        }
    }
    public int bin(int index){return index*(BINS-1)/Math.max(1,count-1);}
    public double y(int k,double v){return (max[k]-v)/Math.max(0.001,max[k]-min[k]);}
    public String label(int k){return TITLES[k]+String.format(Locale.ROOT,"   %.1f 至 %.1f ms",min[k],max[k]);}
}
