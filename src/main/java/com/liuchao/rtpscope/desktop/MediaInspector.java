package com.liuchao.rtpscope.desktop;

import com.liuchao.rtpscope.core.*;
import com.liuchao.rtpscope.core.CaptureEngine.*;
import javax.swing.*;
import javax.swing.table.*;
import java.awt.*;
import java.awt.event.*;
import java.io.*;
import java.util.*;
import java.util.List;
import java.nio.charset.StandardCharsets;

/** Only the selected RTP stream is decoded. The main window retains its playback controls. */
final class MediaInspector extends JDialog {
    interface Listen {void open(int index,int mode,boolean loop);}
    final RtpDiagnostics data;
    private final ClockPlot plot;
    private final JComboBox<String> filter=new JComboBox<>(RtpDiagnostics.FILTERS);
    private final JComboBox<String> mode=new JComboBox<>(RtpTimeline.MODES);
    private final JTextField query=new JTextField(14);
    private final JLabel count=new JLabel();
    final JTextArea detail=area("");
    private final JTabbedPane tabs=new JTabbedPane();
    private final JTable packets=new JTable();
    private final JComponent chart=new Chart();
    private final JTextArea trace=area("选择参考包，再点击「添加抓包点」。可依次添加多个文件、选择每个文件中的媒体方向。");
    private final JPanel tools=new JPanel(new FlowLayout(FlowLayout.LEFT,Ui.u(5),0));
    private final List<String> comparisons=new ArrayList<>();
    private int reference=-1;
    int selected;
    private final RoutePanel route;
    private SwingWorker<?,?> active;
    void cancelTask(){if(active!=null)active.cancel(true);}
    private int[] visible;
    boolean working;
    final TlsKeyLog keys;
    final TlsRsaKeys rsa;
    static JTextArea area(String s){
        JTextArea a=new JTextArea(s);a.setEditable(false);a.setFont(Ui.font(13));a.setLineWrap(true);a.setWrapStyleWord(true);
        a.setMargin(new Insets(Ui.u(6),Ui.u(8),Ui.u(6),Ui.u(8)));a.setCaretPosition(0);return a;
    }
    private JButton button(String title,boolean primary,Runnable run){
        JButton b=Ui.button(title,primary);b.addActionListener(e->{if(!working)run.run();});return b;
    }
    MediaInspector(Component owner,RtpDiagnostics d,ClockPlot trends,Listen listen,TlsKeyLog keys,TlsRsaKeys rsa,File source,List<File> imported){
        super(SwingUtilities.getWindowAncestor(owner),"媒体诊断  ·  "+d.stream.codec+"   "+d.stream.src+" → "+d.stream.dst,ModalityType.APPLICATION_MODAL);
        data=d;plot=trends;this.keys=keys;this.rsa=rsa;
        setDefaultCloseOperation(DISPOSE_ON_CLOSE);
        JPanel root=Ui.card(new BorderLayout(0,Ui.u(8)));setContentPane(root);
        JTextArea summary=area(data.overview());
        summary.setLineWrap(false);
        summary.setBackground(Ui.RAISED);root.add(summary,BorderLayout.NORTH);
        JPanel center=new JPanel(new BorderLayout(0,Ui.u(6)));root.add(center);
        query.putClientProperty("JTextField.placeholderText","帧号 / Seq / TS / 原因");
        query.addActionListener(e->search());
        tools.add(filter);tools.add(query);tools.add(button("查找",true,this::search));
        tools.add(button("附近 ±10 包",false,()->near(selected)));
        tools.add(button("全部",false,()->{
            working=true;filter.setSelectedIndex(0);working=false;query.setText("");
            display(data.filter(0,""),Math.max(0,selected));
        }));
        tools.add(button("导出 CSV",false,this::csv));tools.add(count);
        center.add(tools,BorderLayout.NORTH);
        filter.addActionListener(e->{if(!working)search();});
        visible=data.filter(0,"");
        packets.setModel(new AbstractTableModel(){
            public int getRowCount(){return visible.length;}
            public int getColumnCount(){return RtpDiagnostics.COLUMNS.length;}
            public String getColumnName(int c){return RtpDiagnostics.COLUMNS[c];}
            public Object getValueAt(int r,int c){
                RtpDiagnostics.Row row=data.rows.get(visible[r]);
                return c==1?Ui.stamp(row.us):row.value(c,data.start);
            }
        });
        packets.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        packets.setRowHeight(Ui.u(30));packets.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        packets.setShowGrid(false);packets.setFillsViewportHeight(true);
        int[] widths={66,108,88,68,98,75,60,40,58,82,82,70,84,292};
        for(int i=0;i<widths.length;i++)packets.getColumnModel().getColumn(i).setPreferredWidth(Ui.u(widths[i]));
        packets.moveColumn(13,8);
        packets.setDefaultRenderer(Object.class,new DefaultTableCellRenderer(){
            public Component getTableCellRendererComponent(JTable t,Object value,boolean focus,boolean cell,int row,int col){
                Component c=super.getTableCellRendererComponent(t,value,focus,cell,row,col);
                RtpDiagnostics.Row r=data.rows.get(visible[row]);
                c.setForeground(r.abnormal()?new Color(0xb73b23):r.marker?Ui.ACCENT:Ui.INK);return c;
            }
        });
        packets.getSelectionModel().addListSelectionListener(e->{
            int pos=packets.getSelectedRow();if(pos<0||pos>=visible.length)return;
            selected=visible[pos];RtpDiagnostics.Row r=data.rows.get(selected);
            detail.setText(r.description(data.start));detail.setCaretPosition(0);chart.repaint();
        });
        packets.addMouseListener(new MouseAdapter(){public void mouseClicked(MouseEvent e){if(e.getClickCount()==2&&!working&&packets.getSelectedRow()>=0)near(selected);}});
        tabs.addTab("逐包证据",Ui.scroll(packets));tabs.addTab("时钟趋势",chart);
        tabs.addTab("静音与间歇",Ui.scroll(area(data.levels())));tabs.addTab("按键与接通",Ui.scroll(area(data.ivr())));
        JPanel chain=new JPanel(new BorderLayout());JPanel actions=new JPanel(new FlowLayout(FlowLayout.LEFT));
        actions.add(button("添加抓包点",true,this::compare));actions.add(button("导出对照报告",false,this::saveTrace));
        actions.add(button("清空对照",false,()->{comparisons.clear();reference=-1;trace.setText("请选择参考包后添加抓包点。");}));
        chain.add(actions,BorderLayout.NORTH);chain.add(Ui.scroll(trace));route=new RoutePanel(this,source,imported);tabs.addTab("多点对照",route);tabs.addTab("手动对照 ±10",chain);center.add(tabs);
        tabs.setTabLayoutPolicy(JTabbedPane.SCROLL_TAB_LAYOUT);
        tabs.addChangeListener(e->{
            boolean auto=tabs.getSelectedComponent()==route;
            tools.setVisible(!auto);summary.setVisible(!auto);
            if(auto)route.select();
            else if(tabs.getSelectedComponent()!=chart&&packets.getSelectedRow()>=0){
                selected=visible[packets.getSelectedRow()];
                detail.setText(data.rows.get(selected).description(data.start));detail.setCaretPosition(0);
            }
        });
        JPanel footer=new JPanel(new BorderLayout());detail.setRows(5);footer.add(Ui.scroll(detail));
        JPanel play=new JPanel(new FlowLayout(FlowLayout.LEFT,Ui.u(6),Ui.u(4)));play.add(mode);
        play.add(button("定位波形",false,()->{if(selected>=0){dispose();listen.open(selected,mode.getSelectedIndex(),false);}}));
        play.add(button("循环试听 ±2 秒",true,()->{if(selected>=0){dispose();listen.open(selected,mode.getSelectedIndex(),true);}}));
        play.add(button("关闭",false,this::dispose));footer.add(play,BorderLayout.SOUTH);
        JPanel south=new JPanel(new BorderLayout());south.add(footer);south.add(Ui.label("紫色：时钟 / 序号异常　蓝色：Marker　·　模拟仅按固定截止时间舍弃晚包，不代表终端实际播放。",11,Ui.MUTED),BorderLayout.SOUTH);
        root.add(south,BorderLayout.SOUTH);
        int initial=0;for(RtpDiagnostics.Row r:d.rows)if(r.bad){initial=r.index;break;}
        display(visible,initial);Ui.fitWindow(this,1180,760,760,550);setLocationRelativeTo(owner);
        final int first=initial;
        addWindowListener(new WindowAdapter(){public void windowOpened(WindowEvent e){packets.scrollRectToVisible(packets.getCellRect(first,0,true));}});
    }
    private void display(int[] ids,int pos){
        visible=ids;((AbstractTableModel)packets.getModel()).fireTableDataChanged();
        if(ids.length>0){packets.setRowSelectionInterval(pos,pos);packets.scrollRectToVisible(packets.getCellRect(pos,0,true));}
        else{selected=-1;detail.setText("未找到匹配包");}
        count.setText(ids.length+" / "+data.rows.size());tabs.setSelectedIndex(0);
    }
    void near(int i){
        if(i<0)return;
        int first=Math.max(0,i-10),last=Math.min(data.rows.size()-1,i+10);
        int[] ids=new int[last-first+1];for(int n=0;n<ids.length;n++)ids[n]=first+n;
        working=true;filter.setSelectedIndex(0);query.setText("");working=false;display(ids,i-first);count.setText("附近 "+ids.length+" 包");
    }
    private void search(){
        if(working)return;
        int type=filter.getSelectedIndex();String q=query.getText();
        task("筛选中…",()->data.filter(type,q),ids->display(ids,0));
    }
    <T> void task(String status,java.util.concurrent.Callable<T> action,java.util.function.Consumer<T> done){
        startTask(status,action,done,false);
    }
    <T> void routeTask(java.util.concurrent.Callable<T> action,java.util.function.Consumer<T> done){
        startTask("核对中…",action,done,true);
    }
    private <T> void startTask(String status,java.util.concurrent.Callable<T> action,java.util.function.Consumer<T> done,boolean canCancel){
        route.busy(true,canCancel);
        working=true;count.setText(status);filter.setEnabled(false);query.setEnabled(false);packets.setEnabled(false);
        setDefaultCloseOperation(DO_NOTHING_ON_CLOSE);
        active=new SwingWorker<T,Void>(){
            protected T doInBackground()throws Exception{return action.call();}
            protected void done(){
                working=false;filter.setEnabled(true);query.setEnabled(true);packets.setEnabled(true);
                setDefaultCloseOperation(DISPOSE_ON_CLOSE);count.setText(visible.length+" / "+data.rows.size());
                active=null;route.busy(false,false);
                if(isCancelled()){route.stopped();return;}
                try{done.accept(get());}catch(Exception e){
                    if(canCancel)route.stopped();
                    JOptionPane.showMessageDialog(MediaInspector.this,Ui.error(e));
                }
            }
        };
        active.execute();
    }
    File output(String name){
        JFileChooser save=new JFileChooser();save.setSelectedFile(new File(name));
        if(save.showSaveDialog(this)!=JFileChooser.APPROVE_OPTION)return null;
        File f=save.getSelectedFile();
        return f.exists()&&JOptionPane.showConfirmDialog(this,"覆盖现有文件？","保存",JOptionPane.YES_NO_OPTION)!=JOptionPane.YES_OPTION?null:f;
    }
    private void csv(){
        File f=output("rtp-packets.csv");if(f==null)return;int[] ids=visible;
        task("导出中…",()->{try(OutputStream out=new FileOutputStream(f)){data.csv(out,ids);}return f;},x->count.setText("已导出 "+ids.length+" 包"));
    }
    private void compare(){
        if(selected<0)return;
        if(reference>=0&&selected!=reference){JOptionPane.showMessageDialog(this,"参考包已改变，请先清空对照再添加。");return;}
        JFileChooser choose=new JFileChooser();choose.setMultiSelectionEnabled(true);
        if(choose.showOpenDialog(this)!=JFileChooser.APPROVE_OPTION)return;
        File[] files=choose.getSelectedFiles();
        MediaTrace.Source src=new MediaTrace.Source(data.stream,selected);
        task("核对中…",()->{
            List<String> result=new ArrayList<>();
            for(File f:files){
                try(InputStream in=new FileInputStream(f);Analysis a=CaptureEngine.readLarge(in,null,null,keys,rsa)){
                    List<RtpStream> options=new ArrayList<>();List<String> names=new ArrayList<>();
                    for(RtpStream s:a.streams)if(s.playable()&&!s.packets.isEmpty()){
                        options.add(s);names.add(options.size()+" · "+Ui.stamp(s.firstUs())+"  "+s.src+" → "+s.dst+" · "+s.codec+" · "+s.packets.size()+" 包 · SSRC "+s.ssrc);
                    }
                    if(options.isEmpty())throw new IOException("未发现可解码的音频流");
                    int[] pick={-1};
                    SwingUtilities.invokeAndWait(()->{
                        Object v=JOptionPane.showInputDialog(this,"选择与参考流对应的方向 · "+Ui.shortText(f.getName(),55),"添加抓包点",JOptionPane.PLAIN_MESSAGE,null,names.toArray(),names.get(0));
                        pick[0]=names.indexOf(v);
                    });
                    if(pick[0]<0)continue;
                    RtpStream target=options.get(pick[0]);MediaTrace comp=new MediaTrace(src,target);
                    result.add("方向 "+(pick[0]+1)+" · SSRC "+target.ssrc+" · "+comp.report());
                }catch(IOException|RuntimeException ex){
                    SwingUtilities.invokeAndWait(()->JOptionPane.showMessageDialog(this,Ui.shortText(f.getName(),55)+"："+Ui.error(ex)));
                }
            }
            return result;
        },result->{
            if(result.isEmpty())return;
            reference=src.index;comparisons.addAll(result);
            StringBuilder b=new StringBuilder("参考流 · "+data.stream.codec+" · SSRC "+data.stream.ssrc+" · "+src.describe(reference)+"\n");
            b.append("按添加顺序编号。唯一相同表示本方向仅一个相同载荷；仅参考包在无精确命中时尝试短时能量相关。未匹配不能判定丢包。\n");
            for(int i=0;i<comparisons.size();i++)b.append("\n抓包点 ").append(i+1).append(" · ").append(comparisons.get(i)).append("\n");
            trace.setText(b.toString());trace.setCaretPosition(0);
        });
    }
    private void saveTrace(){
        if(comparisons.isEmpty())return;
        File f=output("rtp-trace.html");if(f==null)return;
        String body="<meta charset=\"UTF-8\"><title>媒体链路对照</title><style>body{margin:36px;color:#18324e}pre{white-space:pre-wrap;line-height:1.7}</style><h2>媒体链路对照</h2><pre>"+
            CallHealth.escape(data.overview()+"\n\n"+trace.getText())+"</pre>";
        task("导出中…",()->{java.nio.file.Files.write(f.toPath(),body.getBytes(StandardCharsets.UTF_8));return f;},x->count.setText("已导出对照报告"));
    }
    private final class Chart extends JComponent {
        Chart(){addMouseListener(new MouseAdapter(){public void mousePressed(MouseEvent e){
            if(!working)near((int)Math.round(Math.max(0,Math.min(1,(e.getX()-12.)/Math.max(1,getWidth()-24)))*(plot.count-1)));
        }});}
        protected void paintComponent(Graphics g){
            super.paintComponent(g);int w=getWidth()-24,h=(getHeight()-Ui.u(28))/3;
            for(int k=0;k<3;k++){
                int top=h*k+Ui.u(24),span=Math.max(1,h-Ui.u(30));
                g.setColor(Ui.RAISED);g.fillRect(12,top,w,span);
                g.setColor(new Color(ClockPlot.COLORS[k]));g.drawString(plot.label(k),12,top-5);
                int px=-1,py=0;
                for(int j=0;j<ClockPlot.BINS;j++)if(plot.low[k][j]<=plot.high[k][j]){
                    int x=12+j*w/(ClockPlot.BINS-1),y=top+(int)(span*plot.y(k,plot.high[k][j])),z=top+(int)(span*plot.y(k,plot.low[k][j]));
                    if(px>=0)g.drawLine(px,py,x,y);g.drawLine(x,y,x,z);px=x;py=z;
                }
            }
            if(selected>=0){g.setColor(new Color(0xb73b23));int x=12+plot.bin(selected)*w/(ClockPlot.BINS-1);g.drawLine(x,0,x,h*3);}
            g.setColor(Ui.MUTED);g.drawString("横轴为抓包顺序 · 点击图中位置查看附近报文",12,getHeight()-6);
        }
    }
}
