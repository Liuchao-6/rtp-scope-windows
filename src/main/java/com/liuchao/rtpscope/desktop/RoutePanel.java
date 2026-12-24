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

/** Single-direction full call comparison. All capture I/O runs off the event thread. */
final class RoutePanel extends JPanel {
    private final MediaInspector dialog;
    private final List<File> files=new ArrayList<>();
    private final Map<File,String> overrides=new HashMap<>();
    private final List<JButton> controls=new ArrayList<>();
    private final DefaultListModel<String> labels=new DefaultListModel<>();
    private final JList<String> points=new JList<>(labels);
    private final JTable frames=new JTable();
    private final JComboBox<String> filter=new JComboBox<>(RouteReport.FILTERS);
    private final JTextArea headline=MediaInspector.area("");
    private final JTextArea info=MediaInspector.area("");
    private final JLabel total=Ui.label("",12,Ui.MUTED);
    private final JButton cancel=Ui.button("取消",false);
    private final JButton export;
    private final JTextField search=new JTextField(11);
    private final List<File> imported;
    private final File source;
    private RouteReport result;
    private int[] visible=new int[0];
    private final int gapMode=RouteReport.FILTERS.length;
    private boolean gapView;
    private RouteGaps.Segment cached;
    private int cachedRow=-1;
    private RouteGaps.Segment gap(int row){
        if(row!=cachedRow){cached=result.gaps.get(row);cachedRow=row;}
        return cached;
    }

    RoutePanel(MediaInspector owner,File source,List<File> imported){
        super(new BorderLayout(0,Ui.u(6)));this.dialog=owner;this.source=source;this.imported=imported;
        JPanel bar=row();
        bar.add(action("添加抓包",false,this::choose));
        if(!imported.isEmpty())bar.add(action("加入已导入",false,()->append(imported)));
        bar.add(action("自动分析全程",true,this::analyze));
        export=action("导出报告",false,this::save);bar.add(export);
        cancel.setEnabled(false);cancel.addActionListener(e->dialog.cancelTask());bar.add(cancel);
        search.putClientProperty("JTextField.placeholderText","Seq / #帧 / TS");
        search.setToolTipText("查找任一点已定位的包，例如 15702、#310 或 TS 42080。回车查找下一个。");
        search.addActionListener(e->find());bar.add(search);bar.add(action("查找",false,this::find));
        headline.setRows(3);headline.setBackground(Ui.RAISED);headline.setForeground(Ui.INK);
        JPanel top=new JPanel(new BorderLayout());top.add(bar,BorderLayout.NORTH);top.add(Ui.scroll(headline));add(top,BorderLayout.NORTH);
        JPanel left=new JPanel(new BorderLayout(0,Ui.u(5)));
        left.add(Ui.label("抓包点 · 按媒体转发顺序排列",13,Ui.INK),BorderLayout.NORTH);
        points.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);points.setFixedCellHeight(Ui.u(34));
        points.setFont(Ui.font(12));
        points.addListSelectionListener(e->{if(!e.getValueIsAdjusting())showPoint();});
        JSplitPane overview=new JSplitPane(JSplitPane.VERTICAL_SPLIT,Ui.scroll(points),Ui.scroll(info));
        overview.setBorder(null);overview.setResizeWeight(.5);overview.setDividerLocation(Ui.u(160));
        left.add(overview);
        JPanel order=row();
        order.add(action("上移",false,()->move(-1)));order.add(action("下移",false,()->move(1)));
        order.add(action("选方向",false,this::pick));order.add(action("移除",false,this::removePoint));
        left.add(order,BorderLayout.SOUTH);
        JPanel right=new JPanel(new BorderLayout(0,Ui.u(5)));
        filter.addItem("未匹配分段");
        JPanel toolbar=row();toolbar.add(filter);toolbar.add(total);
        toolbar.add(action("查看附近",false,()->{if(frames.getSelectedRow()>=0)dialog.near(dialog.selected);}));
        right.add(toolbar,BorderLayout.NORTH);right.add(Ui.scroll(frames));
        frames.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        frames.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);frames.setRowHeight(Ui.u(30));frames.setShowGrid(false);
        frames.setFillsViewportHeight(true);
        frames.setDefaultRenderer(Object.class,new DefaultTableCellRenderer(){
            public Component getTableCellRendererComponent(JTable table,Object value,boolean selected,boolean focus,int row,int col){
                Component c=super.getTableCellRendererComponent(table,value,selected,focus,row,col);
                String text=String.valueOf(value);
                if(!selected)c.setForeground(text.contains("!")||text.contains("异常")?new Color(0xb73b23):
                    text.contains(" M")||text.startsWith("M")?Ui.ACCENT:Ui.INK);
                if(gapView){
                    RouteGaps.Segment s=gap(row);
                    if(!selected&&s.voiceFrames()>0&&table.convertColumnIndexToModel(col)==2)c.setForeground(new Color(0xb73b23));
                    setToolTipText(RouteGaps.GUIDE);return c;
                }
                int column=table.convertColumnIndexToModel(col);
                setToolTipText(column==0?text:result.points.get(column-1).describe(visible[row]));
                return c;
            }
        });
        frames.getSelectionModel().addListSelectionListener(e->{if(!e.getValueIsAdjusting())select();});
        frames.addMouseListener(new MouseAdapter(){public void mouseClicked(MouseEvent e){
            if(!dialog.working&&e.getClickCount()==2&&frames.getSelectedRow()>=0)dialog.near(dialog.selected);
        }});
        filter.addActionListener(e->display());
        JSplitPane split=new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,left,right);
        split.setBorder(null);split.setDividerLocation(Ui.u(358));left.setMinimumSize(new Dimension(Ui.u(324),0));add(split);
        reset(0);
    }

    private JPanel row(){return new JPanel(new FlowLayout(FlowLayout.LEFT,Ui.u(4),Ui.u(3)));}
    private JButton action(String text,boolean primary,Runnable run){
        JButton b=Ui.button(text,primary);controls.add(b);
        b.addActionListener(e->{if(!dialog.working)run.run();});return b;
    }
    void busy(boolean active,boolean canCancel){
        for(JButton b:controls)b.setEnabled(!active);
        export.setEnabled(!active&&result!=null);
        filter.setEnabled(!active&&result!=null);search.setEnabled(!active&&result!=null);
        frames.setEnabled(!active);points.setEnabled(!active);
        cancel.setEnabled(active&&canCancel);
    }
    private void choose(){
        JFileChooser picker=new JFileChooser();picker.setMultiSelectionEnabled(true);
        if(picker.showOpenDialog(this)==JFileChooser.APPROVE_OPTION)append(Arrays.asList(picker.getSelectedFiles()));
    }
    void append(List<File> add){
        int old=files.size();
        for(File file:add){
            if(file==null||file.equals(source)||files.contains(file))continue;
            if(files.size()>=16){JOptionPane.showMessageDialog(this,"一次可添加 16 个对照点，请分批分析。");break;}
            files.add(file);
        }
        if(files.size()!=old)reset(old+1);
        else headline.setText("未添加新点位，已跳过参考文件和重复文件。");
    }
    private void move(int step){
        int i=points.getSelectedIndex()-1;
        if(i<0||i+step<0||i+step>=files.size())return;
        Collections.swap(files,i,i+step);reset(i+step+1);
    }
    private void removePoint(){
        int i=points.getSelectedIndex()-1;if(i<0)return;
        overrides.remove(files.remove(i));reset(Math.min(i+1,files.size()));
    }
    private void reset(int row){
        result=null;busy(false,false);refresh(row);
        headline.setText("P1 为当前 RTP 方向。添加下游抓包，按实际转发顺序排列，再点击「自动分析全程」。\n自动核对语音载荷；不确定时，选中抓包点再点「选方向」。");
        display();
    }
    private void refresh(int row){
        labels.clear();
        labels.addElement("P1 · 参考 · "+(source==null?"当前方向":source.getName()));
        for(int i=0;i<files.size();i++){
            File f=files.get(i);MediaRoute.Point p=result==null?null:result.points.get(i+1);
            String state=overrides.containsKey(f)?"手选":"自动";
            if(p!=null)state=!p.matched()?"待确认":(p.approx?"近似":state)+" · 异常 "+p.summary.anomalies();
            labels.addElement("P"+(i+2)+" · "+state+" · "+f.getName());
        }
        points.setSelectedIndex(row);points.ensureIndexIsVisible(row);
    }
    private void showPoint(){
        int k=points.getSelectedIndex();if(k<0)return;
        File file=k==0?source:files.get(k-1);
        String name=file==null?"当前方向":file.getName();
        if(result==null)info.setText(name+"\n"+(k==0?MediaRoute.name(dialog.data.stream):"分析后在此查看方向和相邻点变化。"));
        else{
            MediaRoute.Point p=result.points.get(k);
            String summary=result.gaps.pairSummary(k);
            info.setText(result.point(k)+"\n"+result.segment(k)+"\n"+(summary.isEmpty()?"":summary+"\n")+(p.matched()?p.label+"\n"+p.summary.evidence():p.details())+"\n"+name);
        }
        info.setCaretPosition(0);
    }

    private void pick(){
        int k=points.getSelectedIndex();if(k<1)return;
        File f=files.get(k-1);
        List<String> ids=new ArrayList<>();
        dialog.routeTask(()->{
            List<String> options=new ArrayList<>();options.add("自动识别方向");
            try(InputStream in=new FileInputStream(f);
                Analysis a=CaptureEngine.readLargeSignaling(in,null,null,dialog.keys,dialog.rsa).signaling){
                for(RtpStream s:a.streams)if(MediaRoute.eligible(s)){
                    options.add(options.size()+" · "+Ui.stamp(s.firstUs())+" · "+MediaRoute.name(s));
                    ids.add(MediaRoute.identity(s));
                }
            }
            return options;
        },options->{
            Object choice=JOptionPane.showInputDialog(this,"P"+(k+1)+" · "+Ui.shortText(f.getName(),50),"选择媒体方向",
                JOptionPane.PLAIN_MESSAGE,null,options.toArray(),options.get(0));
            if(choice==null)return;
            int pick=options.indexOf(choice);
            if(pick>0)overrides.put(f,ids.get(pick-1));else overrides.remove(f);
            reset(k);analyze();
        });
    }
    void analyze(){
        if(files.isEmpty()){choose();if(files.isEmpty())return;}
        List<File> input=new ArrayList<>(files);
        String[] picks=new String[input.size()];
        for(int i=0;i<picks.length;i++)picks[i]=overrides.get(input.get(i));
        headline.setText("正在分析 P1 参考媒体…");
        dialog.routeTask(()->{
            MediaRoute route=new MediaRoute(dialog.data);
            return route.analyze(input,picks,dialog.keys,dialog.rsa,i->SwingUtilities.invokeLater(()->{
                if(dialog.working)headline.setText("正在核对 P"+(i+2)+" / "+(input.size()+1)+" · "+input.get(i).getName());
            }));
        },report->{
            result=report;busy(false,false);refresh(Math.max(0,points.getSelectedIndex()));
            headline.setText(report.conclusion+"\n"+report.gaps.summary()+"\n"+RouteReport.LIMITS);headline.setCaretPosition(0);
            int mode=report.gaps.size()>0?gapMode:report.filter(0).length==0?4:0;
            if(filter.getSelectedIndex()==mode)display();else filter.setSelectedIndex(mode);
        });
    }
    void stopped(){headline.setText("分析已停止。"+(result==null?"":"以下保留上一次的分析结果。"));}

    private void find(){
        if(result==null||dialog.working)return;
        int index=result.find(search.getText(),dialog.selected);
        if(index<0){JOptionPane.showMessageDialog(this,"未找到已定位的包。请输入 Seq、#帧号 或 TS 时间戳。");return;}
        if(filter.getSelectedIndex()!=4)filter.setSelectedIndex(4);
        frames.setRowSelectionInterval(index,index);frames.scrollRectToVisible(frames.getCellRect(index,0,true));
    }
    private void showGaps(){
        visible=new int[0];
        total.setText(result.gaps.size()+" 段");
        frames.setModel(new AbstractTableModel(){
            public int getRowCount(){return result.gaps.size();}
            public int getColumnCount(){return RouteGaps.COLUMNS.length;}
            public String getColumnName(int c){return RouteGaps.COLUMNS[c];}
            public Object getValueAt(int row,int col){return gap(row).value(col);}
        });
        int[] widths={82,112,80,80,90,86,86,126};
        for(int i=0;i<widths.length;i++)frames.getColumnModel().getColumn(i).setPreferredWidth(Ui.u(widths[i]));
        if(result.gaps.size()==0){dialog.detail.setText(result.gaps.summary()+"\n"+RouteGaps.GUIDE);return;}
        int row=Math.max(0,result.gaps.indexOf(dialog.selected));
        frames.setRowSelectionInterval(row,row);
        frames.scrollRectToVisible(frames.getCellRect(row,0,true));
    }
    private void display(){
        cached=null;cachedRow=-1;
        gapView=result!=null&&filter.getSelectedIndex()==gapMode;
        if(gapView){showGaps();return;}
        visible=result==null?new int[0]:result.filter(filter.getSelectedIndex());
        total.setText(result==null?"等待分析":visible.length+" / "+result.count+" 帧");
        frames.setModel(new AbstractTableModel(){
            public int getRowCount(){return visible.length;}
            public int getColumnCount(){return result==null?1:result.points.size()+1;}
            public String getColumnName(int c){return c==0?"重点提示":"P"+c+(c==1?" · 包号 / Seq":" · 方向 "+(result.points.get(c-1).matched()?result.points.get(c-1).ordinal:"待确认"));}
            public Object getValueAt(int row,int col){
                int i=visible[row];
                return col==0?result.reason(i):result.points.get(col-1).cell(i);
            }
        });
        for(int i=0;i<frames.getColumnCount();i++)frames.getColumnModel().getColumn(i).setPreferredWidth(Ui.u(i==0?145:143));
        if(visible.length>0){
            int row=Arrays.binarySearch(visible,dialog.selected);
            if(row<0)row=0;
            frames.setRowSelectionInterval(row,row);frames.scrollRectToVisible(frames.getCellRect(row,0,true));
        }else if(result!=null)dialog.detail.setText("当前筛选没有匹配帧。选择「全部帧」可查看完整对照。");
        else dialog.detail.setText("选中对照行后，可在下方定位参考方向波形或循环试听。");
    }
    void select(){
        int row=frames.getSelectedRow();if(row<0||result==null)return;
        if(gapView){
            if(row>=result.gaps.size())return;
            RouteGaps.Segment s=gap(row);
            dialog.selected=s.start;
            points.setSelectedIndex(s.point);points.ensureIndexIsVisible(s.point);
            dialog.detail.setText(s.detail()+"\n"+RouteGaps.GUIDE);dialog.detail.setCaretPosition(0);
            return;
        }
        if(row>=visible.length)return;
        dialog.selected=visible[row];dialog.detail.setText(result.evidence(dialog.selected));dialog.detail.setCaretPosition(0);
    }
    private void save(){
        File out=dialog.output("rtp-route.html");if(out==null)return;
        RouteReport report=result;
        dialog.task("导出中…",()->{
            try(OutputStream stream=new FileOutputStream(out)){report.html(stream);}
            return out;
        },f->headline.setText("已导出 "+f.getName()+"\n"+report.conclusion));
    }
}
