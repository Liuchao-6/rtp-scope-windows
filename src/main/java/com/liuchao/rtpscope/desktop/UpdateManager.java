package com.liuchao.rtpscope.desktop;

import javax.swing.*;
import java.awt.*;
import java.awt.event.*;
import java.io.*;
import java.net.URI;
import java.util.concurrent.*;

/** Update I/O has its own daemon worker and never blocks capture analysis or the UI. */
final class UpdateManager implements AutoCloseable {
    interface Source { UpdateChecker.Release fetch()throws Exception; }
    interface Browser { void open(URI uri)throws Exception; }
    private final Component owner;
    private final UpdateSettings settings;
    private final Source source;
    private final Browser browser;
    private final ExecutorService worker=Executors.newSingleThreadExecutor(task->{Thread thread=new Thread(task,"huatan-update-check");thread.setDaemon(true);return thread;});
    private final javax.swing.Timer startup;
    private Future<?> task;
    private boolean closed,running,manualRequested,dismissed;
    private UpdateChecker.Release available;
    private JDialog dialog;
    private final View view;

    UpdateManager(Component owner){this(owner,UpdateSettings.load(),()->new UpdateChecker().fetch(),uri->Desktop.getDesktop().browse(uri));}
    UpdateManager(Component owner,UpdateSettings settings,Source source,Browser browser){
        this.owner=owner;this.settings=settings;this.source=source;this.browser=browser;
        view=new View(settings.automatic(),()->check(true),this::download,this::later,this::ignore,this::automatic);
        view.install.addActionListener(e->install());
        startup=new javax.swing.Timer(3000,e->check(false));startup.setRepeats(false);
    }
    void start(){if(!closed)startup.restart();}
    boolean automatic(){return settings.automatic();}
    void automatic(boolean enabled){
        try{settings.automatic(enabled);}catch(IOException e){view.message.setText("设置仅对本次运行生效，无法保存到用户目录。");}
        view.automatic.setSelected(enabled);
    }
    void check(boolean manual){
        if(closed)return;
        if(session!=null){if(manual){manualRequested=true;dismissed=false;show();}return;}
        if(running){if(manual){manualRequested=true;dismissed=false;show();}return;}
        long now=System.currentTimeMillis();if(!manual&&!settings.due(now))return;
        running=true;manualRequested=manual;dismissed=false;available=null;view.checking();if(manual)show();
        task=worker.submit(()->{
            UpdateChecker.Release release=null;Exception error=null;
            try{try{settings.attempted(now);}catch(IOException ignored){/* Still allow a check if settings cannot be saved. */}release=source.fetch();}catch(Exception e){error=e;}
            final UpdateChecker.Release result=release;final Exception failure=error;
            SwingUtilities.invokeLater(()->complete(result,failure));
        });
    }
    private void complete(UpdateChecker.Release release,Exception failure){
        if(closed)return;running=false;
        if(failure!=null){view.failed();if(manualRequested&&!dismissed)show();return;}
        if(release==null){view.failed();if(manualRequested&&!dismissed)show();return;}
        available=release;boolean newer=release.newerThan(DesktopApp.VERSION);view.result(release,newer);
        if(!dismissed&&(manualRequested||newer&&!settings.ignored(release))){show();startPlan();}
    }
    private void show(){
        if(GraphicsEnvironment.isHeadless())return;
        if(dialog==null){
            dialog=new JDialog(SwingUtilities.getWindowAncestor(owner),"软件更新",Dialog.ModalityType.MODELESS);
            dialog.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);dialog.setIconImages(Ui.icons());dialog.setContentPane(view);
            dialog.addWindowListener(new WindowAdapter(){public void windowClosing(WindowEvent event){dismissed=true;}public void windowClosed(WindowEvent event){if(dialog==event.getWindow())dialog=null;}});
            Ui.fitWindow(dialog,650,540,600,440);dialog.setLocationRelativeTo(owner);
        }
        if(!dialog.isVisible())dialog.setVisible(true);else if(manualRequested)dialog.toFront();
    }
    private void dismiss(){dismissed=true;if(dialog!=null){JDialog old=dialog;dialog=null;old.dispose();}}
    private void ignore(){
        if(available==null)return;
        try{settings.ignore(available);resetSession();dismiss();}catch(IOException e){view.message.setText("本次已忽略，但无法保存设置；下次启动可能再次提醒。");}
    }
    private void download(){
        URI page=available==null?URI.create(UpdateChecker.RELEASES+"/latest"):available.page;
        try{browser.open(page);}catch(Exception e){view.message.setText("无法打开浏览器，可复制下方地址手动下载。");view.notes.setText(page.toString());}
    }
    public void close(){closed=true;startup.stop();if(task!=null)task.cancel(true);resetSession();worker.shutdownNow();dismiss();}
    private UpdateSession session;
    private UpdateSession.Plan plan;
    private boolean ready,onExit,restarting;
    private java.util.function.BooleanSupplier blocked=()->false;
    private Runnable exit=()->{};
    java.util.function.Supplier<UpdateSession> sessions=UpdateSession::new;

    void lifecycle(java.util.function.BooleanSupplier blocked,Runnable exit){this.blocked=blocked;this.exit=exit;}
    boolean beforeExit(){
        if(!ready||(!onExit&&!restarting))return true;
        if(blocked.getAsBoolean()){
            restarting=false;
            view.message.setText("任务进行中，请先完成抓包、分析、转写或导出，再退出更新。");
            show();return false;
        }
        try{session.apply(restarting);return true;}
        catch(IOException error){failed(session,"local");show();return false;}
    }
    private void resetSession(){
        if(session!=null)session.close();
        session=null;plan=null;ready=onExit=restarting=false;
    }
    private void inspect(boolean full){
        resetSession();
        final UpdateSession current=session=sessions.get();
        final String tag=available.tag;
        view.planning();
        task=worker.submit(()->{
            try{
                UpdateSession.Plan result=current.plan(tag);
                SwingUtilities.invokeLater(()->{
                    if(session!=current||closed)return;
                    plan=full?new UpdateSession.Plan(result.fullBytes,result.fullBytes,true):result;
                    view.planned(plan);
                });
            }catch(Exception e){SwingUtilities.invokeLater(()->failed(current,e.getMessage()));}
        });
    }
    private void install(){
        if(ready){
            restarting=true;exit.run();restarting=false;
            return;
        }
        if(plan==null){inspect(view.fullFallback);return;}
        final UpdateSession current=session;
        final UpdateSession.Plan selected=plan;
        view.downloading(0,selected);
        task=worker.submit(()->{
            try{
                current.download(selected.full,n->SwingUtilities.invokeLater(()->{
                    if(session==current&&!closed)view.downloading(n,selected);
                }));
                SwingUtilities.invokeLater(()->{if(session==current&&!closed){ready=true;view.prepared(false);}});
            }catch(Exception e){SwingUtilities.invokeLater(()->failed(current,e.getMessage()));}
        });
    }
    private void failed(UpdateSession current,String reason){
        if(current!=session||closed)return;
        resetSession();
        view.problem(reason);
    }
    private void later(){
        if(ready){
            onExit=!onExit;view.prepared(onExit);
            if(onExit)dismiss();
        }else if(plan!=null&&view.install.isVisible()){resetSession();dismiss();}
        else if(session!=null){
            resetSession();
            view.result(available,true);view.problem("cancel");
        }else dismiss();
    }
    private void startPlan(){
        if(available!=null&&available.signedAssets&&available.newerThan(DesktopApp.VERSION))inspect(false);
    }

    /** Plain text release notes, with stable controls for manual checks and automatic reminders. */
    static final class View extends JPanel {
        final JButton install=Ui.button("立即更新",true);
        final JProgressBar progress=new JProgressBar(0,100);
        boolean fullFallback;
        private static String mb(long bytes){return String.format(java.util.Locale.ROOT,"%.2f MB",bytes/1000000.0);}
        void normal(){
            fullFallback=false;progress.setVisible(false);install.setVisible(false);install.setEnabled(true);
            retry.setVisible(true);ignore.setVisible(false);later.setVisible(true);download.setVisible(true);
        }
        void planning(){
            normal();retry.setVisible(false);ignore.setVisible(false);later.setText("取消");
            download.setText("手动下载");message.setText("正在验证发布签名、比对本机组件…");
            progress.setVisible(true);progress.setIndeterminate(true);progress.setStringPainted(false);
        }
        void planned(UpdateSession.Plan plan){
            heading.setText("发现新版本");
            progress.setIndeterminate(false);progress.setVisible(false);
            message.setText((plan.full?"完整更新 · ":"增量更新 · ")+mb(plan.bytes)+(plan.full?"":"   /   完整包 "+mb(plan.fullBytes)));
            install.setVisible(true);install.setEnabled(true);install.setText("立即更新");later.setText("稍后提醒");
            ignore.setVisible(true);
        }
        void downloading(long n,UpdateSession.Plan plan){
            progress.setVisible(true);progress.setIndeterminate(false);progress.setStringPainted(true);
            int percent=(int)(100*n/Math.max(1,plan.bytes));
            progress.setValue(percent);progress.setString(percent+"%    "+mb(n)+" / "+mb(plan.bytes));
            message.setText(n==plan.bytes?"正在校验并解压…":"正在后台下载"+(plan.full?"完整包":"变化的组件")+"，可以继续使用话探。");
            later.setText("取消下载");ignore.setVisible(false);install.setVisible(false);
        }
        void prepared(boolean scheduled){
            progress.setVisible(false);install.setVisible(true);install.setEnabled(true);
            heading.setText("更新已准备就绪");install.setText("立即重启更新");
            later.setText(scheduled?"取消退出时更新":"退出时更新");
            message.setText(scheduled?"将在退出程序时更新，隐藏到托盘不会安装。":"已通过校验。重启会关闭当前分析页面，请先保存工作。");
        }
        void problem(String reason){
            normal();retry.setVisible(false);ignore.setVisible(true);install.setVisible(true);
            fullFallback="component".equals(reason);
            install.setText(fullFallback?"准备完整包":"重新尝试");download.setText("手动下载");later.setText("稍后提醒");
            heading.setText("cancel".equals(reason)?"已取消下载":"更新未完成");
            String text="请检查应用目录是否可写、磁盘空间是否充足，或手动下载。";
            if(fullFallback)text="组件下载失败，可改用已签名清单中的完整包。";
            if("network".equals(reason))text="连接 GitHub 失败，请检查网络或系统代理后重试。";
            if("invalid".equals(reason)||"signature".equals(reason))text="签名、版本或文件校验未通过，已停止更新。";
            if("cancel".equals(reason))text="本机程序未改变，可以重新下载。";
            message.setText(text);
        }
        final JLabel heading=Ui.label("检查软件更新",20,Ui.INK),latest=Ui.label("等待查询",15,Ui.INK),message=Ui.label("",12,Ui.MUTED);
        final JTextArea notes=Ui.note("");
        final JButton retry=Ui.button("重新检查",false),download=Ui.button("前往下载",false),later=Ui.button("稍后提醒",false),ignore=Ui.button("忽略此版本",false);
        final JCheckBox automatic=new JCheckBox("启动时检查更新（每 24 小时最多一次）");
        View(boolean enabled,Runnable check,Runnable open,Runnable dismiss,Runnable skip,java.util.function.Consumer<Boolean> toggle){
            super(new BorderLayout(0,Ui.u(14)));setBackground(Ui.BG);setBorder(BorderFactory.createEmptyBorder(Ui.u(20),Ui.u(20),Ui.u(16),Ui.u(20)));
            heading.setIcon(new ImageIcon(Ui.icon().getScaledInstance(Ui.u(32),Ui.u(32),Image.SCALE_SMOOTH)));heading.setIconTextGap(Ui.u(10));
            JPanel top=new JPanel(new BorderLayout(0,Ui.u(14)));top.setOpaque(false);top.add(heading,BorderLayout.NORTH);
            JPanel versions=new JPanel(new GridLayout(1,2,Ui.u(12),0));versions.setOpaque(false);
            JPanel current=Ui.card(new BorderLayout(0,Ui.u(6)));current.add(Ui.label("当前版本",12,Ui.MUTED),BorderLayout.NORTH);current.add(Ui.label("Windows "+DesktopApp.VERSION,15,Ui.INK),BorderLayout.CENTER);
            JPanel remote=Ui.card(new BorderLayout(0,Ui.u(6)));remote.add(Ui.label("GitHub 正式版",12,Ui.MUTED),BorderLayout.NORTH);remote.add(latest,BorderLayout.CENTER);versions.add(current);versions.add(remote);top.add(versions,BorderLayout.CENTER);top.add(message,BorderLayout.SOUTH);add(top,BorderLayout.NORTH);
            JPanel body=new JPanel(new BorderLayout(0,Ui.u(6)));body.setOpaque(false);body.add(Ui.label("更新说明",13,Ui.INK),BorderLayout.NORTH);notes.setName("updateNotes");notes.setForeground(Ui.INK);notes.setMargin(new Insets(Ui.u(10),Ui.u(10),Ui.u(10),Ui.u(10)));body.add(Ui.scroll(notes),BorderLayout.CENTER);add(body,BorderLayout.CENTER);
            JPanel footer=new JPanel(new BorderLayout(0,Ui.u(8)));footer.setOpaque(false);JPanel options=new JPanel(new BorderLayout(0,Ui.u(6)));options.setOpaque(false);
            automatic.setOpaque(false);automatic.setSelected(enabled);automatic.setFont(Ui.font(12));automatic.setName("automaticUpdates");options.add(automatic,BorderLayout.NORTH);
            JTextArea explanation=Ui.note("从 GitHub 获取版本信息和更新文件。抓包、录音和密钥留在本机。");explanation.setOpaque(false);options.add(explanation,BorderLayout.CENTER);
            progress.setVisible(false);options.add(progress,BorderLayout.SOUTH);footer.add(options,BorderLayout.NORTH);
            install.setName("installUpdate");install.setVisible(false);
            JPanel buttons=new JPanel(new FlowLayout(FlowLayout.RIGHT,Ui.u(6),0));buttons.setOpaque(false);for(JButton button:new JButton[]{retry,ignore,download,later,install})buttons.add(button);footer.add(buttons,BorderLayout.SOUTH);add(footer,BorderLayout.SOUTH);
            retry.setName("retryUpdateCheck");download.setName("downloadUpdate");ignore.setName("ignoreUpdate");later.setName("dismissUpdate");retry.addActionListener(e->check.run());download.addActionListener(e->open.run());later.addActionListener(e->dismiss.run());ignore.addActionListener(e->skip.run());automatic.addActionListener(e->toggle.accept(automatic.isSelected()));
        }
        void checking(){heading.setText("正在检查更新…");latest.setText("查询中…");message.setText("正在连接 GitHub，可继续使用其他功能。");notes.setText("");retry.setEnabled(false);download.setVisible(false);ignore.setVisible(false);later.setText("关闭");}
        void failed(){heading.setText("暂时无法检查更新");latest.setText("未获取到版本");message.setText("请检查网络或代理设置，也可直接打开发布页。");notes.setText("无法连接 GitHub，或版本信息暂不可用。\n\n检查失败不会影响本地分析；稍后可以重新检查。\n\n"+UpdateChecker.RELEASES+"/latest");retry.setEnabled(true);download.setText("打开发布页");download.setVisible(true);ignore.setVisible(false);later.setText("关闭");}
        void result(UpdateChecker.Release release,boolean newer){
            normal();
            heading.setText(newer?"发现新版本":"当前无需更新");latest.setText("Windows "+release.version);message.setText(newer?"新版已发布，可查看说明后前往下载。":"当前版本已是最新正式版，或高于已发布版本。");
            notes.setText(release.title+"\n\n"+release.notes);notes.setCaretPosition(0);retry.setEnabled(true);download.setText(newer?"前往下载":"打开发布页");download.setVisible(true);ignore.setVisible(newer);later.setText(newer?"稍后提醒":"关闭");revalidate();repaint();
        }
    }
}
