package io.viaswitch.pro;

import android.app.Activity;
import android.content.*;
import android.graphics.Color;
import android.net.VpnService;
import android.os.Handler;
import android.os.Bundle;
import android.os.Looper;
import android.text.InputType;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.net.URL;
import java.nio.file.*;
import java.util.concurrent.*;
import javax.net.ssl.HttpsURLConnection;
import org.json.JSONArray;

public final class MainActivity extends Activity {
    private final Handler main=new Handler(Looper.getMainLooper());
    private static final ExecutorService worker=Executors.newSingleThreadExecutor();
    private LinearLayout body,lines;
    private CheckBox automatic;
    private TextView state,notice;
    private EditText url,rules;
    private Button load,connect,local,probe;
    private Spinner nodes,backup;
    private static volatile boolean busy;
    private String generation = "";
    private SharedPreferences prefs;
    private File file(String name){return new File(getFilesDir(),name);}
    private int dp(int v){return Math.round(v*getResources().getDisplayMetrics().density);}
    private <T extends View> T add(T view){
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);
        lp.topMargin=dp(10);body.addView(view,lp);return view;
    }
    private TextView text(String label,int size){
        TextView v=add(new TextView(this));v.setTextSize(size);v.setTextColor(0xff233447);v.setText(label);return v;
    }
    private Button action(String name){
        Button b=add(new Button(this));b.setAllCaps(false);b.setText(name);return b;
    }
    public void onCreate(Bundle saved){
        super.onCreate(saved);
        prefs=getSharedPreferences("route",MODE_PRIVATE);
        ScrollView page=new ScrollView(this);
        body=new LinearLayout(this);body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(22),dp(36),dp(22),dp(40));
        page.addView(body);setContentView(page);
        page.setOnApplyWindowInsetsListener((v,insets)->{v.setPadding(0,insets.getSystemWindowInsetTop(),0,insets.getSystemWindowInsetBottom());return insets;});
        text("ViaSwitch Pro",26);
        state=text("",18);state.setTextColor(0xff10675e);
        LinearLayout root=body;
        lines=add(new LinearLayout(this));
        lines.setOrientation(LinearLayout.VERTICAL);
        body=lines;
        text("选择节点",14);
        nodes=add(new Spinner(this));nodes.setMinimumHeight(dp(48));
        connect=action("连接");connect.setBackgroundColor(0xff10675e);connect.setTextColor(Color.WHITE);
        connect.setOnClickListener(v->{
            if (Tunnel.active){startService(new Intent(this,Tunnel.class).setAction("disconnect"));return;}
            Intent permission=VpnService.prepare(this);
            if (permission==null) start();else startActivityForResult(permission,7);
        });
        probe=action("测速并选用");
        probe.setOnClickListener(v->recommend());
        text("前 4 个候选各测 3 次 Google 204，失败即跳过。",14);
        text("备用节点 · 默认关闭",14);
        backup=add(new Spinner(this));backup.setMinimumHeight(dp(48));
        TextView tip=text("按需每 5 分钟检测 Google 204，主节点不可用时切换新连接。",14);
        backup.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){
            public void onItemSelected(AdapterView<?> parent,View view,int pos,long id){
                tip.setVisibility(pos==0?View.GONE:View.VISIBLE);
            }
            public void onNothingSelected(AdapterView<?> parent){}
        });
        body=root;
        text("导入 Clash 订阅",17);
        url=add(new EditText(this));url.setSingleLine();url.setHint("粘贴 HTTPS 订阅地址");
        url.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);
        url.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);url.setSaveEnabled(false);
        automatic=add(new CheckBox(this));
        automatic.setText("导入后测速选线 · 前 4 个各测 3 次 Google 204");
        load=action("检查并导入");
        local=action("从本机导入 YAML");
        local.setOnClickListener(v->startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),8));
        notice=text("仅导入独立节点，忽略订阅的规则和系统设置。只使用可信来源。",14);
        load.setOnClickListener(v->importNodes(url.getText().toString().trim(),null));
        Button help=action("还没有订阅？");
        LinearLayout providers=add(new LinearLayout(this));
        providers.setOrientation(LinearLayout.VERTICAL);
        providers.setVisibility(View.GONE);
        help.setOnClickListener(v->providers.setVisibility(providers.getVisibility()==View.GONE?View.VISIBLE:View.GONE));
        TextView disclosure=new TextView(this);
        disclosure.setText("第三方服务，链接含邀请码，费用由服务商收取。注册后复制 Clash 订阅地址回到这里。");
        providers.addView(disclosure);
        provider(providers,"魔戒机场","https://74.82.196.10:8000/register?aff=XmBuRh8J");
        provider(providers,"LinkCube","https://linkcube.org/aff.php?aff=7305");
        provider(providers,"赔钱机场","https://xn--mes358aby2apfg.com/register?code=gUuh5Pq1&cover=sfw");
        provider(providers,"Kitty NetWork","https://kitty.fo/register?invite=NXGF9ZJR");
        provider(providers,"NanoCloud","https://cloud.360buyimg.men/auth/register?code=OmWt31WP");
        text("分流规则（可选）",17);
        text("每行填写动作和域名或网段。可用 DIRECT 直连、REJECT 拒绝、PROXY 代理。其余连接走所选节点，可附加协议和端口，如 UDP 8000-9000。单独指定主备可写 PROXY google.com | JP01 | JP02，使用实际节点名。修改后重新连接。",14);
        rules=add(new EditText(this));rules.setMinLines(3);rules.setGravity(Gravity.TOP);
        rules.setHint("DIRECT 192.168.0.0/16\nREJECT ads.example.test");
        rules.setText(prefs.getString("rules",""));
        reloadNodes();
    }
    private void provider(LinearLayout list,String name,String url){
        Button button=new Button(this);
        button.setAllCaps(false);button.setText(name);
        button.setOnClickListener(v->{
            try {startActivity(new Intent(Intent.ACTION_VIEW,android.net.Uri.parse(url)));}
            catch(ActivityNotFoundException e){notice.setText("请先安装浏览器。");}
        });
        list.addView(button);
    }
    private void recommend(){
        if(busy || Tunnel.active)return;
        busy=true;refresh();
        state.setText("正在测速，最多约 30 秒…");
        worker.execute(()->{
            try{
                Process p=Tunnel.launch(this,"probe");
                Runnable kill=p::destroyForcibly;
                main.postDelayed(kill,40000);
                try(BufferedReader reader=Tunnel.output(p)){
                    org.json.JSONObject result=new org.json.JSONObject(reader.readLine());
                    int index=result.getInt("index"),ms=result.getInt("median");
                    if(p.waitFor()!=0 || index<0)throw new IOException();
                    prefs.edit().putInt("index",index).apply();
                    main.post(()->{
                        nodes.setSelection(index);
                        if(backup.getSelectedItemPosition()==index+1)backup.setSelection(0);
                        Tunnel.status="未连接 · 3/3 成功 · 中位数 "+ms+" ms";
                    });
                }finally{main.removeCallbacks(kill);p.destroy();}
            }catch(Exception error){Tunnel.status="测速失败，已保留原选择";}
            finally{main.post(()->{busy=false;refresh();});}
        });
    }
    private void reloadNodes(){
        String current=prefs.getString("generation","");
        if(!busy && !current.equals(generation)){
            try {
                display(new JSONArray(prefs.getString("nodes","[]")),prefs.getInt("index",0));
                generation=current;
            }catch(Exception error){notice.setText("请重新导入订阅");}
        }
    }
    private void display(JSONArray arr,int index)throws Exception{
        String[] names=new String[arr.length()];
        for(int i=0;i<names.length;i++)names[i]=arr.getString(i);
        nodes.setAdapter(new ArrayAdapter<String>(this,android.R.layout.simple_spinner_dropdown_item,names));
        nodes.setSelection(index);
        String[] choices=new String[names.length+1];
        choices[0]="关闭";
        System.arraycopy(names,0,choices,1,names.length);
        backup.setAdapter(new ArrayAdapter<String>(this,android.R.layout.simple_spinner_dropdown_item,choices));
        backup.setSelection(prefs.getInt("backup",0));
    }
    private InputStream open(String input,android.net.Uri uri)throws IOException{
        if(uri!=null)return getContentResolver().openInputStream(uri);
        URL address=new URL(input);
        if(!address.getProtocol().equals("https") || address.getUserInfo()!=null)throw new IOException();
        HttpsURLConnection conn=(HttpsURLConnection)address.openConnection();
        conn.setRequestProperty("User-Agent","Clash.Meta/via-switch");
        conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(10000);conn.setReadTimeout(15000);
        if(conn.getResponseCode()!=200){conn.disconnect();throw new IOException();}
        return conn.getInputStream();
    }
    private void importNodes(String input,android.net.Uri uri){
        if(busy || Tunnel.active)return;
        boolean measure=automatic.isChecked();
        ScrollView page=(ScrollView)body.getParent();
        busy=true;refresh();notice.setText("正在检查订阅…");
        worker.execute(()->{
            File candidate=file("candidate.yaml");
            try {
                try(InputStream in=open(input,uri);FileOutputStream out=new FileOutputStream(candidate)){
                    byte[] buf=new byte[16384];int total=0,n;
                    while((n=in.read(buf))!=-1){if((total+=n)>5000000)throw new IOException();out.write(buf,0,n);}
                    out.getFD().sync();
                }
                Process p=Tunnel.launch(this,"list");
                JSONArray arr;
                Runnable kill=p::destroyForcibly;
                main.postDelayed(kill,12000);
                try(BufferedReader reader=Tunnel.output(p)){
                    arr=new JSONArray(reader.readLine());
                    if(p.waitFor()!=0 || arr.length()==0)throw new IOException();
                }finally{main.removeCallbacks(kill);p.destroy();}
                String digest=Tunnel.digest(candidate);
                Files.move(candidate.toPath(),file("profile.yaml").toPath(),StandardCopyOption.ATOMIC_MOVE);
                if(!prefs.edit().putString("generation",digest).putString("nodes",arr.toString()).putInt("index",0).remove("backup").commit())throw new IOException();
                main.post(()->{
                    generation="";
                    Tunnel.status="未连接";
                    url.setText("");notice.setText("已导入 "+arr.length()+" 个节点，确认后点连接。");
                });
            }catch(Exception error){main.post(()->notice.setText("导入失败，请检查 HTTPS 地址、网络和 Clash 格式。"));}
            finally{candidate.delete();main.post(()->{
                busy=false;
                boolean imported=generation.isEmpty() && prefs.contains("generation");
                refresh();
                if(imported){
                    page.post(()->page.fullScroll(View.FOCUS_UP));
                    if(measure)recommend();
                }
            });}
        });
    }
    protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);
        if(request==8 && result==RESULT_OK && data!=null)importNodes("",data.getData());
        if(request==7 && result==RESULT_OK)start();
    }
    private void start(){
        try{
            if(busy || !generation.equals(prefs.getString("generation",""))){reloadNodes();return;}
            String input=rules.getText().toString();
            Files.write(file("rules.txt").toPath(),input.getBytes("UTF-8"));
            int index=nodes.getSelectedItemPosition();
            int standby=backup.getSelectedItemPosition()-1;
            if(standby==index){Tunnel.status="请选择不同的备用节点";return;}
            prefs.edit().putInt("index",index).putInt("backup",standby+1).putString("rules",input).apply();
            startForegroundService(new Intent(this,Tunnel.class).putExtra("node",index).putExtra("backup",standby).putExtra("generation",generation));
        }catch(Exception e){notice.setText("无法启动，请检查系统 VPN 授权。");}
    }
    private void refresh(){
        reloadNodes();
        lines.setVisibility(nodes.getCount()==0?View.GONE:View.VISIBLE);
        if(!busy)state.setText(nodes.getCount()==0?"欢迎使用 · 先导入订阅":Tunnel.status);
        automatic.setEnabled(!busy && !Tunnel.active);
        load.setEnabled(!busy && !Tunnel.active);
        local.setEnabled(load.isEnabled());
        nodes.setEnabled(!busy && !Tunnel.active);
        backup.setEnabled(nodes.isEnabled() && nodes.getCount()>1);
        probe.setEnabled(nodes.isEnabled() && nodes.getCount()>0);
        rules.setEnabled(!Tunnel.active);
        connect.setEnabled(!busy && (Tunnel.active || nodes.getCount()>0));
        connect.setText(Tunnel.active?"断开":"连接 VPN");
    }
    private final Runnable poll=new Runnable(){public void run(){refresh();main.postDelayed(this,750);}};
    protected void onResume(){super.onResume();poll.run();}
    protected void onPause(){main.removeCallbacks(poll);super.onPause();}
}
