package io.viaswitch.pro;

import android.app.*;
import android.content.*;
import android.net.*;
import android.os.Handler;
import android.os.ParcelFileDescriptor;
import android.os.Looper;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.nio.file.Files;
import android.util.Base64;

public final class Tunnel extends VpnService {
    static volatile String status = "未连接";
    static volatile boolean active;
    private volatile boolean closed;
    private volatile Process child;
    private final Handler timer = new Handler(Looper.getMainLooper());

    static String digest(File file) throws Exception {
        return Base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file.toPath())),Base64.NO_WRAP);
    }

    static Process launch(Context context, String command) throws IOException {
        File dir = context.getFilesDir();
        ProcessBuilder pb = new ProcessBuilder(context.getApplicationInfo().nativeLibraryDir+"/libroute.so",command);
        pb.directory(dir);
        pb.environment().put("HOME",dir.getPath());
        pb.environment().put("GOMEMLIMIT","72MiB");
        pb.redirectError(new File("/dev/null"));
        return pb.start();
    }

    static BufferedReader output(Process p) {
        return new BufferedReader(new InputStreamReader(p.getInputStream(),StandardCharsets.UTF_8));
    }

    public int onStartCommand(Intent intent, int flags, int id) {
        if ("disconnect".equals(intent.getAction())) {
            disconnect();
            return START_NOT_STICKY;
        }
        if (active) return START_NOT_STICKY;
        active=true;
        status="正在连接…";
        NotificationManager nm=getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel("vpn","代理连接",NotificationManager.IMPORTANCE_LOW));
        PendingIntent show=PendingIntent.getActivity(this,0,new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE);
        startForeground(1,new Notification.Builder(this,"vpn").setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentTitle("ViaSwitch Pro").setContentText("正在接管网络 · 点此管理").setContentIntent(show).setOngoing(true).build());
        String index=intent.getIntExtra("node",-1)+":"+intent.getIntExtra("backup",-1);
        timer.postDelayed(()->{status="启动超时，请检查订阅"; disconnect();},15000);
        new Thread(()->connect(index,intent.getStringExtra("generation")),"route").start();
        return START_NOT_STICKY;
    }

    private void connect(String index, String generation) {
        try {
            File profile=new File(getFilesDir(),"profile.yaml");
            if(!profile.isFile() || !digest(profile).equals(generation)) {
                status="订阅文件已变化，请重新导入订阅";
                disconnect();
                return;
            }
            Process p=launch(this,index);
            child=p;
            if (closed) { p.destroy(); return; }
            try (BufferedReader reader=output(p)) {
                if (!"waiting".equals(reader.readLine())) throw new IOException();
                // Keep the core's own upstream sockets outside this VPN.
                Builder builder=new Builder().setSession("ViaSwitch Pro").setMtu(1400)
                    .addAddress("198.18.0.1",30).addAddress("fdfe:dcba:9876::1",126)
                    .addRoute("0.0.0.0",0).addRoute("::",0).addDnsServer("198.18.0.2")
                    .addDisallowedApplication(getPackageName());
                if (closed) return;
                try (ParcelFileDescriptor tun=builder.establish(); LocalSocket socket=new LocalSocket()) {
                    if (tun==null) throw new IOException();
                    socket.connect(new LocalSocketAddress(new File(getFilesDir(),"tun.sock").getPath(),LocalSocketAddress.Namespace.FILESYSTEM));
                    socket.setFileDescriptorsForSend(new FileDescriptor[]{tun.getFileDescriptor()});
                    socket.getOutputStream().write(1);
                }
                if (!"ready".equals(reader.readLine())) throw new IOException();
                timer.removeCallbacksAndMessages(null);
                if (!closed) status="已连接";
                p.waitFor();
            }
        } catch (Exception ignored) {
            // Never log provider content or credentials.
        } finally {
            if (child!=null) child.destroy();
            if (!closed) {status="连接已中断，请检查节点和规则"; stopSelf();}
        }
    }

    public void onRevoke() {timer.post(this::disconnect);}
    private void disconnect() {
        closed=true;
        if (child!=null) child.destroy();
        stopSelf();
    }
    public void onDestroy() {
        closed=true;
        timer.removeCallbacksAndMessages(null);
        if (child!=null) child.destroy();
        if (status.equals("正在连接…") || status.equals("已连接")) status="未连接";
        active=false;
        stopForeground(STOP_FOREGROUND_REMOVE);
        super.onDestroy();
    }
}
