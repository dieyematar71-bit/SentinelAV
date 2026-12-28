package sn.sentinel.av;
import android.app.*; import android.content.*; import android.os.IBinder;

public class Watch extends Service {
  private final BroadcastReceiver receiver=new BroadcastReceiver(){
    @Override public void onReceive(Context x,Intent i){
      if(i.getData()==null) return;
      String pkg=i.getData().getSchemeSpecificPart();
      if(pkg.equals(getPackageName())) return;
      new Thread(()->{
        String text="Installation vérifiée, aucune alerte : "+pkg;
        for(Core.Hit h:Core.scanApps(Watch.this)) if(pkg.equals(h.pkg)) text=h.label;
        Job.notify(Watch.this,text);
      }).start();
    }
  };
  @Override public void onCreate(){
    super.onCreate();
    NotificationManager m=getSystemService(NotificationManager.class);
    m.createNotificationChannel(new NotificationChannel("w","Surveillance",NotificationManager.IMPORTANCE_LOW));
    startForeground(1,new Notification.Builder(this,"w").setSmallIcon(android.R.drawable.ic_lock_lock)
      .setContentTitle("Sentinel AV").setContentText("Surveillance des installations active").build());
    IntentFilter f=new IntentFilter(Intent.ACTION_PACKAGE_ADDED); f.addDataScheme("package");
    registerReceiver(receiver,f);
  }
  @Override public int onStartCommand(Intent i,int flags,int id){ return START_STICKY; }
  @Override public void onDestroy(){ unregisterReceiver(receiver); super.onDestroy(); }
  @Override public IBinder onBind(Intent i){ return null; }

  static void apply(Context c){
    Intent i=new Intent(c,Watch.class);
    if(Core.prefs(c).getBoolean("watch",false)) c.startForegroundService(i); else c.stopService(i);
  }
  public static class Boot extends BroadcastReceiver {
    @Override public void onReceive(Context c,Intent i){
      String a=i.getAction();
      if(Intent.ACTION_BOOT_COMPLETED.equals(a)||Intent.ACTION_MY_PACKAGE_REPLACED.equals(a)){ apply(c); AdBlock.apply(c); }
    }
  }
}
