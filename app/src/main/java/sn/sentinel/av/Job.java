package sn.sentinel.av;
import android.app.*; import android.content.*; import androidx.annotation.NonNull; import androidx.work.*;
import java.util.concurrent.TimeUnit;

public class Job extends Worker {
  public Job(@NonNull Context c,@NonNull WorkerParameters p){ super(c,p); }
  @NonNull @Override public Result doWork(){
    Context c=getApplicationContext();
    if(getInputData().getBoolean("update",false)){
      String r=Core.update(c,Core.prefs(c).getBoolean("download",false));
      if(r.startsWith("Mise à jour disponible")||r.startsWith("REFUSÉ")) notify(c,r);
    } else {
      int n=0; for(Core.Hit h:Core.scanApps(c)) if(h.malware) n++;
      n+=Core.scanFiles(c).size();
      if(n>0) notify(c,n+" menace(s) détectée(s). Ouvrez Sentinel AV.");
    }
    return Result.success();
  }
  static void notify(Context c,String t){
    NotificationManager m=c.getSystemService(NotificationManager.class);
    m.createNotificationChannel(new NotificationChannel("a","Alertes",NotificationManager.IMPORTANCE_HIGH));
    m.notify(t.hashCode(),new Notification.Builder(c,"a").setSmallIcon(android.R.drawable.ic_lock_lock)
      .setContentTitle("Sentinel AV").setContentText(t).setAutoCancel(true)
      .setContentIntent(PendingIntent.getActivity(c,0,new Intent(c,MainActivity.class),PendingIntent.FLAG_IMMUTABLE)).build());
  }
  static void plan(Context c,String id,boolean on,boolean update,NetworkType net){
    WorkManager w=WorkManager.getInstance(c);
    if(!on){ w.cancelUniqueWork(id); return; }
    w.enqueueUniquePeriodicWork(id,ExistingPeriodicWorkPolicy.UPDATE,
      new PeriodicWorkRequest.Builder(Job.class,24,TimeUnit.HOURS)
        .setInputData(new Data.Builder().putBoolean("update",update).build())
        .setConstraints(new Constraints.Builder().setRequiresBatteryNotLow(true).setRequiredNetworkType(net).build())
        .build());
  }
  static void apply(Context c){
    SharedPreferences p=Core.prefs(c);
    plan(c,"scan",p.getBoolean("auto",true),false,NetworkType.NOT_REQUIRED);
    plan(c,"maj",p.getBoolean("search",false),true,p.getBoolean("mobile",false)?NetworkType.CONNECTED:NetworkType.UNMETERED);
  }
}
