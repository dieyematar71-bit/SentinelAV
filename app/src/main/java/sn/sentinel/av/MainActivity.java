package sn.sentinel.av;
import android.app.*; import android.content.Intent; import android.net.Uri; import android.os.*;
import android.provider.Settings; import android.widget.*; import java.util.*; import java.util.function.Supplier;

public class MainActivity extends Activity {
  LinearLayout results; TextView status;
  @Override protected void onCreate(Bundle b){
    super.onCreate(b);
    LinearLayout l=new LinearLayout(this); l.setOrientation(1); l.setPadding(40,60,40,60);
    ScrollView s=new ScrollView(this); s.setFitsSystemWindows(true); s.addView(l); setContentView(s);
    status=new TextView(this); status.setTextSize(18); status.setText("Base : version "+Core.localVersion(this)); l.addView(status);
    button(l,"Analyser les applications",()->scan(()->Core.scanApps(this)));
    button(l,"Analyser les téléchargements",()->{ if(storage()) scan(()->Core.scanFiles(this)); });
    toggle(l,"Analyse automatique quotidienne","auto",true);
    toggle(l,"Surveiller les nouvelles installations","watch",false);
    toggle(l,"Bloquer les publicités","ads",false);
    toggle(l,"Rechercher les mises à jour","search",false);
    toggle(l,"Télécharger automatiquement","download",false);
    toggle(l,"Autoriser les données mobiles","mobile",false);
    button(l,"Mettre à jour maintenant",()->{ status.setText("Connexion…");
      new Thread(()->{ String r=Core.update(this,true); runOnUiThread(()->status.setText(r)); }).start(); });
    button(l,"Réinitialiser la liste de confiance",()->{ Core.prefs(this).edit().remove("trust").apply(); status.setText("Liste de confiance vidée"); });
    results=new LinearLayout(this); results.setOrientation(1); l.addView(results);
    if(Build.VERSION.SDK_INT>=33) requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"},1);
    Job.apply(this); Watch.apply(this);
    if(Core.prefs(this).getBoolean("ads",false)) ads();
  }
  void button(LinearLayout l,String t,Runnable r){ Button x=new Button(this); x.setText(t); x.setOnClickListener(v->r.run()); l.addView(x); }
  void toggle(LinearLayout l,String t,String k,boolean def){
    Switch x=new Switch(this); x.setText(t); x.setPadding(0,24,0,24); x.setChecked(Core.prefs(this).getBoolean(k,def));
    x.setOnCheckedChangeListener((v,on)->{ Core.prefs(this).edit().putBoolean(k,on).apply(); Job.apply(this); if(k.equals("watch")) Watch.apply(this); if(k.equals("ads")) ads(); }); l.addView(x);
  }
  void ads(){
    Intent ask=Core.prefs(this).getBoolean("ads",false)?android.net.VpnService.prepare(this):null;
    if(ask!=null) startActivityForResult(ask,3); else AdBlock.apply(this);
  }
  @Override protected void onActivityResult(int req,int res,Intent data){
    if(req!=3) return;
    if(res==RESULT_OK) AdBlock.apply(this);
    else { Core.prefs(this).edit().putBoolean("ads",false).apply(); recreate(); }
  }
  boolean storage(){
    if(Build.VERSION.SDK_INT>=30){
      if(Environment.isExternalStorageManager()) return true;
      startActivity(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,Uri.parse("package:"+getPackageName())));
      return false;
    }
    if(checkSelfPermission("android.permission.READ_EXTERNAL_STORAGE")==0) return true;
    requestPermissions(new String[]{"android.permission.READ_EXTERNAL_STORAGE","android.permission.WRITE_EXTERNAL_STORAGE"},2);
    return false;
  }
  void scan(Supplier<List<Core.Hit>> job){
    results.removeAllViews(); status.setText("Analyse en cours…");
    new Thread(()->{ List<Core.Hit> hits=job.get(); runOnUiThread(()->{
      status.setText(hits.isEmpty()?"Aucune menace connue détectée":hits.size()+" élément(s) à examiner");
      for(Core.Hit h:hits) button(results,h.label,()->{
        AlertDialog.Builder d=new AlertDialog.Builder(this).setMessage(h.label)
          .setPositiveButton(h.file!=null?"Supprimer":"Désinstaller",(x,w)->{
            if(h.file!=null) status.setText(h.file.delete()?"Fichier supprimé":"Suppression impossible");
            else startActivity(new Intent(Intent.ACTION_DELETE,Uri.parse("package:"+h.pkg)));
          }).setNegativeButton("Annuler",null);
        if(h.file==null && !h.malware) d.setNeutralButton("Faire confiance",(x,w)->{ Core.trust(this,h.pkg); status.setText("Ajoutée. Relancez l’analyse."); });
        d.show();
      });
    }); }).start();
  }
}
