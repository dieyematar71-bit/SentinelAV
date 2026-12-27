package sn.sentinel.av;
import android.content.*; import android.content.pm.*; import android.os.Environment;
import java.security.Signature;
import java.io.*; import java.net.URL; import java.security.*; import java.security.spec.X509EncodedKeySpec;
import java.util.*; import javax.net.ssl.HttpsURLConnection;

class Core {
  static class Hit { String label, pkg; File file; boolean malware; }
  static SharedPreferences prefs(Context c){ return c.getSharedPreferences("p",0); }

  static byte[] read(InputStream in) throws IOException {
    try(InputStream i=in){ ByteArrayOutputStream o=new ByteArrayOutputStream(); byte[] b=new byte[8192]; int n;
      while((n=i.read(b))>0){ o.write(b,0,n); if(o.size()>10_000_000) throw new IOException("trop gros"); }
      return o.toByteArray(); }
  }
  static byte[] get(String u) throws IOException {
    HttpsURLConnection h=(HttpsURLConnection)new URL(u).openConnection();
    h.setConnectTimeout(15000); h.setReadTimeout(30000); return read(h.getInputStream());
  }
  static int version(byte[] db){ return Integer.parseInt(new String(db).split("\n")[0].substring(2).trim()); }

  static int localVersion(Context c){
    try{ return version(read(c.openFileInput("db.txt"))); }catch(Exception e){ return 0; }
  }
  /** Télécharge seulement si demandé ; la base n'est acceptée que si la signature est valide. */
  static String update(Context c, boolean download){
    try{
      byte[] db=get(BuildConfig.DB_URL+"signatures.txt");
      int v=version(db);
      if(v<=localVersion(c)) return "Base à jour (version "+localVersion(c)+")";
      if(!download) return "Mise à jour disponible : version "+v;
      Signature s=Signature.getInstance("SHA256withRSA");
      s.initVerify(KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(
          android.util.Base64.decode(BuildConfig.PUBKEY,0))));
      s.update(db);
      if(!s.verify(get(BuildConfig.DB_URL+"signatures.sig"))) return "REFUSÉ : signature invalide";
      try(OutputStream o=c.openFileOutput("db.txt",0)){ o.write(db); }
      return "Base mise à jour : version "+v;
    }catch(Exception e){ return "Mise à jour impossible : "+e.getMessage(); }
  }

  static Map<String,String> signatures(Context c){
    Map<String,String> m=new HashMap<>();
    m.put("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","Fichier test EICAR");
    try{ for(String l:new String(read(c.openFileInput("db.txt"))).split("\n")){
      String[] p=l.trim().split("\\|",2); if(p.length==2) m.put(p[0].toLowerCase(),p[1]); } }catch(Exception e){}
    return m;
  }
  static String sha256(File f) throws Exception {
    MessageDigest d=MessageDigest.getInstance("SHA-256"); byte[] b=new byte[65536]; int n;
    try(InputStream i=new FileInputStream(f)){ while((n=i.read(b))>0) d.update(b,0,n); }
    StringBuilder s=new StringBuilder(); for(byte x:d.digest()) s.append(String.format("%02x",x&255));
    return s.toString();
  }

  static List<Hit> scanApps(Context c){
    Map<String,String> sig=signatures(c); PackageManager pm=c.getPackageManager(); List<Hit> out=new ArrayList<>();
    SharedPreferences cache=c.getSharedPreferences("cache",0); int v=localVersion(c);
    for(PackageInfo p:pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)){
      ApplicationInfo a=p.applicationInfo;
      if(a==null||(a.flags&ApplicationInfo.FLAG_SYSTEM)!=0||p.packageName.equals(c.getPackageName())) continue;
      String name=pm.getApplicationLabel(a).toString(), key=p.lastUpdateTime+":"+v, found=null;
      if(!key.equals(cache.getString(p.packageName,""))) try{
        found=sig.get(sha256(new File(a.sourceDir)));
        if(found==null) cache.edit().putString(p.packageName,key).apply();
      }catch(Exception e){}
      List<String> risk=new ArrayList<>();
      if(p.requestedPermissions!=null) for(int i=0;i<p.requestedPermissions.length;i++){
        String q=p.requestedPermissions[i];
        boolean granted=(p.requestedPermissionsFlags[i]&PackageInfo.REQUESTED_PERMISSION_GRANTED)!=0;
        if(granted&&(q.endsWith("_SMS")||q.endsWith("RECORD_AUDIO")||q.endsWith("READ_CONTACTS")))
          risk.add(q.substring(q.lastIndexOf('.')+1));
      }
      if(found!=null||risk.size()>=2){ Hit h=new Hit(); h.pkg=p.packageName; h.malware=found!=null;
        h.label=found!=null?"MENACE : "+name+" ("+found+")":"À vérifier : "+name+" "+risk; out.add(h); }
    }
    return out;
  }
  static List<Hit> scanFiles(Context c){
    List<Hit> out=new ArrayList<>();
    walk(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),signatures(c),out,0);
    return out;
  }
  static void walk(File d, Map<String,String> sig, List<Hit> out, int depth){
    File[] l=d.listFiles(); if(l==null||depth>8) return;
    for(File f:l){
      if(f.isDirectory()) walk(f,sig,out,depth+1);
      else if(f.length()<200_000_000) try{ String n=sig.get(sha256(f));
        if(n!=null){ Hit h=new Hit(); h.file=f; h.malware=true; h.label="MENACE : "+f.getName()+" ("+n+")"; out.add(h); }
      }catch(Exception e){}
    }
  }
}
