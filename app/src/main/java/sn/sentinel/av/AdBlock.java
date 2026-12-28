package sn.sentinel.av;
import android.app.*; import android.content.*; import android.net.*; import android.os.*; import android.system.OsConstants;
import java.io.*; import java.net.InetSocketAddress; import java.net.Socket; import java.util.*; import java.util.concurrent.*;
import javax.net.ssl.*;

/** VPN local : seules les requêtes DNS passent ici. */
public class AdBlock extends VpnService {
  static final String LIST="https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts";
  private volatile Set<String> blocked=new HashSet<>();
  private ParcelFileDescriptor tun;
  private ExecutorService pool;
  private final ThreadLocal<SSLSocket> link=new ThreadLocal<>();

  static void apply(Context c){
    boolean on=Core.prefs(c).getBoolean("ads",false);
    Intent i=new Intent(c,AdBlock.class);
    if(!on) i.setAction("stop");
    else if(VpnService.prepare(c)!=null) return;
    try{ if(on) c.startForegroundService(i); else c.startService(i); }catch(Exception e){}
  }

  @Override public int onStartCommand(Intent i,int flags,int id){
    if(i!=null && "stop".equals(i.getAction())){ shutdown(); stopSelf(); return START_NOT_STICKY; }
    show("Démarrage du blocage");
    if(tun!=null) return START_STICKY;
    try{
      Builder b=new Builder().setSession("Sentinel AV").setMtu(16000)
        .addAddress("10.111.0.1",32).addDnsServer("10.111.0.2").addRoute("10.111.0.2",32)
        .allowFamily(OsConstants.AF_INET6).setBlocking(true);
      b.addDisallowedApplication(getPackageName());
      if(Build.VERSION.SDK_INT>=29) b.setMetered(false);
      tun=b.establish();
    }catch(Exception e){ tun=null; }
    if(tun==null){ stopSelf(); return START_NOT_STICKY; }
    pool=Executors.newFixedThreadPool(8);
    ParcelFileDescriptor fd=tun; ExecutorService p=pool;
    new Thread(this::load).start();
    new Thread(()->loop(fd,p)).start();
    return START_STICKY;
  }

  private void load(){
    File f=new File(getFilesDir(),"ads.txt");
    boolean old=System.currentTimeMillis()-f.lastModified()>7L*24*3600*1000;
    ConnectivityManager cm=getSystemService(ConnectivityManager.class);
    boolean netOk=!cm.isActiveNetworkMetered()||Core.prefs(this).getBoolean("mobile",false);
    if(!f.exists() || (old && netOk && Core.prefs(this).getBoolean("download",false)))
      try{ byte[] d=Core.get(LIST); try(OutputStream o=new FileOutputStream(f)){ o.write(d); } }catch(Exception e){}
    Set<String> s=new HashSet<>();
    try(BufferedReader r=new BufferedReader(new FileReader(f))){
      String l; while((l=r.readLine())!=null){
        String[] x=l.trim().split("\\s+");
        if(x.length>=2 && x[0].equals("0.0.0.0") && x[1].contains(".") && !x[1].equals("0.0.0.0")) s.add(x[1].toLowerCase(Locale.ROOT));
      }
    }catch(Exception e){}
    blocked=s;
    if(tun!=null) show(s.isEmpty()?"Liste indisponible : désactivez puis réactivez":"Blocage actif : "+s.size()+" domaines");
  }

  private void loop(ParcelFileDescriptor fd,ExecutorService p){
    byte[] buf=new byte[32767];
    try{
      FileInputStream in=new FileInputStream(fd.getFileDescriptor());
      FileOutputStream out=new FileOutputStream(fd.getFileDescriptor());
      int n;
      while((n=in.read(buf))>=0){
        if(n<28 || (buf[0]&0xf0)!=0x40 || buf[9]!=17) continue;
        int h=(buf[0]&15)*4;
        if(n<h+20 || u16(buf,h+2)!=53) continue;
        byte[] packet=Arrays.copyOf(buf,n);
        p.execute(()->answer(packet,h,out));
      }
    }catch(Exception e){}
  }

  private void answer(byte[] packet,int h,FileOutputStream out){
    try{
      byte[] q=Arrays.copyOfRange(packet,h+8,packet.length);
      StringBuilder name=new StringBuilder(); int i=12;
      while(q[i]!=0){ int len=q[i]&255; if(name.length()>0) name.append('.');
        name.append(new String(q,i+1,len,"US-ASCII")); i+=len+1; }
      byte[] r;
      if(isBlocked(name.toString().toLowerCase(Locale.ROOT))){
        r=Arrays.copyOf(q,i+5);
        r[2]=(byte)0x81; r[3]=(byte)0x83;
        for(int k=6;k<12;k++) r[k]=0;
      } else r=ask(q);
      byte[] o=new byte[28+r.length];
      o[0]=0x45; put(o,2,o.length); o[8]=64; o[9]=17;
      System.arraycopy(packet,16,o,12,4); System.arraycopy(packet,12,o,16,4);
      int sum=0; for(int k=0;k<20;k+=2) sum+=u16(o,k);
      while(sum>0xffff) sum=(sum&0xffff)+(sum>>16);
      put(o,10,~sum);
      put(o,20,53); put(o,22,u16(packet,h)); put(o,24,8+r.length);
      System.arraycopy(r,0,o,28,r.length);
      synchronized(out){ out.write(o); }
    }catch(Exception e){}
  }

  private boolean isBlocked(String d){
    while(d.contains(".")){ if(blocked.contains(d)) return true; d=d.substring(d.indexOf('.')+1); }
    return false;
  }

  /** DNS chiffré (DNS-over-TLS) vers Quad9, avec connexion réutilisée. */
  private byte[] ask(byte[] q) throws IOException {
    for(int attempt=0;;attempt++){
      try{
        SSLSocket s=link.get();
        if(s==null){
          Socket raw=new Socket(); raw.connect(new InetSocketAddress("9.9.9.9",853),4000);
          s=(SSLSocket)((SSLSocketFactory)SSLSocketFactory.getDefault()).createSocket(raw,"dns.quad9.net",853,true);
          SSLParameters sp=s.getSSLParameters(); sp.setEndpointIdentificationAlgorithm("HTTPS"); s.setSSLParameters(sp);
          s.setSoTimeout(4000); s.startHandshake(); link.set(s);
        }
        byte[] msg=new byte[q.length+2]; put(msg,0,q.length); System.arraycopy(q,0,msg,2,q.length);
        s.getOutputStream().write(msg); s.getOutputStream().flush();
        DataInputStream in=new DataInputStream(s.getInputStream());
        byte[] r=new byte[in.readUnsignedShort()]; in.readFully(r); return r;
      }catch(IOException e){
        try{ if(link.get()!=null) link.get().close(); }catch(IOException x){}
        link.remove();
        if(attempt>0) throw e;
      }
    }
  }

  static int u16(byte[] b,int i){ return ((b[i]&255)<<8)|(b[i+1]&255); }
  static void put(byte[] b,int i,int v){ b[i]=(byte)(v>>8); b[i+1]=(byte)v; }

  private void show(String t){
    getSystemService(NotificationManager.class).createNotificationChannel(
      new NotificationChannel("ads","Publicités",NotificationManager.IMPORTANCE_LOW));
    startForeground(2,new Notification.Builder(this,"ads").setSmallIcon(android.R.drawable.ic_lock_lock)
      .setContentTitle("Sentinel AV").setContentText(t).build());
  }
  private void shutdown(){
    try{ if(tun!=null) tun.close(); }catch(IOException e){}
    tun=null; if(pool!=null) pool.shutdownNow(); stopForeground(true);
  }
  @Override public void onRevoke(){ Core.prefs(this).edit().putBoolean("ads",false).apply(); shutdown(); stopSelf(); }
  @Override public void onDestroy(){ shutdown(); super.onDestroy(); }
}
