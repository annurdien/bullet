import android.app.Activity;
import android.content.Intent;
import android.webkit.WebView;
import android.webkit.SslErrorHandler;
import android.net.http.SslError;
import javax.crypto.Cipher;
import java.io.File;
import java.io.FileOutputStream;
import java.util.zip.ZipEntry;

class AndroidFixtures extends Activity {
  void badCipher() throws Exception {
    // ruleid: bullet-android-weak-cipher-or-hash
    Cipher.getInstance("AES/ECB/PKCS5Padding");
    // ruleid: bullet-android-weak-cipher-or-hash
    Cipher.getInstance("AES");
  }

  void goodCipher() throws Exception {
    // ok: bullet-android-weak-cipher-or-hash
    Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    // ok: bullet-android-weak-cipher-or-hash
    Cipher.getInstance("AES/GCM/NoPadding");
  }

  void badSsl(WebView v, SslErrorHandler handler, SslError e) {
    // ruleid: bullet-android-webview-ssl-error-proceed
    handler.proceed();
  }

  void badZipSlip(ZipEntry entry, File dir) throws Exception {
    File f = new File(dir, entry.getName());
    // ruleid: bullet-android-zip-slip-taint
    new FileOutputStream(f);
  }

  void goodZipSlip(ZipEntry entry, File dir) throws Exception {
    File f = new File(dir, entry.getName());
    String p = f.getCanonicalPath();
    if (!p.startsWith(dir.getCanonicalPath())) {
      throw new SecurityException("Zip Slip");
    }
    // ok: bullet-android-zip-slip-taint
    new FileOutputStream(p);
  }
}
