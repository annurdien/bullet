# Android Remediation Recipes

Use these verified 2025-2026 Kotlin and XML fixes when resolving confirmed Android findings in `bullet-resolve`. Confirm Tier 2 changes (storage migrations, biometric cryptography, exported components, and log removal) with the developer before editing files, and run `python3 scripts/verify_fix.py` after every patch.

## 1. Replace Deprecated `EncryptedSharedPreferences` with Jetpack DataStore + Google Tink (Tier 2)

`androidx.security:security-crypto` (`EncryptedSharedPreferences`, `EncryptedFile`, `MasterKey`) is deprecated. Migrate sensitive key-value or typed preferences to **Jetpack DataStore + Google Tink**. Note that `androidx.datastore:datastore-tink` is currently pre-release; teams requiring strictly stable artifacts can pair stable `androidx.datastore:datastore` with `com.google.crypto.tink:tink-android` and a custom `Serializer`.

Add dependencies in `gradle/libs.versions.toml` or `build.gradle.kts`:

```kotlin
dependencies {
    implementation("androidx.datastore:datastore:1.3.0")
    implementation("androidx.datastore:datastore-tink:1.3.0-alpha01") // verify latest stable/alpha
    implementation("com.google.crypto.tink:tink-android:1.15.0")
}
```

Initialize an Android Keystore-backed `Aead` primitive via Tink (`KeyTemplates.get("AES256_GCM")`) and wrap your `Serializer<T>` with a singleton `DataStore` and `ReplaceFileCorruptionHandler`:

```kotlin
import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.core.DataStoreFactory
import androidx.datastore.core.Serializer
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.tink.AeadSerializer
import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.integration.android.AndroidKeysetManager
import java.io.InputStream
import java.io.OutputStream

object SessionAeadProvider {
    private const val KEYSET_NAME = "bullet_session_keyset"
    private const val PREF_FILE = "bullet_tink_keyset_prefs"
    private const val MASTER_KEY_URI = "android-keystore://bullet_session_master_key"

    fun create(context: Context): Aead {
        AeadConfig.register()
        val handle = AndroidKeysetManager.Builder()
            .withSharedPref(context.applicationContext, KEYSET_NAME, PREF_FILE)
            .withKeyTemplate(KeyTemplates.get("AES256_GCM"))
            .withMasterKeyUri(MASTER_KEY_URI)
            .build()
            .keysetHandle
        return handle.getPrimitive(RegistryConfiguration.get(), Aead::class.java)
    }
}

class SessionSerializer : Serializer<ByteArray> {
    override val defaultValue: ByteArray = ByteArray(0)
    override suspend fun readFrom(input: InputStream): ByteArray = input.readBytes()
    override suspend fun writeTo(t: ByteArray, output: OutputStream) {
        output.write(t)
    }
}

// Keep exactly one DataStore instance per file path to prevent IllegalStateException.
object SessionStoreHolder {
    @Volatile private var instance: DataStore<ByteArray>? = null

    fun get(context: Context, serializer: Serializer<ByteArray>): DataStore<ByteArray> =
        instance ?: synchronized(this) {
            instance ?: DataStoreFactory.create(
                serializer = AeadSerializer(
                    aead = SessionAeadProvider.create(context),
                    delegate = serializer,
                    associatedData = "session_store_v1".toByteArray(Charsets.UTF_8),
                ),
                corruptionHandler = ReplaceFileCorruptionHandler { ByteArray(0) },
                produceFile = { context.applicationContext.filesDir.resolve("datastore/session.pb.enc") },
            ).also { instance = it }
        }
}
```

Migration notes to present before editing:

- Do not delete legacy `EncryptedSharedPreferences` until a one-time read-copy-verify migration succeeds on real upgrade installs.
- Always configure `ReplaceFileCorruptionHandler` so a corrupt keyset or `AEADBadTagException` triggers a clean re-auth instead of a permanent launch crash loop.
- Exclude both `bullet_tink_keyset_prefs.xml` and `datastore/` from cloud backup and device transfer (`data_extraction_rules.xml`), and add `tools:replace="android:allowBackup,android:dataExtractionRules"` if a dependency manifest overrides them.

## 2. Backups and Device Transfer Rules (Tier 1)

Create `app/src/main/res/xml/data_extraction_rules.xml` (Android 12+, API 31+):

```xml
<?xml version="1.0" encoding="utf-8"?>
<data-extraction-rules>
    <cloud-backup>
        <exclude domain="sharedpref" path="."/>
        <exclude domain="database" path="."/>
        <exclude domain="file" path="datastore"/>
        <exclude domain="file" path="."/>
    </cloud-backup>
    <device-transfer>
        <exclude domain="sharedpref" path="."/>
        <exclude domain="database" path="."/>
        <exclude domain="file" path="datastore"/>
        <exclude domain="file" path="."/>
    </device-transfer>
</data-extraction-rules>
```

Wire it in `app/src/main/AndroidManifest.xml` (on API 30 and below, `android:allowBackup="false"` disables backups; if you instead keep backups enabled for non-sensitive files, point `android:fullBackupContent` to an `@xml/backup_rules` resource that excludes sensitive domains, because `fullBackupContent` only accepts `"true"` or an `@xml/...` reference):

```xml
<application
    android:allowBackup="false"
    android:dataExtractionRules="@xml/data_extraction_rules"
    android:networkSecurityConfig="@xml/network_security_config"
    android:usesCleartextTraffic="false">
```

If non-sensitive user preferences must restore across devices, replace the wildcard `<exclude path="."/>` with explicit `<include>` entries for those non-sensitive files only.

## 3. Network Security Config (Tier 1)

Create `app/src/main/res/xml/network_security_config.xml`:

```xml
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
    <debug-overrides>
        <trust-anchors>
            <certificates src="user" />
        </trust-anchors>
    </debug-overrides>
</network-security-config>
```

Remove `<certificates src="user" />` from `<base-config>` and production `<domain-config>` entries. `<debug-overrides>` applies only when `android:debuggable="true"` (never in release builds). If pinning is required, follow `escalation-playbooks.md` to configure backup pins and expiration monitoring.

## 4. `PendingIntent` Mutability (Tier 1)

Always pass `PendingIntent.FLAG_IMMUTABLE` unless the receiving platform API explicitly requires a mutable intent (such as inline notification replies or bubbles):

```kotlin
import android.app.PendingIntent
import android.content.Context
import android.content.Intent

val intent = Intent(context, TargetActivity::class.java).apply {
    setPackage(context.packageName)
}
val pendingIntent = PendingIntent.getActivity(
    context,
    requestCode,
    intent,
    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
)
```

When `FLAG_MUTABLE` is strictly required (API 31+), use an **explicit** `Intent` (`Intent(context, SpecificReceiver::class.java)`) so an external app cannot hijack the target component.

## 5. WebView Hardening (Tier 1 / Tier 2)

Apply safe defaults on every `WebView`:

```kotlin
import android.annotation.SuppressLint
import android.net.http.SslError
import android.webkit.SslErrorHandler
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient

@SuppressLint("SetJavaScriptEnabled")
fun hardenWebView(webView: WebView, allowedHosts: Set<String>, isDebug: Boolean) {
    WebView.setWebContentsDebuggingEnabled(isDebug)
    webView.settings.apply {
        allowFileAccess = false
        allowContentAccess = false
        allowFileAccessFromFileURLs = false
        allowUniversalAccessFromFileURLs = false
        javaScriptCanOpenWindowsAutomatically = false
        // Enable javaScriptEnabled only for trusted origins that require it.
        javaScriptEnabled = false
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
            safeBrowsingEnabled = true
        }
    }
    webView.webViewClient = object : WebViewClient() {
        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            val uri = request.url
            val isHttps = uri.scheme.equals("https", ignoreCase = true)
            val isAllowedHost = uri.host?.lowercase() in allowedHosts
            return !(isHttps && isAllowedHost)
        }

        override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
            handler.cancel()
        }
    }
}
```

If JavaScript and `@JavascriptInterface` are mandatory for a trusted first-party origin, prefer `WebViewCompat.addWebMessageListener` with an explicit `allowedOriginRules` set over legacy `@JavascriptInterface`.

## 6. `BiometricPrompt` Bound to `CryptoObject` (Tier 2)

Bind biometric authentication to a hardware-backed `AndroidKeyStore` cipher so bypassing the UI callback alone cannot yield the secret or signing key:

```kotlin
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

private const val KEY_ALIAS = "bullet_biometric_key"

fun getOrCreateBiometricKey(): SecretKey {
    val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

    val spec = KeyGenParameterSpec.Builder(
        KEY_ALIAS,
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
    )
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setUserAuthenticationRequired(true)
        .setInvalidatedByBiometricEnrollment(true)
        .build()

    return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
        init(spec)
        generateKey()
    }
}

fun authenticateWithCrypto(
    activity: FragmentActivity,
    onUnlocked: (Cipher) -> Unit,
    onError: (CharSequence) -> Unit,
) {
    val cipher = try {
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, getOrCreateBiometricKey())
        }
    } catch (_: android.security.keystore.KeyPermanentlyInvalidatedException) {
        // Delete the invalidated key and force password/SSO re-authentication before regenerating.
        return onError("Biometric enrollment changed. Please sign in again.")
    }
    val promptInfo = BiometricPrompt.PromptInfo.Builder()
        .setTitle("Verify identity")
        .setSubtitle("Unlock protected session credentials")
        .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        .setNegativeButtonText("Cancel")
        .build()

    val prompt = BiometricPrompt(
        activity,
        ContextCompat.getMainExecutor(activity),
        object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val unlockedCipher = result.cryptoObject?.cipher ?: return onError("Missing crypto object")
                onUnlocked(unlockedCipher)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                onError(errString)
            }
        },
    )
    prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
}
```

Handle `KeyPermanentlyInvalidatedException` gracefully (for example, prompting re-authentication with password/SSO and regenerating the key) when a user enrolls a new biometric.

## 7. Release Logging, `FLAG_SECURE`, and Verification

Strip verbose logs in release builds with R8 (`proguard-rules.pro`) and apply `FLAG_SECURE` on sensitive activities:

```kotlin
window.setFlags(
    android.view.WindowManager.LayoutParams.FLAG_SECURE,
    android.view.WindowManager.LayoutParams.FLAG_SECURE,
)
```

Verify every applied patch with Bullet's closed-loop verifier:

```bash
python3 scripts/verify_fix.py verify \
  --findings /path/to/target/.bullet/bullet-findings.json \
  --finding-id BLT-0001 \
  --project /path/to/target \
  --files app/src/main/AndroidManifest.xml app/src/main/res/xml/data_extraction_rules.xml \
  --snapshot-dir /path/to/target/.bullet/snapshots/BLT-0001
```

## 8. Intent Hijacking, StrandHogg, App Links, FileProvider, Zip Slip, and CVEs

- **Intent redirection / hijacking (`bullet-android-intent-redirection-taint`, `bullet-android-implicit-intent-sensitive`):** Do not forward an incoming `Parcelable` `Intent` directly into `startActivity`, `startService`, or `sendBroadcast`. Check `getCallingPackage()` or verify the target component class against an explicit allowlist before launching. For internal calls, set `setPackage(context.packageName)` or use an explicit `ComponentName`.
- **Dynamic broadcast receivers (`bullet-android-dynamic-receiver-missing-export-flag`):** On Android 13+, pass `Context.RECEIVER_NOT_EXPORTED` when registering internal receivers so other apps cannot inject broadcasts.
- **Task hijacking / StrandHogg (`android_manifest_strandhogg_task_hijacking`):** Set `android:taskAffinity=""` on sensitive activities and on `singleTask`/`singleInstance` activities, and remove `android:allowTaskReparenting="true"`.
- **Deep links (`android_manifest_unverified_deeplink`, `bullet-android-deeplink-to-webview-taint`):** Switch sensitive links to HTTPS Android App Links with `android:autoVerify="true"` and host `/.well-known/assetlinks.json`. Always check scheme (`https`) and host before calling `WebView.loadUrl()`.
- **FileProvider paths (`android_fileprovider_broad_path`):** Replace `<root-path>` and `path="."` in `res/xml/file_paths.xml` with a narrow subfolder such as `<cache-path name="shared" path="shared/" />`.
- **Zip Slip (`bullet-android-zip-slip-taint`):** Compare `targetFile.canonicalPath` against `destDir.canonicalPath + File.separator` before writing each extracted ZIP entry.
- **WebView SSL errors (`bullet-android-webview-ssl-error-proceed`):** Call `handler.cancel()` in `onReceivedSslError` for production builds.
- **CVEs in libraries and native `.so` files (`cve:*`):** Upgrade Maven/Gradle packages flagged by Grype, Trivy, or OSV-Scanner, and rebuild bundled native SDKs when `cve-bin-tool` flags vulnerable `.so` libraries (for example, `openssl` or `libwebp`).
