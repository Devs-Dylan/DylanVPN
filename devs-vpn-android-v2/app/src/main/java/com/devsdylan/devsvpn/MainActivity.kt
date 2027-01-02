package com.devsdylan.devsvpn

import android.Manifest
import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.View
import android.webkit.JavascriptInterface
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Proxy
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    companion object {
        private const val OTA_MANIFEST_URL = "https://vpn.devs-dylan.site:8443/ota/manifest.json"
        private const val OTA_PREFS = "devs_vpn_ota"
        private val UI_ASSETS = listOf("index.html", "geny.css", "dragon-bg.jpg", "dragon-logo.png", "dragon-orb.png")
    }

    private lateinit var web: WebView
    private val io = Executors.newCachedThreadPool()
    private val hwid by lazy { DevsCrypto.getHwid(this) }
    private val uiDir by lazy { File(filesDir, "ui") }
    private var pendingCid: Long = -1L

    private val vpnPermLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == RESULT_OK && pendingCid > 0L) {
            launchVpn(pendingCid)
        } else {
            emit("log", JSONObject().put("msg", "Permission VPN refusée").put("level", "warn"))
            emitState()
        }
    }

    private val notifPermLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}

    private val filePickerLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@registerForActivityResult
        io.execute {
            try {
                val raw = contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
                val trimmed = raw.trim()
                if (trimmed.isEmpty()) throw IllegalArgumentException("Fichier vide")
                if (trimmed.contains("devsvpn://")) {
                    importUri(trimmed)
                } else {
                    val codeMatch = Regex("BLK-[A-Z0-9-]+", RegexOption.IGNORE_CASE).find(trimmed)?.value
                    if (codeMatch != null) {
                        redeemCode(codeMatch.uppercase())
                    } else {
                        throw IllegalArgumentException("Aucun lien devsvpn:// ou code BLK-... trouvé dans le fichier")
                    }
                }
            } catch (e: Exception) {
                emit("log", JSONObject().put("msg", "Erreur fichier : ${e.message}").put("level", "err"))
                emit("importResult", JSONObject().put("ok", false).put("error", e.message ?: "Erreur fichier"))
            }
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ConfigStore.ensureStarterConfig(this, hwid)
        ensureLocalUiAssets()

        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        val startUrl = resolveUiStartUrl()
        web = WebView(this).apply {
            setLayerType(View.LAYER_TYPE_HARDWARE, null)
            setBackgroundColor(0xFF0A0A0F.toInt())
            settings.apply {
                javaScriptEnabled = true
                domStorageEnabled = true
                cacheMode = WebSettings.LOAD_NO_CACHE
                allowFileAccess = true
            }
            webViewClient = object : WebViewClient() {
                override fun onPageFinished(view: WebView?, url: String?) {
                    emitState()
                    handleDeepLink(intent)
                }
            }
            addJavascriptInterface(Bridge(), "AndroidVpn")
            loadUrl(startUrl)
        }
        setContentView(web)

        DevsVpnService.onLog = { msg, level ->
            emit("log", JSONObject().put("msg", msg).put("level", level))
        }
        DevsVpnService.onState = { emitState() }
        DevsVpnService.onStats = { rx, tx, down, up ->
            emit("stats", JSONObject().apply {
                put("rx", rx); put("tx", tx); put("down", down); put("up", up)
                put("connectedAt", DevsVpnService.connectedAt)
            })
        }
        DevsVpnService.onDisconnectReason = { reason ->
            runOnUiThread {
                emit("toast", JSONObject().put("msg", reason))
                emit("log", JSONObject().put("msg", reason).put("level", "err"))
                android.widget.Toast.makeText(this, reason, android.widget.Toast.LENGTH_LONG).show()
            }
        }
        DevsVpnService.onQuotaSync = { cid, q ->
            io.execute {
                try {
                    val st = ConfigStore.load(this)
                    val arr = st.optJSONArray("configs") ?: return@execute
                    var changed = false
                    for (i in 0 until arr.length()) {
                        val c = arr.optJSONObject(i) ?: continue
                        if (c.optLong("cid", 0L) != cid) continue
                        val unlimited = q.optBoolean("unlimited", false)
                        val realTotal = q.optLong("real_total_bytes", q.optLong("total_bytes", 0L))
                        val realUsed = q.optLong("real_used_bytes", q.optLong("used_bytes", 0L))
                        val newGb = if (unlimited) 0.0 else (realTotal.toDouble() / 1073741824.0)
                        if (c.optLong("used", -1L) != realUsed || kotlin.math.abs(c.optDouble("gb", -1.0) - newGb) > 0.0001) {
                            c.put("used", realUsed)
                            if (unlimited || realTotal > 0L) c.put("gb", newGb)
                            changed = true
                        }
                        break
                    }
                    if (changed) {
                        ConfigStore.save(this, st)
                        emitState()
                    }
                } catch (_: Exception) {}
            }
        }
        DevsVpnService.onUsageTick = { cid, total ->
            io.execute {
                val exhausted = ConfigStore.persistLocalUsed(this, cid, total)
                if (exhausted) {
                    stopService(Intent(this, DevsVpnService::class.java).apply { action = DevsVpnService.ACTION_DISCONNECT })
                    emit("log", JSONObject().put("msg", "Quota bienvenue épuisé").put("level", "warn"))
                    emitState()
                }
            }
        }

        // Silent background delta OTA check
        io.execute { checkAndApplyOta(manual = false) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleDeepLink(intent)
    }

    override fun onDestroy() {
        DevsVpnService.onLog = null
        DevsVpnService.onState = null
        DevsVpnService.onStats = null
        DevsVpnService.onUsageTick = null
        DevsVpnService.onQuotaSync = null
        DevsVpnService.onDisconnectReason = null
        io.shutdownNow()
        super.onDestroy()
    }

    private fun appVersionCode(): Long = try {
        val pi = packageManager.getPackageInfo(packageName, 0)
        if (Build.VERSION.SDK_INT >= 28) pi.longVersionCode else @Suppress("DEPRECATION") pi.versionCode.toLong()
    } catch (_: Exception) { 11L }

    private fun ensureLocalUiAssets() {
        try {
            if (!uiDir.exists()) uiDir.mkdirs()
            val sp = getSharedPreferences(OTA_PREFS, MODE_PRIVATE)
            val savedVc = sp.getLong("bundled_vc", -1L)
            val curVc = appVersionCode()
            val needSeed = savedVc != curVc || !File(uiDir, "index.html").exists()
            if (needSeed) {
                for (name in UI_ASSETS) {
                    val dst = File(uiDir, name)
                    try {
                        assets.open(name).use { inp -> dst.outputStream().use { out -> inp.copyTo(out) } }
                    } catch (_: Exception) {}
                }
                sp.edit().putLong("bundled_vc", curVc).putString("ui_version", versionName()).apply()
            }
        } catch (_: Exception) {}
    }

    private fun resolveUiStartUrl(): String {
        val localIndex = File(uiDir, "index.html")
        return if (localIndex.exists() && localIndex.length() > 500) {
            "file://${localIndex.absolutePath}"
        } else {
            "file:///android_asset/index.html"
        }
    }

    private fun sha256Hex(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { inp ->
            val buf = ByteArray(8192)
            while (true) {
                val n = inp.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    private fun downloadToFile(urlStr: String, dst: File) {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            connectTimeout = 8000
            readTimeout = 15000
            setRequestProperty("Cache-Control", "no-cache")
        }
        if (conn.responseCode !in 200..299) {
            val code = conn.responseCode
            conn.disconnect()
            throw IllegalStateException("HTTP $code")
        }
        conn.inputStream.use { inp -> dst.outputStream().use { out -> inp.copyTo(out) } }
        conn.disconnect()
    }

    private fun checkAndApplyOta(manual: Boolean) {
        try {
            val conn = (URL("$OTA_MANIFEST_URL?t=${System.currentTimeMillis()}").openConnection() as HttpURLConnection).apply {
                connectTimeout = 7000
                readTimeout = 10000
                setRequestProperty("Cache-Control", "no-cache")
            }
            if (conn.responseCode !in 200..299) {
                conn.disconnect()
                if (manual) emit("otaResult", JSONObject().put("ok", false).put("msg", "Serveur OTA indisponible"))
                return
            }
            val manifestTxt = conn.inputStream.bufferedReader(Charsets.UTF_8).readText()
            conn.disconnect()
            val manifest = JSONObject(manifestTxt)
            val remoteVer = manifest.optString("version", "").trim()
            val filesObj = manifest.optJSONObject("files") ?: JSONObject()
            var updated = 0

            val keys = filesObj.keys()
            while (keys.hasNext()) {
                val name = keys.next()
                if (name.contains("/") || name.contains("..")) continue
                val meta = filesObj.optJSONObject(name) ?: continue
                val expectedSha = meta.optString("sha256", "").trim().lowercase()
                val fileUrl = meta.optString("url", "").trim()
                if (expectedSha.length != 64 || !fileUrl.startsWith("https://")) continue

                val target = File(uiDir, name)
                val localSha = if (target.exists()) try { sha256Hex(target) } catch (_: Exception) { "" } else ""
                if (localSha == expectedSha) continue

                val tmp = File(uiDir, "$name.tmp")
                downloadToFile(fileUrl, tmp)
                val dlSha = sha256Hex(tmp)
                if (dlSha != expectedSha) {
                    tmp.delete()
                    throw IllegalStateException("SHA-256 invalide pour $name")
                }
                if (target.exists()) target.delete()
                if (!tmp.renameTo(target)) {
                    tmp.copyTo(target, overwrite = true)
                    tmp.delete()
                }
                updated++
            }

            if (remoteVer.isNotEmpty()) {
                getSharedPreferences(OTA_PREFS, MODE_PRIVATE).edit().putString("ui_version", remoteVer).apply()
            }
            if (updated > 0) {
                emit("log", JSONObject().put("msg", "Mise à jour UI OTA appliquée ($updated fichier(s) · v$remoteVer)").put("level", "ok"))
                emit("otaResult", JSONObject().put("ok", true).put("updated", updated).put("version", remoteVer).put("msg", "$updated fichier(s) mis à jour (v$remoteVer)"))
            } else if (manual) {
                emit("otaResult", JSONObject().put("ok", true).put("updated", 0).put("version", remoteVer).put("msg", "Interface déjà à jour (v${remoteVer.ifEmpty { uiVersion() }})"))
            }
        } catch (e: Exception) {
            if (manual) emit("otaResult", JSONObject().put("ok", false).put("msg", "Erreur OTA : ${e.message}"))
        }
    }

    private fun uiVersion(): String =
        getSharedPreferences(OTA_PREFS, MODE_PRIVATE).getString("ui_version", null) ?: versionName()

    private fun handleDeepLink(intent: Intent?) {
        val data = intent?.dataString ?: return
        if (data.startsWith("devsvpn://")) {
            io.execute { importUri(data) }
        }
    }

    private fun emit(event: String, data: JSONObject) {
        val js = "window.__onAppEvent && window.__onAppEvent(${JSONObject.quote(event)}, $data);"
        runOnUiThread { web.evaluateJavascript(js, null) }
    }

    private fun versionName(): String = try {
        packageManager.getPackageInfo(packageName, 0).versionName ?: "2.0.0"
    } catch (_: Exception) { "2.0.0" }

    private fun detectLanIp(): String {
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return ""
            val fallback = mutableListOf<String>()
            while (ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement()
                if (!nif.isUp || nif.isLoopback) continue
                val n = nif.name.lowercase()
                if (n.contains("tun") || n.contains("rmnet") || n.contains("dummy")) continue
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val a = addrs.nextElement()
                    if (a is Inet4Address && !a.isLoopbackAddress) {
                        val ip = a.hostAddress ?: continue
                        if (ip.startsWith("198.18.")) continue
                        if (ip.startsWith("192.168.43.") || n.contains("ap") || n.contains("swlan")) return ip
                        if (ip.startsWith("192.168.") || ip.startsWith("10.")) fallback.add(ip)
                    }
                }
            }
            return fallback.firstOrNull() ?: ""
        } catch (_: Exception) { return "" }
    }

    private fun stateJson(): JSONObject {
        val store = ConfigStore.load(this)
        val sp = getSharedPreferences(DevsVpnService.PREFS_NAME, MODE_PRIVATE)
        val goCoreReady = File(applicationInfo.nativeLibraryDir, "libdevsvpn-core.so").exists()
        return JSONObject().apply {
            put("hwid", hwid)
            put("version", versionName())
            put("uiVersion", uiVersion())
            put("connected", DevsVpnService.isRunning)
            put("connecting", DevsVpnService.isConnecting)
            put("activeCid", if (DevsVpnService.activeCid > 0) DevsVpnService.activeCid else store.optLong("activeCid", -1L))
            put("activeName", DevsVpnService.activeName)
            put("activeEngine", DevsVpnService.activeEngine)
            put("socksPort", DevsVpnService.activeSocksPort)
            put("lanIp", detectLanIp())
            put("goCoreReady", goCoreReady)
            put("connectedAt", DevsVpnService.connectedAt)
            put("engineMode", sp.getString(DevsVpnService.KEY_ENGINE_MODE, "auto") ?: "auto")
            put("autoReconnect", sp.getBoolean(DevsVpnService.KEY_AUTO_RECONNECT, true))
            put("shareEnabled", sp.getBoolean(DevsVpnService.KEY_SHARE_ENABLED, false))
            put("sharePort", sp.getInt(DevsVpnService.KEY_SHARE_PORT, 10808))
            put("speedUnit", sp.getString(DevsVpnService.KEY_SPEED_UNIT, "auto") ?: "auto")
            put("configs", store.optJSONArray("configs") ?: JSONArray())
            put("socials", store.optJSONObject("socials") ?: JSONObject())
        }
    }

    private fun emitState() {
        emit("state", stateJson())
    }

    private fun launchVpn(cid: Long) {
        val i = Intent(this, DevsVpnService::class.java).apply {
            action = DevsVpnService.ACTION_CONNECT
            putExtra(DevsVpnService.EXTRA_CID, cid)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(i) else startService(i)
    }

    private fun openPanelConn(path: String, useSocks: Boolean): HttpURLConnection {
        val url = URL("${DevsCrypto.PANEL_URL}$path")
        return if (useSocks && DevsVpnService.isRunning) {
            url.openConnection(java.net.Proxy(java.net.Proxy.Type.SOCKS, java.net.InetSocketAddress("127.0.0.1", DevsVpnService.activeSocksPort))) as HttpURLConnection
        } else {
            url.openConnection() as HttpURLConnection
        }
    }

    private fun apiGet(path: String): JSONObject {
        val routes = if (DevsVpnService.isRunning) listOf(true, false) else listOf(false)
        var lastErr: Exception? = null
        for (useSocks in routes) {
            var conn: HttpURLConnection? = null
            try {
                conn = openPanelConn(path, useSocks).apply {
                    requestMethod = "GET"
                    connectTimeout = 8000
                    readTimeout = 12000
                }
                val stream = if (conn.responseCode in 200..299) conn.inputStream else (conn.errorStream ?: conn.inputStream)
                val txt = stream.bufferedReader(Charsets.UTF_8).readText()
                return JSONObject(txt)
            } catch (e: Exception) {
                lastErr = e
            } finally {
                try { conn?.disconnect() } catch (_: Exception) {}
            }
        }
        throw lastErr ?: IllegalStateException("Connexion API impossible")
    }

    private fun apiPost(path: String, body: JSONObject): JSONObject {
        val routes = if (DevsVpnService.isRunning) listOf(true, false) else listOf(false)
        var lastErr: Exception? = null
        for (useSocks in routes) {
            var conn: HttpURLConnection? = null
            try {
                conn = openPanelConn(path, useSocks).apply {
                    requestMethod = "POST"
                    connectTimeout = 8000
                    readTimeout = 12000
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json")
                }
                OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(body.toString()) }
                val stream = if (conn.responseCode in 200..299) conn.inputStream else (conn.errorStream ?: conn.inputStream)
                val txt = stream.bufferedReader(Charsets.UTF_8).readText()
                return JSONObject(txt)
            } catch (e: Exception) {
                lastErr = e
            } finally {
                try { conn?.disconnect() } catch (_: Exception) {}
            }
        }
        throw lastErr ?: IllegalStateException("Connexion API impossible")
    }

    private fun importUri(raw: String) {
        try {
            val clean = Regex("devsvpn://[A-Za-z0-9_=-]+").find(raw)?.value ?: raw.trim()
            val (cfg, blob) = DevsCrypto.decryptV2(clean, hwid)
            val entry = ConfigStore.upsertConfig(this, blob, hwid)
            val store = ConfigStore.load(this).apply { put("activeCid", entry.getLong("cid")) }
            ConfigStore.save(this, store)
            emit("log", JSONObject().put("msg", "Config importée : ${cfg.optString("name")}").put("level", "ok"))
            emit("importResult", JSONObject().put("ok", true).put("name", cfg.optString("name")))
            emitState()
        } catch (e: Exception) {
            emit("log", JSONObject().put("msg", "Import échoué : ${e.message}").put("level", "err"))
            emit("importResult", JSONObject().put("ok", false).put("error", e.message ?: "Lien invalide"))
        }
    }

    private fun redeemCode(code: String) {
        try {
            val res = apiPost("/api/redeem", JSONObject().apply {
                put("hwid", hwid)
                put("code", code.trim().uppercase())
                put("platform", "android")
            })
            if (!res.optBoolean("ok", false)) {
                val err = res.optString("error", "Code invalide")
                emit("log", JSONObject().put("msg", "Code invalide : $err").put("level", "err"))
                emit("importResult", JSONObject().put("ok", false).put("error", err))
                return
            }
            val blob = res.optString("blob", "")
            if (blob.isNotEmpty()) {
                val entry = ConfigStore.upsertConfig(this, blob, hwid, res)
                val store = ConfigStore.load(this).apply { put("activeCid", entry.getLong("cid")) }
                ConfigStore.save(this, store)
                emit("log", JSONObject().put("msg", "Config activée : ${entry.optString("name")}").put("level", "ok"))
                emit("importResult", JSONObject().put("ok", true).put("name", entry.optString("name")))
            } else {
                emit("log", JSONObject().put("msg", "Recharge appliquée ✓").put("level", "ok"))
                emit("importResult", JSONObject().put("ok", true).put("name", "Recharge appliquée"))
            }
            emitState()
        } catch (e: Exception) {
            emit("log", JSONObject().put("msg", "Erreur import : ${e.message}").put("level", "err"))
            emit("importResult", JSONObject().put("ok", false).put("error", e.message ?: "Erreur réseau"))
        }
    }

    inner class Bridge {
        @JavascriptInterface fun getState(): String = stateJson().toString()

        @JavascriptInterface
        fun connect(cid: Long) {
            runOnUiThread {
                val store = ConfigStore.load(this@MainActivity).apply { put("activeCid", cid) }
                ConfigStore.save(this@MainActivity, store)
                pendingCid = cid
                val prep = VpnService.prepare(this@MainActivity)
                if (prep != null) vpnPermLauncher.launch(prep) else launchVpn(cid)
            }
        }

        @JavascriptInterface
        fun disconnect() {
            startService(Intent(this@MainActivity, DevsVpnService::class.java).apply {
                action = DevsVpnService.ACTION_DISCONNECT
            })
        }

        @JavascriptInterface
        fun selectConfig(cid: Long) {
            val store = ConfigStore.load(this@MainActivity).apply { put("activeCid", cid) }
            ConfigStore.save(this@MainActivity, store)
            emitState()
        }

        @JavascriptInterface
        fun deleteConfig(cid: Long) {
            ConfigStore.removeConfig(this@MainActivity, cid)
            emit("log", JSONObject().put("msg", "Configuration supprimée").put("level", "info"))
            emitState()
        }

        @JavascriptInterface
        fun syncNow() {
            io.execute {
                emit("log", JSONObject().put("msg", "Synchronisation avec le serveur…").put("level", "info"))
                try {
                    val data = apiPost("/api/hello", JSONObject().apply {
                        put("hwid", hwid)
                        put("platform", "android")
                        put("version", versionName())
                    })
                    if (!data.optBoolean("ok", false)) {
                        emit("log", JSONObject().put("msg", "Sync refusée : ${data.optString("error")}").put("level", "err"))
                        return@execute
                    }
                    val assigned = data.optJSONArray("assigned_configs") ?: JSONArray()
                    data.optJSONObject("socials")?.let { soc ->
                        val st = ConfigStore.load(this@MainActivity).apply { put("socials", soc) }
                        ConfigStore.save(this@MainActivity, st)
                    }
                    var count = 0
                    val ackedCids = JSONArray()
                    val validCids = HashSet<Long>()
                    val prevCids = HashSet<Long>()
                    run {
                        val existing = ConfigStore.load(this@MainActivity).optJSONArray("configs") ?: JSONArray()
                        for (i in 0 until existing.length()) {
                            val ec = existing.optJSONObject(i) ?: continue
                            val ecid = ec.optLong("cid", 0L)
                            if (ecid > 0L) prevCids.add(ecid)
                        }
                    }
                    val newItems = ArrayList<Pair<String, String>>() // (name, carrier)
                    for (i in 0 until assigned.length()) {
                        val item = assigned.optJSONObject(i) ?: continue
                        val blob = item.optString("blob", "")
                        if (blob.isNotEmpty()) {
                            val saved = ConfigStore.upsertConfig(this@MainActivity, blob, hwid, item)
                            val savedCid = saved.optLong("cid", 0L)
                            if (savedCid > 0L) {
                                ackedCids.put(savedCid)
                                validCids.add(savedCid)
                                if (!prevCids.contains(savedCid)) {
                                    val nm = saved.optString("name", saved.optString("plan", "Config #$savedCid"))
                                    val car = saved.optString("carrier", item.optString("carrier", "")).lowercase()
                                    newItems.add(Pair(nm, car))
                                }
                            }
                            count++
                        }
                    }
                    if (newItems.isNotEmpty()) {
                        val orangeCnt = newItems.count { it.second.contains("orange") }
                        val mtnCnt = newItems.count { it.second.contains("mtn") }
                        val otherCnt = newItems.size - orangeCnt - mtnCnt
                        val title = if (newItems.size == 1) "🎉 Nouvelle config reçue !" else "🎉 ${newItems.size} nouvelles configs reçues !"
                        val sb = StringBuilder()
                        if (orangeCnt > 0) sb.append("🟠 $orangeCnt config(s) Orange\n")
                        if (mtnCnt > 0) sb.append("🟡 $mtnCnt config(s) MTN\n")
                        if (otherCnt > 0) sb.append("🔵 $otherCnt autre(s) config(s)\n")
                        sb.append("\n")
                        newItems.take(6).forEach { (nm, car) ->
                            val tag = when {
                                car.contains("orange") -> "Orange"
                                car.contains("mtn") -> "MTN"
                                else -> "Autre"
                            }
                            sb.append("• $nm ($tag)\n")
                        }
                        if (newItems.size > 6) sb.append("… et ${newItems.size - 6} autre(s)\n")
                        sb.append("\nAppuie sur Connecter pour en profiter !")
                        val bodyTxt = sb.toString().trim()
                        runOnUiThread {
                            if (!isFinishing && !isDestroyed) {
                                androidx.appcompat.app.AlertDialog.Builder(this@MainActivity)
                                    .setTitle(title)
                                    .setMessage(bodyTxt)
                                    .setPositiveButton("Compris", null)
                                    .show()
                            }
                        }
                    }
                    // Purge automatique des configs panel expirées, épuisées ou révoquées (absentes de assigned_configs)
                    var removedCount = 0
                    run {
                        val st = ConfigStore.load(this@MainActivity)
                        val arr = st.optJSONArray("configs") ?: JSONArray()
                        val kept = JSONArray()
                        var activeCid = st.optLong("activeCid", 0L)
                        for (i in 0 until arr.length()) {
                            val c = arr.optJSONObject(i) ?: continue
                            val cid = c.optLong("cid", 0L)
                            if (cid > 0L && !validCids.contains(cid)) {
                                removedCount++
                                if (cid == activeCid) activeCid = 0L
                                continue
                            }
                            kept.put(c)
                        }
                        if (removedCount > 0) {
                            st.put("configs", kept)
                            if (activeCid == 0L && kept.length() > 0) {
                                activeCid = kept.optJSONObject(0)?.optLong("cid", 0L) ?: 0L
                            }
                            st.put("activeCid", activeCid)
                            ConfigStore.save(this@MainActivity, st)
                        }
                    }
                    if (ackedCids.length() > 0) {
                        try {
                            apiPost("/api/ack-config", JSONObject().apply {
                                put("hwid", hwid)
                                put("cids", ackedCids)
                                put("platform", "android")
                            })
                        } catch (_: Exception) {}
                    }
                    val syncMsg = when {
                        count == 0 && removedCount > 0 -> "⚠️ $removedCount config(s) expirée(s)/épuisée(s) retirée(s). Importe une nouvelle config !"
                        count == 0 -> "Aucune config active — importe un code ou contacte ton revendeur"
                        removedCount > 0 -> "Mise à jour : $count active(s) · $removedCount obsolète(s) retirée(s)"
                        else -> "Synchronisé ✓ ($count config(s) active(s))"
                    }
                    emit("log", JSONObject().put("msg", syncMsg).put("level", "ok"))
                    emit("toast", JSONObject().put("msg", syncMsg))
                    emitState()
                } catch (e: Exception) {
                    emit("log", JSONObject().put("msg", "Sync impossible : ${e.message}").put("level", "err"))
                    emit("toast", JSONObject().put("msg", "Échec de synchronisation"))
                }
            }
        }

        @JavascriptInterface
        fun importInput(raw: String) {
            val s = raw.trim()
            if (s.isEmpty()) return
            if (s.contains("devsvpn://")) {
                io.execute { importUri(s) }
                return
            }
            io.execute { redeemCode(s) }
        }

        @JavascriptInterface
        fun importFile() {
            runOnUiThread {
                try {
                    filePickerLauncher.launch(arrayOf("*/*"))
                } catch (e: Exception) {
                    emit("log", JSONObject().put("msg", "Impossible d'ouvrir les fichiers : ${e.message}").put("level", "err"))
                }
            }
        }

        @JavascriptInterface
        fun fetchReferral() {
            io.execute {
                try {
                    val data = apiGet("/api/referral/status?hwid=${Uri.encode(hwid)}")
                    emit("referralData", data)
                } catch (e: Exception) {
                    emit("referralData", JSONObject().put("ok", false).put("error", e.message ?: "Erreur réseau"))
                }
            }
        }

        @JavascriptInterface
        fun applyReferral(promo: String) {
            io.execute {
                try {
                    val data = apiPost("/api/referral/apply", JSONObject().apply {
                        put("hwid", hwid)
                        put("promo", promo.trim().uppercase())
                    })
                    emit("referralApplyResult", data)
                    if (data.optBoolean("ok", false)) {
                        emit("log", JSONObject().put("msg", "Code parrain appliqué ✓").put("level", "ok"))
                    }
                } catch (e: Exception) {
                    emit("referralApplyResult", JSONObject().put("ok", false).put("error", e.message ?: "Erreur réseau"))
                }
            }
        }

        @JavascriptInterface
        fun claimReferralBonus() {
            io.execute {
                try {
                    val data = apiPost("/api/referral/claim-bonus", JSONObject().put("hwid", hwid))
                    emit("claimBonusResult", data)
                    if (data.optBoolean("ok", false)) {
                        emit("log", JSONObject().put("msg", "Bonus parrainage activé ✓").put("level", "ok"))
                        syncNow()
                    }
                } catch (e: Exception) {
                    emit("claimBonusResult", JSONObject().put("ok", false).put("error", e.message ?: "Erreur réseau"))
                }
            }
        }

        @JavascriptInterface
        fun fetchAccount() {
            io.execute {
                try {
                    val data = apiGet("/api/account/me?hwid=${Uri.encode(hwid)}")
                    emit("accountData", data)
                } catch (e: Exception) {
                    emit("accountData", JSONObject().put("ok", false).put("error", e.message ?: "Erreur réseau"))
                }
            }
        }

        @JavascriptInterface
        fun linkPc(pcHwid: String) {
            io.execute {
                try {
                    val clean = pcHwid.trim().uppercase()
                    val data = apiPost("/api/account/link-pc", JSONObject().apply {
                        put("hwid", hwid)
                        put("pc_hwid", clean)
                    })
                    emit("linkPcResult", data)
                    if (data.optBoolean("ok", false)) {
                        emit("log", JSONObject().put("msg", if (clean.isNotEmpty()) "PC associé : $clean" else "PC dissocié").put("level", "ok"))
                    }
                } catch (e: Exception) {
                    emit("linkPcResult", JSONObject().put("ok", false).put("error", e.message ?: "Erreur réseau"))
                }
            }
        }

        private fun vpnProxy(): Proxy =
            Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", DevsVpnService.activeSocksPort))

        @JavascriptInterface
        fun runDiagnostic() {
            io.execute {
                val res = JSONObject()
                val connected = DevsVpnService.isRunning
                res.put("connected", connected)
                res.put("engine", DevsVpnService.activeEngine)
                res.put("goCore", File(applicationInfo.nativeLibraryDir, "libdevsvpn-core.so").exists())
                if (!connected) {
                    res.put("ok", false)
                    res.put("ip", "Hors ligne")
                    res.put("msg", "Connectez d'abord le VPN pour tester l'IP publique.")
                    emit("diagResult", res)
                    return@execute
                }
                val t0 = System.currentTimeMillis()
                try {
                    val conn = (URL("https://api.ipify.org?format=json").openConnection(vpnProxy()) as HttpURLConnection).apply {
                        connectTimeout = 8000
                        readTimeout = 8000
                    }
                    val txt = conn.inputStream.bufferedReader(Charsets.UTF_8).readText()
                    val code = conn.responseCode
                    conn.disconnect()
                    val ip = JSONObject(txt).optString("ip", "—")
                    res.put("ok", code in 200..299)
                    res.put("ip", ip)
                    res.put("ms", System.currentTimeMillis() - t0)
                    res.put("msg", "Tunnel opérationnel ✓")
                } catch (e: Exception) {
                    res.put("ok", false)
                    res.put("ip", "Injoignable")
                    res.put("msg", e.message ?: "Erreur réseau")
                }
                emit("diagResult", res)
            }
        }

        @JavascriptInterface
        fun checkOtaUpdate() {
            io.execute { checkAndApplyOta(manual = true) }
        }

        @JavascriptInterface
        fun reloadUi() {
            runOnUiThread { web.loadUrl(resolveUiStartUrl()) }
        }

        @JavascriptInterface
        fun runSpeedtest() {
            io.execute {
                val res = JSONObject()
                if (!DevsVpnService.isRunning) {
                    res.put("ok", false).put("error", "Connectez d'abord le VPN pour mesurer le débit.")
                    emit("speedResult", res)
                    return@execute
                }
                val px = vpnProxy()
                // 1. Latency ping via VPN SOCKS5
                var pingMs = 0L
                try {
                    val tPing = System.currentTimeMillis()
                    val pingConn = (URL("http://connectivitycheck.gstatic.com/generate_204").openConnection(px) as HttpURLConnection).apply {
                        connectTimeout = 6000; readTimeout = 6000; useCaches = false
                        setRequestProperty("Connection", "close")
                    }
                    pingConn.responseCode
                    pingConn.disconnect()
                    pingMs = System.currentTimeMillis() - tPing
                } catch (_: Exception) {}

                // 2. Download throughput via VPN SOCKS5 (verified live mirrors)
                val urls = listOf(
                    "https://cachefly.cachefly.net/1mb.test",
                    "https://speed.cloudflare.com/__down?bytes=500000",
                    "https://proof.ovh.net/files/1Mb.dat"
                )
                var lastErr = "Serveurs speedtest injoignables"
                for (u in urls) {
                    try {
                        var curUrl = u
                        var conn: HttpURLConnection? = null
                        var code = 0
                        for (hop in 0 until 4) {
                            val c = (URL(curUrl).openConnection(px) as HttpURLConnection).apply {
                                connectTimeout = 8000; readTimeout = 12000; useCaches = false
                                instanceFollowRedirects = false
                                setRequestProperty("User-Agent", "Mozilla/5.0 DevsVpn/3.4.7")
                                setRequestProperty("Accept-Encoding", "identity")
                            }
                            code = c.responseCode
                            if (code in setOf(301, 302, 303, 307, 308)) {
                                val loc = c.getHeaderField("Location")
                                c.disconnect()
                                if (loc.isNullOrBlank()) break
                                curUrl = URL(URL(curUrl), loc).toString()
                                continue
                            }
                            conn = c
                            break
                        }
                        if (conn == null || code !in 200..299) {
                            conn?.disconnect()
                            lastErr = "HTTP $code"
                            continue
                        }
                        val tStart = System.currentTimeMillis()
                        var total = 0L
                        val buf = ByteArray(16384)
                        conn.inputStream.use { inp ->
                            while (System.currentTimeMillis() - tStart < 6000L) {
                                val n = inp.read(buf)
                                if (n <= 0) break
                                total += n
                            }
                        }
                        conn.disconnect()
                        if (total < 16384L) {
                            lastErr = "Réponse trop courte ($total o)"
                            continue
                        }
                        val secs = maxOf(0.25, (System.currentTimeMillis() - tStart) / 1000.0)
                        val mbps = (total * 8.0) / (secs * 1_000_000.0)
                        res.put("ok", true)
                            .put("pingMs", pingMs)
                            .put("downMbps", mbps)
                            .put("bytes", total)
                            .put("durationSec", secs)
                        emit("speedResult", res)
                        return@execute
                    } catch (e: Exception) {
                        lastErr = e.message ?: e.javaClass.simpleName
                    }
                }
                res.put("ok", false).put("error", "Échec speedtest : $lastErr")
                emit("speedResult", res)
            }
        }

        @JavascriptInterface
        fun setSetting(key: String, value: String) {
            val sp = getSharedPreferences(DevsVpnService.PREFS_NAME, MODE_PRIVATE).edit()
            when (key) {
                DevsVpnService.KEY_ENGINE_MODE -> {
                    val v = if (value in setOf("auto", "xray", "ssh")) value else "auto"
                    sp.putString(key, v).apply()
                }
                DevsVpnService.KEY_AUTO_RECONNECT -> {
                    sp.putBoolean(key, value == "true" || value == "1").apply()
                }
                DevsVpnService.KEY_SHARE_ENABLED -> {
                    sp.putBoolean(key, value == "true" || value == "1").apply()
                }
                DevsVpnService.KEY_SHARE_PORT -> {
                    val p = value.toIntOrNull() ?: 10808
                    sp.putInt(key, if (p in 1024..65535) p else 10808).apply()
                }
                DevsVpnService.KEY_SPEED_UNIT -> {
                    val v = if (value == "mbps") "mbps" else "auto"
                    sp.putString(key, v).apply()
                }
            }
            emitState()
        }

        @JavascriptInterface
        fun copyText(text: String) {
            val cm = getSystemService(ClipboardManager::class.java)
            cm.setPrimaryClip(ClipData.newPlainText("Devs-Vpn", text))
        }

        @JavascriptInterface
        fun openUrl(url: String) {
            try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) } catch (_: Exception) {}
        }
    }
}
