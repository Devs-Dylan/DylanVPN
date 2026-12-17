package com.devsdylan.devsvpn

import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.Timer
import java.util.TimerTask

class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private lateinit var hwid: String
    private var pendingConnectCid: Long? = null
    private var fileChooserCallback: android.webkit.ValueCallback<Array<Uri>>? = null
    private var syncTimer: Timer? = null
    private var reportedBytes = 0L
    @Volatile private var isSyncing = false

    private val vpnPermLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        val cid = pendingConnectCid
        pendingConnectCid = null
        if (res.resultCode == RESULT_OK && cid != null) {
            startVpnService(cid)
        } else {
            emitLog("Permission VPN refusée", "warn")
        }
    }

    private val imagePickerLauncher = registerForActivityResult(
        ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        val cb = fileChooserCallback
        fileChooserCallback = null
        cb?.onReceiveValue(if (uri != null) arrayOf(uri) else null)
    }

    private fun extractDevsvpnUri(raw: String?): String {
        val clean = (raw ?: "").removePrefix("\uFEFF").trim()
        val m = Regex("devsvpn://[A-Za-z0-9_=-]+").find(clean)
        return m?.value ?: clean
    }

    private val filePickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri == null) return@registerForActivityResult
        Thread {
            try {
                val rawTxt = contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() } ?: ""
                val txt = extractDevsvpnUri(rawTxt)
                val (_, blob) = DevsCrypto.decryptV2(txt, hwid)
                val entry = ConfigStore.upsertConfig(this, blob, hwid)
                val store = ConfigStore.load(this)
                val payload = JSONObject().apply {
                    put("ok", true)
                    put("entry", entry)
                    put("configs", store.optJSONArray("configs"))
                }
                emitEvent("importResult", payload)
            } catch (e: Exception) {
                emitLog("Erreur import : ${e.message}", "warn")
            }
        }.start()
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        hwid = DevsCrypto.getHwid(this)

        webView = WebView(this)
        setContentView(webView)
        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
        }
        webView.webChromeClient = object : WebChromeClient() {
            override fun onShowFileChooser(
                webView: WebView?,
                filePathCallback: android.webkit.ValueCallback<Array<Uri>>?,
                fileChooserParams: FileChooserParams?
            ): Boolean {
                fileChooserCallback?.onReceiveValue(null)
                fileChooserCallback = filePathCallback
                return try {
                    imagePickerLauncher.launch("image/*")
                    true
                } catch (_: Exception) {
                    fileChooserCallback = null
                    false
                }
            }
        }
        webView.webViewClient = WebViewClient()
        webView.addJavascriptInterface(Bridge(), "AndroidVpn")
        webView.loadUrl("file:///android_asset/index.html")

        DevsVpnService.onLog = { msg, lvl -> emitLog(msg, lvl) }
        DevsVpnService.onStateChange = { connected, cid, name ->
            if (!connected) reportedBytes = 0L
            emitEvent("state", JSONObject().apply {
                put("connected", connected)
                put("cid", cid ?: JSONObject.NULL)
                put("name", name)
                put("connectedAt", DevsVpnService.connectedAt)
            })
        }
        DevsVpnService.onStatsTick = {
            emitEvent("speed", JSONObject().apply {
                put("downBps", DevsVpnService.downBps)
                put("upBps", DevsVpnService.upBps)
                put("rxBytes", DevsVpnService.rxBytes)
                put("txBytes", DevsVpnService.txBytes)
                put("totalBytes", DevsVpnService.rxBytes + DevsVpnService.txBytes)
                put("connectedAt", DevsVpnService.connectedAt)
            })
        }

        syncTimer = Timer().apply {
            scheduleAtFixedRate(object : TimerTask() {
                override fun run() { doSync() }
            }, 120000L, 120000L)
        }
        handleIncomingUri(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingUri(intent)
    }

    private fun handleIncomingUri(i: Intent?) {
        val data = extractDevsvpnUri(i?.dataString)
        if (data.startsWith("devsvpn://")) {
            Thread {
                try {
                    val (_, blob) = DevsCrypto.decryptV2(data, hwid)
                    val entry = ConfigStore.upsertConfig(this, blob, hwid)
                    emitEvent("importResult", JSONObject().apply {
                        put("ok", true)
                        put("entry", entry)
                        put("configs", ConfigStore.load(this@MainActivity).optJSONArray("configs"))
                    })
                } catch (e: Exception) {
                    emitLog("Erreur URI : ${e.message}", "warn")
                }
            }.start()
        }
    }

    private fun emitEvent(name: String, data: JSONObject) {
        val js = "window.onAndroidEvent && window.onAndroidEvent(${JSONObject.quote(name)}, ${data});"
        runOnUiThread { webView.evaluateJavascript(js, null) }
    }

    private fun emitLog(msg: String, lvl: String) {
        android.util.Log.d("DevsVpn", "[$lvl] $msg")
        emitEvent("log", JSONObject().apply { put("msg", msg); put("level", lvl) })
    }

    private fun startVpnService(cid: Long) {
        val intent = Intent(this, DevsVpnService::class.java).apply {
            action = DevsVpnService.ACTION_CONNECT
            putExtra(DevsVpnService.EXTRA_CID, cid)
        }
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(intent) else startService(intent)
    }

    private fun apiGet(path: String): Pair<Int, JSONObject> {
        val url = URL(DevsCrypto.PANEL_URL + path)
        fun exec(proxy: java.net.Proxy?): Pair<Int, JSONObject> {
            val conn = (if (proxy != null) url.openConnection(proxy) else url.openConnection()) as HttpURLConnection
            conn.apply {
                requestMethod = "GET"
                connectTimeout = 10000
                readTimeout = 12000
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else (conn.errorStream ?: conn.inputStream)
            val txt = BufferedReader(InputStreamReader(stream)).use { it.readText() }
            return Pair(code, try { JSONObject(txt) } catch (_: Exception) { JSONObject().put("ok", false).put("error", txt) })
        }
        if (DevsVpnService.isRunning) {
            try {
                val socks = java.net.Proxy(java.net.Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", DevsVpnService.SOCKS_PORT))
                return exec(socks)
            } catch (_: Exception) {}
        }
        return exec(null)
    }

    private fun executePost(url: URL, payload: String, proxy: java.net.Proxy?): Pair<Int, JSONObject> {
        val conn = (if (proxy != null) url.openConnection(proxy) else url.openConnection()) as HttpURLConnection
        conn.apply {
            requestMethod = "POST"
            connectTimeout = 10000
            readTimeout = 10000
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
        }
        OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(payload) }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else (conn.errorStream ?: conn.inputStream)
        val txt = BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { it.readText() }
        return code to (try { JSONObject(txt) } catch (_: Exception) { JSONObject() })
    }

    private fun apiPost(endpoint: String, body: JSONObject): Pair<Int, JSONObject> {
        val url = URL("${DevsCrypto.PANEL_URL}$endpoint")
        val payload = body.toString()
        if (DevsVpnService.isRunning) {
            try {
                val p = java.net.Proxy(java.net.Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", DevsVpnService.SOCKS_PORT))
                return executePost(url, payload, p)
            } catch (_: Exception) {}
        }
        return executePost(url, payload, null)
    }

    private fun appVersion(): String = try {
        packageManager.getPackageInfo(packageName, 0).versionName ?: "1.1.0"
    } catch (_: Exception) { "1.1.0" }

    private fun doHello(): JSONObject {
        return try {
            val (status, data) = apiPost("/api/hello", JSONObject().apply {
                put("hwid", hwid)
                put("platform", "android")
                put("version", appVersion())
            })
            if (status == 403 && (data.optBoolean("banned") || data.optBoolean("suspended"))) {
                stopService(Intent(this, DevsVpnService::class.java).apply { action = DevsVpnService.ACTION_DISCONNECT })
                emitEvent("panelStatus", data.apply { put("blocked", true) })
                return data
            }
            if (data.optBoolean("ok")) {
                val assigned = data.optJSONArray("assigned_configs")
                if (assigned != null) {
                    for (i in 0 until assigned.length()) {
                        val item = assigned.getJSONObject(i)
                        ConfigStore.upsertConfig(this, item.getString("blob"), hwid, item)
                    }
                }
                val st = ConfigStore.load(this)
                if (data.has("socials")) {
                    st.put("socials", data.getJSONObject("socials"))
                    ConfigStore.save(this, st)
                }
                emitEvent("panelStatus", JSONObject().apply {
                    put("blocked", false)
                    put("update", data.opt("update") ?: JSONObject.NULL)
                    put("announcement", data.optString("announcement", ""))
                    put("device_message", data.optString("device_message", ""))
                    put("socials", data.optJSONObject("socials") ?: st.optJSONObject("socials") ?: JSONObject())
                    put("total_bytes", data.optLong("total_bytes", 0L))
                    put("left_bytes", data.optLong("left_bytes", 0L))
                    put("configs", st.optJSONArray("configs"))
                })
                emitLog("Synchronisé", "ok")
            } else {
                emitLog("Erreur de synchronisation", "warn")
            }
            data
        } catch (e: Exception) {
            emitLog("Erreur de connexion au serveur", "warn")
            JSONObject().apply { put("ok", false); put("error", "Erreur de connexion") }
        }
    }

    private fun doSync() {
        if (isSyncing) return
        isSyncing = true
        try {
            val store = ConfigStore.load(this)
            val arr = store.optJSONArray("configs") ?: JSONArray()
            val cids = JSONArray()
            val revs = JSONObject()
            for (i in 0 until arr.length()) {
                val c = arr.getJSONObject(i)
                val cid = c.getLong("cid")
                cids.put(cid)
                revs.put(cid.toString(), c.optInt("rev", 1))
            }
            val totalNow = DevsVpnService.rxBytes + DevsVpnService.txBytes
            if (totalNow < reportedBytes) reportedBytes = 0L
            val delta = maxOf(0L, totalNow - reportedBytes)

            val (status, data) = apiPost("/api/sync", JSONObject().apply {
                put("hwid", hwid)
                put("platform", "android")
                put("version", appVersion())
                put("cid", DevsVpnService.activeCid ?: 0L)
                put("cids", cids)
                put("revs", revs)
                put("used", delta)
                put("connected", DevsVpnService.isRunning)
                put("device", "${Build.MANUFACTURER} ${Build.MODEL}")
            })
            if (status == 200 && data.optBoolean("ok")) {
                reportedBytes = totalNow
            }
            if (status == 403 || data.optBoolean("force_disconnect")) {
                if (DevsVpnService.isRunning) {
                    emitLog(data.optString("error", "Déconnexion demandée par le serveur"), "warn")
                    startService(Intent(this, DevsVpnService::class.java).apply { action = DevsVpnService.ACTION_DISCONNECT })
                }
                if (status == 403) emitEvent("panelStatus", data.apply { put("blocked", true) })
                return
            }
            if (!data.optBoolean("ok")) return

            val assigned = data.optJSONArray("assigned_configs")
            if (assigned != null) {
                for (i in 0 until assigned.length()) {
                    val item = assigned.getJSONObject(i)
                    ConfigStore.upsertConfig(this, item.getString("blob"), hwid, item)
                }
            }
            var hotReloadCid: Long? = null
            val codes = data.optJSONObject("codes")
            val rRevs = data.optJSONObject("revs")
            if (codes != null) {
                val keys = codes.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val cidNum = k.toLongOrNull() ?: continue
                    ConfigStore.upsertConfig(this, codes.getString(k), hwid, JSONObject().apply {
                        put("rev", rRevs?.optInt(k, 1) ?: 1)
                    })
                    if (DevsVpnService.isRunning && DevsVpnService.activeCid == cidNum) {
                        hotReloadCid = cidNum
                    }
                }
            }
            val fresh = ConfigStore.load(this)
            val fArr = fresh.optJSONArray("configs") ?: JSONArray()
            val states = data.optJSONObject("states")
            val quotas = data.optJSONObject("quotas")
            for (i in 0 until fArr.length()) {
                val c = fArr.getJSONObject(i)
                val k = c.getLong("cid").toString()
                if (states != null && states.has(k)) c.put("state", states.getString(k))
                if (quotas != null && quotas.has(k)) {
                    val q = quotas.getJSONObject(k)
                    val uVal = if (q.has("used_bytes")) q.optLong("used_bytes", 0L) else maxOf(0L, q.optLong("total_bytes", 0L) - q.optLong("left_bytes", 0L))
                    c.put("used", uVal)
                }
            }
            if (data.has("socials")) fresh.put("socials", data.getJSONObject("socials"))
            ConfigStore.save(this, fresh)
            emitEvent("panelStatus", JSONObject().apply {
                put("blocked", false)
                put("update", data.opt("update") ?: JSONObject.NULL)
                put("announcement", data.optString("announcement", ""))
                put("device_message", data.optString("device_message", ""))
                put("socials", fresh.optJSONObject("socials") ?: JSONObject())
                put("total_bytes", data.optLong("total_bytes", 0L))
                put("left_bytes", data.optLong("left_bytes", 0L))
                put("configs", fresh.optJSONArray("configs"))
            })
            if (hotReloadCid != null) {
                emitLog("Nouvelle configuration serveur reçue — bascule automatique...", "ok")
                startVpnService(hotReloadCid)
            }
        } catch (_: Exception) {
        } finally {
            isSyncing = false
        }
    }

    inner class Bridge {
        @JavascriptInterface
        fun getInit(): String {
            val st = ConfigStore.load(this@MainActivity)
            return JSONObject().apply {
                put("hwid", hwid)
                put("deviceModel", "${Build.MANUFACTURER} ${Build.MODEL}")
                put("version", appVersion())
                put("panelUrl", DevsCrypto.PANEL_URL)
                put("configs", st.optJSONArray("configs"))
                put("activeCid", st.opt("activeCid"))
                put("socials", st.optJSONObject("socials") ?: JSONObject())
                put("connected", DevsVpnService.isRunning)
                put("connectedAt", DevsVpnService.connectedAt)
            }.toString()
        }

        @JavascriptInterface
        fun hello() {
            Thread {
                val d = doHello()
                emitEvent("helloDone", d)
            }.start()
        }

        @JavascriptInterface
        fun redeem(code: String) {
            Thread {
                val raw = extractDevsvpnUri(code)
                if (raw.startsWith("devsvpn://")) {
                    try {
                        val (_, blob) = DevsCrypto.decryptV2(raw, hwid)
                        val entry = ConfigStore.upsertConfig(this@MainActivity, blob, hwid)
                        emitEvent("redeemResult", JSONObject().apply {
                            put("ok", true)
                            put("entry", entry)
                            put("configs", ConfigStore.load(this@MainActivity).optJSONArray("configs"))
                        })
                    } catch (e: Exception) {
                        emitEvent("redeemResult", JSONObject().apply { put("ok", false); put("error", e.message ?: "Erreur") })
                    }
                    return@Thread
                }
                try {
                    val (status, data) = apiPost("/api/redeem", JSONObject().apply {
                        put("hwid", hwid)
                        put("platform", "android")
                        put("code", raw)
                    })
                    if (!data.optBoolean("ok")) {
                        emitEvent("redeemResult", JSONObject().apply {
                            put("ok", false)
                            put("error", data.optString("error", "Erreur $status"))
                        })
                        return@Thread
                    }
                    if (data.has("blob")) {
                        val entry = ConfigStore.upsertConfig(this@MainActivity, data.getString("blob"), hwid)
                        emitEvent("redeemResult", JSONObject().apply {
                            put("ok", true)
                            put("entry", entry)
                            put("configs", ConfigStore.load(this@MainActivity).optJSONArray("configs"))
                        })
                    } else {
                        emitEvent("redeemResult", JSONObject().apply { put("ok", true); put("recharge", true) })
                    }
                } catch (e: Exception) {
                    emitEvent("redeemResult", JSONObject().apply { put("ok", false); put("error", e.message ?: "Erreur réseau") })
                }
            }.start()
        }

        @JavascriptInterface
        fun importFile() {
            runOnUiThread { filePickerLauncher.launch(arrayOf("*/*")) }
        }

        @JavascriptInterface
        fun connect(cid: Long) {
            runOnUiThread {
                val prep = VpnService.prepare(this@MainActivity)
                if (prep != null) {
                    pendingConnectCid = cid
                    vpnPermLauncher.launch(prep)
                } else {
                    startVpnService(cid)
                }
            }
        }

        @JavascriptInterface
        fun disconnect() {
            startService(Intent(this@MainActivity, DevsVpnService::class.java).apply {
                action = DevsVpnService.ACTION_DISCONNECT
            })
        }

        @JavascriptInterface
        fun setEngineMode(mode: String) {
            DevsVpnService.engineMode = when (mode.lowercase()) {
                "ssh" -> "ssh"
                "vless" -> "vless"
                else -> "auto"
            }
        }

        @JavascriptInterface
        fun deleteConfig(cid: Long): String {
            val st = ConfigStore.load(this@MainActivity)
            val arr = st.optJSONArray("configs") ?: JSONArray()
            val next = JSONArray()
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                if (o.optLong("cid") != cid) next.put(o)
            }
            st.put("configs", next)
            val active = if (next.length() > 0) next.getJSONObject(0).getLong("cid") else JSONObject.NULL
            st.put("activeCid", active)
            ConfigStore.save(this@MainActivity, st)
            return JSONObject().apply { put("ok", true); put("configs", next); put("activeCid", active) }.toString()
        }

        @JavascriptInterface
        fun pingServer(cid: Long) {
            Thread {
                val st = ConfigStore.load(this@MainActivity)
                val arr = st.optJSONArray("configs") ?: JSONArray()
                var host = ""; var port = 0
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    if (o.optLong("cid") == cid) {
                        val blob = o.optString("blob", "")
                        if (blob.isNotEmpty()) {
                            try {
                                val cfg = DevsCrypto.decryptBlob(blob, hwid)
                                host = cfg.optString("host", "")
                                port = cfg.optInt("port", 80)
                            } catch (_: Exception) {}
                        } else {
                            host = o.optString("host", "")
                            port = o.optInt("port", 80)
                        }
                        break
                    }
                }
                if (host.isEmpty()) {
                    emitLog("Config introuvable", "warn"); return@Thread
                }
                val t0 = System.currentTimeMillis()
                try {
                    Socket().use { s -> s.connect(InetSocketAddress(host, port), 3500) }
                    val ms = System.currentTimeMillis() - t0
                    emitLog("⚡ Ping serveur : $ms ms", "ok")
                    emitEvent("pingResult", JSONObject().apply { put("cid", cid); put("ok", true); put("ms", ms) })
                } catch (_: Exception) {
                    emitLog("Ping échoué", "warn")
                    emitEvent("pingResult", JSONObject().apply { put("cid", cid); put("ok", false) })
                }
            }.start()
        }

        @JavascriptInterface
        fun fetchPlans() {
            Thread {
                try {
                    val (_, data) = apiGet("/api/plans")
                    emitEvent("plansData", data)
                } catch (e: Exception) {
                    emitEvent("plansData", JSONObject().put("ok", false).put("error", e.message ?: "Erreur réseau"))
                }
            }.start()
        }

        @JavascriptInterface
        fun fetchMyOrders() {
            Thread {
                try {
                    val (_, data) = apiGet("/api/orders/my?hwid=${Uri.encode(hwid)}")
                    emitEvent("ordersData", data)
                } catch (e: Exception) {
                    emitEvent("ordersData", JSONObject().put("ok", false).put("error", e.message ?: "Erreur réseau"))
                }
            }.start()
        }

        @JavascriptInterface
        fun submitOrder(planId: Long, method: String, senderPhone: String, proofB64: String) {
            Thread {
                try {
                    val body = JSONObject().apply {
                        put("hwid", hwid)
                        put("plan_id", planId)
                        put("payment_method", method)
                        put("sender_phone", senderPhone)
                        put("proof_b64", proofB64)
                    }
                    val (_, data) = apiPost("/api/orders", body)
                    emitEvent("orderResult", data)
                } catch (e: Exception) {
                    emitEvent("orderResult", JSONObject().put("ok", false).put("error", e.message ?: "Erreur réseau"))
                }
            }.start()
        }

        @JavascriptInterface
        fun installUpdate(rawUrl: String) {
            Thread {
                try {
                    var dlUrl = rawUrl.trim()
                    val gdFile = Regex("drive\\.google\\.com/file/d/([a-zA-Z0-9_-]+)").find(dlUrl)
                    val gdId = gdFile?.groupValues?.get(1)
                        ?: Regex("[?&]id=([a-zA-Z0-9_-]+)").find(dlUrl)?.takeIf { dlUrl.contains("drive.google.com") }?.groupValues?.get(1)
                    if (gdId != null) {
                        dlUrl = "https://drive.usercontent.google.com/download?id=$gdId&export=download&confirm=t"
                    }

                    emitEvent("updateProgress", JSONObject().put("pct", 5).put("msg", "Connexion au serveur..."))
                    var curUrl = dlUrl
                    var conn: HttpURLConnection? = null
                    for (hop in 0..5) {
                        val u = URL(curUrl)
                        val c = (if (DevsVpnService.isRunning) {
                            try {
                                u.openConnection(java.net.Proxy(java.net.Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", DevsVpnService.SOCKS_PORT)))
                            } catch (_: Exception) { u.openConnection() }
                        } else u.openConnection()) as HttpURLConnection
                        c.instanceFollowRedirects = false
                        c.connectTimeout = 15000
                        c.readTimeout = 30000
                        c.setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android 13) DevsVpn/1.3")
                        val code = c.responseCode
                        if (code in 300..399) {
                            val loc = c.getHeaderField("Location") ?: break
                            c.disconnect()
                            curUrl = URL(u, loc).toString()
                        } else {
                            conn = c
                            break
                        }
                    }
                    if (conn == null || conn.responseCode !in 200..299) {
                        throw IllegalStateException("Téléchargement impossible")
                    }

                    val updDir = java.io.File(cacheDir, "updates").apply { mkdirs() }
                    val apkFile = java.io.File(updDir, "devs-vpn-update.apk")
                    val total = conn.contentLengthLong
                    var done = 0L
                    var lastPct = -1
                    conn.inputStream.use { inp ->
                        apkFile.outputStream().use { out ->
                            val buf = ByteArray(16384)
                            while (true) {
                                val n = inp.read(buf)
                                if (n <= 0) break
                                out.write(buf, 0, n)
                                done += n
                                val pct = if (total > 0) ((done * 100L) / total).toInt().coerceIn(5, 99) else 50
                                if (pct != lastPct) {
                                    lastPct = pct
                                    emitEvent("updateProgress", JSONObject().put("pct", pct).put("msg", "Téléchargement : $pct%"))
                                }
                            }
                        }
                    }
                    conn.disconnect()

                    val header = ByteArray(2)
                    apkFile.inputStream().use { it.read(header) }
                    if (apkFile.length() < 100_000 || header[0].toInt() != 'P'.code || header[1].toInt() != 'K'.code) {
                        apkFile.delete()
                        throw IllegalStateException("Fichier APK invalide")
                    }

                    emitEvent("updateProgress", JSONObject().put("pct", 100).put("msg", "Lancement de l'installation..."))
                    runOnUiThread {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !packageManager.canRequestPackageInstalls()) {
                            emitEvent("updateProgress", JSONObject().put("pct", 100).put("msg", "Autorisez « Sources inconnues » puis relancez"))
                            val permIntent = Intent(
                                android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                Uri.parse("package:$packageName")
                            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            startActivity(permIntent)
                        } else {
                            val apkUri = androidx.core.content.FileProvider.getUriForFile(
                                this@MainActivity,
                                "$packageName.fileprovider",
                                apkFile
                            )
                            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                                setDataAndType(apkUri, "application/vnd.android.package-archive")
                                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                            }
                            startActivity(installIntent)
                        }
                    }
                } catch (e: Exception) {
                    emitEvent("updateProgress", JSONObject().put("pct", -1).put("msg", "Ouverture dans le navigateur..."))
                    try { openUrl(rawUrl) } catch (_: Exception) {}
                }
            }.start()
        }

        @JavascriptInterface
        fun syncNow() {
            Thread {
                doSync()
                doHello()
            }.start()
        }

        @JavascriptInterface
        fun copyText(txt: String) {
            runOnUiThread {
                try {
                    val cm = getSystemService(android.content.ClipboardManager::class.java)
                    cm?.setPrimaryClip(android.content.ClipData.newPlainText("Devs-Vpn", txt))
                    android.widget.Toast.makeText(this@MainActivity, "Copié !", android.widget.Toast.LENGTH_SHORT).show()
                } catch (_: Exception) {}
            }
        }

        @JavascriptInterface
        fun readClipboard(): String {
            return try {
                val cm = getSystemService(android.content.ClipboardManager::class.java)
                val clip = cm?.primaryClip
                if (clip != null && clip.itemCount > 0) clip.getItemAt(0).coerceToText(this@MainActivity).toString() else ""
            } catch (_: Exception) { "" }
        }

        @JavascriptInterface
        fun openUrl(url: String) {
            if (url.startsWith("http://") || url.startsWith("https://") || url.startsWith("tg://")) {
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
            }
        }
    }

    override fun onDestroy() {
        syncTimer?.cancel()
        super.onDestroy()
    }
}
