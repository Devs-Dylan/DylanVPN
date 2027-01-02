package com.devsdylan.devsvpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.util.Base64
import hev.sockstun.TProxyService
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class DevsVpnService : VpnService() {

    companion object {
        const val ACTION_CONNECT = "com.devsdylan.devsvpn.CONNECT"
        const val ACTION_DISCONNECT = "com.devsdylan.devsvpn.DISCONNECT"
        const val EXTRA_CID = "cid"
        const val PREFS_NAME = "devs_vpn_prefs"
        const val KEY_ENGINE_MODE = "engine_mode"
        const val KEY_AUTO_RECONNECT = "auto_reconnect"
        const val KEY_SPEED_UNIT = "speed_unit"
        const val KEY_SHARE_ENABLED = "share_enabled"
        const val KEY_SHARE_PORT = "share_port"
        private const val CH_ID = "devsvpn_tunnel"
        private const val NOTIF_ID = 1001
        private const val DEFAULT_SOCKS_PORT = 10808

        private val GOOGLE_EDGE_FALLBACKS = listOf(
            "172.217.116.4",
            "172.217.112.4",
            "172.217.115.4",
            "172.217.118.4"
        )

        @Volatile var isRunning = false
        @Volatile var isConnecting = false
        @Volatile var activeCid: Long = -1L
        @Volatile var activeName: String = ""
        @Volatile var activeEngine: String = ""
        @Volatile var activeSocksPort: Int = DEFAULT_SOCKS_PORT
        @Volatile var connectedAt: Long = 0L
        @Volatile var rxBytes: Long = 0L
        @Volatile var txBytes: Long = 0L
        @Volatile var downBps: Long = 0L
        @Volatile var upBps: Long = 0L

        var onLog: ((String, String) -> Unit)? = null
        var onState: (() -> Unit)? = null
        var onStats: ((Long, Long, Long, Long) -> Unit)? = null
        var onUsageTick: ((Long, Long) -> Unit)? = null
        var onQuotaSync: ((Long, JSONObject) -> Unit)? = null
        var onDisconnectReason: ((String) -> Unit)? = null
    }

    private val gen = AtomicLong(0L)
    private val manualStop = AtomicBoolean(false)
    private val worker = Executors.newCachedThreadPool()
    private val dnsExec = Executors.newCachedThreadPool()
    private val dnsCache = ConcurrentHashMap<String, Pair<Long, List<String>>>()

    private var tunPfd: ParcelFileDescriptor? = null
    private var xrayProc: Process? = null
    private var sshServer: SshSocksServer? = null
    private var relay: PayloadRelay? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var netCb: ConnectivityManager.NetworkCallback? = null
    @Volatile private var statsThread: Thread? = null
    @Volatile private var currentSocksPort: Int = DEFAULT_SOCKS_PORT
    @Volatile private var lastConnectedCid: Long = -1L
    @Volatile private var reconnectAttempt: Int = 0
    @Volatile private var networkWasLost: Boolean = false
    @Volatile private var activeUnderlyingNetId: Long = -1L
    @Volatile private var lastReconnectAt: Long = 0L

    private fun log(msg: String, level: String = "info") {
        onLog?.invoke(msg, level)
    }

    private fun isCancelled(myGen: Long): Boolean = gen.get() != myGen

    private fun engineMode(): String =
        getSharedPreferences(PREFS_NAME, MODE_PRIVATE).getString(KEY_ENGINE_MODE, "auto") ?: "auto"

    private fun autoReconnectEnabled(): Boolean =
        getSharedPreferences(PREFS_NAME, MODE_PRIVATE).getBoolean(KEY_AUTO_RECONNECT, true)

    private fun shareEnabled(): Boolean =
        getSharedPreferences(PREFS_NAME, MODE_PRIVATE).getBoolean(KEY_SHARE_ENABLED, false)

    private fun sharePort(): Int {
        val p = getSharedPreferences(PREFS_NAME, MODE_PRIVATE).getInt(KEY_SHARE_PORT, DEFAULT_SOCKS_PORT)
        return if (p in 1024..65535) p else DEFAULT_SOCKS_PORT
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                manualStop.set(true)
                lastConnectedCid = -1L
                reconnectAttempt = 0
                unregisterNetCallback()
                gen.incrementAndGet()
                worker.execute { teardown(stopSelfNow = true) }
            }
            ACTION_CONNECT -> {
                val cid = intent.getLongExtra(EXTRA_CID, -1L)
                if (cid <= 0L) {
                    log("Configuration invalide", "err")
                    return START_NOT_STICKY
                }
                manualStop.set(false)
                lastConnectedCid = cid
                reconnectAttempt = 0
                startForegroundNotif("Connexion en cours…")
                registerNetCallback()
                val myGen = gen.incrementAndGet()
                worker.execute { connectFlow(cid, myGen, isReconnect = false) }
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        manualStop.set(true)
        lastConnectedCid = -1L
        unregisterNetCallback()
        gen.incrementAndGet()
        worker.execute { teardown(stopSelfNow = true) }
        super.onRevoke()
    }

    override fun onDestroy() {
        manualStop.set(true)
        unregisterNetCallback()
        gen.incrementAndGet()
        teardown(stopSelfNow = false)
        worker.shutdownNow()
        dnsExec.shutdownNow()
        super.onDestroy()
    }

    private fun registerNetCallback() {
        if (netCb != null) return
        try {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return
            // Remember the current underlying non-VPN network if any
            try {
                cm.allNetworks.forEach { n ->
                    val caps = cm.getNetworkCapabilities(n)
                    if (caps != null &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    ) {
                        activeUnderlyingNetId = n.networkHandle
                    }
                }
            } catch (_: Exception) {}

            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onLost(network: Network) {
                    val netId = network.networkHandle
                    if (activeUnderlyingNetId == -1L || activeUnderlyingNetId == netId) {
                        networkWasLost = true
                        dnsCache.clear()
                        if (!manualStop.get() && (isRunning || isConnecting)) {
                            log("Réseau mobile/Wi-Fi interrompu — attente du retour réseau…", "warn")
                        }
                    }
                }

                override fun onAvailable(network: Network) {
                    val netId = network.networkHandle
                    val switched = activeUnderlyingNetId != -1L && activeUnderlyingNetId != netId
                    val wasLost = networkWasLost
                    activeUnderlyingNetId = netId
                    networkWasLost = false

                    val cid = lastConnectedCid
                    if (!autoReconnectEnabled() || manualStop.get() || cid <= 0L) return
                    val needsReconnect = wasLost || switched || !isRunning || !isEngineAlive()
                    if (needsReconnect) {
                        dnsCache.clear()
                        reconnectAttempt = 0
                        val reason = when {
                            wasLost -> "Réseau rétabli"
                            switched -> "Changement de réseau détecté"
                            else -> "Tunnel à relancer"
                        }
                        log("$reason — reconnexion automatique (Go)…", "info")
                        scheduleReconnect(cid, 900L, force = true)
                    }
                }
            }
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            cm.registerNetworkCallback(req, cb)
            netCb = cb
        } catch (_: Exception) {}
    }

    private fun unregisterNetCallback() {
        networkWasLost = false
        activeUnderlyingNetId = -1L
        try {
            val cb = netCb ?: return
            netCb = null
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {}
    }

    private fun scheduleReconnect(cid: Long, delayMs: Long, force: Boolean = false) {
        if (manualStop.get() || cid <= 0L) return
        val now = System.currentTimeMillis()
        // Debounce rapid network handoff callbacks so we never thrash the tunnel
        if (!force && now - lastReconnectAt < 1200L) return
        if (force && delayMs < 1200L && now - lastReconnectAt < 900L) return
        lastReconnectAt = now
        val myGen = gen.incrementAndGet()
        worker.execute {
            try { Thread.sleep(delayMs) } catch (_: InterruptedException) { return@execute }
            if (manualStop.get() || isCancelled(myGen)) return@execute
            connectFlow(cid, myGen, isReconnect = true)
        }
    }

    private fun isEngineAlive(): Boolean {
        val xAlive = try { xrayProc?.isAlive == true } catch (_: Exception) { false }
        val sAlive = sshServer != null
        val tAlive = try { TProxyService.TProxyIsRunning() } catch (_: Exception) { false }
        return (xAlive || sAlive) && tAlive
    }

    private fun startForegroundNotif(text: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            if (nm.getNotificationChannel(CH_ID) == null) {
                nm.createNotificationChannel(
                    NotificationChannel(CH_ID, "Devs-Vpn", NotificationManager.IMPORTANCE_LOW)
                )
            }
        }
        val pi = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val discPi = PendingIntent.getService(
            this, 1, Intent(this, DevsVpnService::class.java).apply { action = ACTION_DISCONNECT },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val b = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CH_ID)
        } else {
            @Suppress("DEPRECATION") Notification.Builder(this)
        }
        b.setContentTitle("Devs-Vpn")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(pi)
            .setOngoing(true)
            .addAction(0, "Déconnecter", discPi)
        startForeground(NOTIF_ID, b.build())
    }

    private fun acquireWakeLock() {
        try {
            val pm = getSystemService(PowerManager::class.java)
            if (wakeLock == null) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "DevsVpn::Tunnel")
                wakeLock?.setReferenceCounted(false)
            }
            if (wakeLock?.isHeld == false) wakeLock?.acquire(12 * 3600_000L)
        } catch (_: Exception) {}
    }

    private fun releaseWakeLock() {
        try { if (wakeLock?.isHeld == true) wakeLock?.release() } catch (_: Exception) {}
    }

    private fun pickFreeSocksPort(): Int {
        val preferred = if (shareEnabled()) sharePort() else DEFAULT_SOCKS_PORT
        return try {
            ServerSocket(preferred, 1, InetAddress.getByName("127.0.0.1")).use { preferred }
        } catch (_: Exception) {
            try {
                ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
            } catch (_: Exception) { preferred }
        }
    }

    private fun teardownEngine() {
        try { xrayProc?.destroyForcibly() } catch (_: Exception) {}
        xrayProc = null
        try { sshServer?.stop() } catch (_: Exception) {}
        sshServer = null
        try { relay?.stop() } catch (_: Exception) {}
        relay = null
    }

    private fun teardown(stopSelfNow: Boolean) {
        statsThread?.interrupt()
        statsThread = null
        try { TProxyService.TProxyStopService() } catch (_: Exception) {}
        try { tunPfd?.close() } catch (_: Exception) {}
        tunPfd = null
        teardownEngine()
        releaseWakeLock()
        isRunning = false
        isConnecting = false
        activeCid = -1L
        activeName = ""
        activeEngine = ""
        connectedAt = 0L
        downBps = 0L
        upBps = 0L
        onState?.invoke()
        if (stopSelfNow) {
            try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) {}
            stopSelf()
        }
    }

    private fun isPublicIpv4(ip: String): Boolean {
        val parts = ip.trim().split(".")
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        val c = parts[2].toIntOrNull() ?: return false
        val d = parts[3].toIntOrNull() ?: return false
        if (a !in 1..223 || b !in 0..255 || c !in 0..255 || d !in 0..255) return false
        if (a == 10 || a == 127) return false
        if (a == 192 && b == 168) return false
        if (a == 172 && b in 16..31) return false
        if (a == 169 && b == 254) return false
        if (a == 100 && b in 64..127) return false
        if (a == 198 && (b == 18 || b == 19)) return false
        return true
    }

    private fun resolveCandidateIps(origHost: String): List<String> {
        val clean = origHost.trim()
        if (clean.isEmpty()) return emptyList()
        if (clean.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) || clean.contains(":")) return listOf(clean)
        val lc = clean.lowercase()
        val now = System.currentTimeMillis()
        dnsCache[lc]?.let { (ts, list) ->
            if (now - ts < 45_000L && list.isNotEmpty()) return list
        }
        val out = linkedSetOf<String>()
        try {
            val fut = dnsExec.submit<List<String>> {
                InetAddress.getAllByName(clean)
                    .filterIsInstance<Inet4Address>()
                    .mapNotNull { it.hostAddress }
                    .filter { isPublicIpv4(it) }
            }
            out.addAll(fut.get(900, TimeUnit.MILLISECONDS))
        } catch (_: Exception) {}
        if (lc == "firebaseremoteconfig.googleapis.com" || lc.endsWith(".googleapis.com")) {
            out.addAll(GOOGLE_EDGE_FALLBACKS)
        }
        val result = if (out.isNotEmpty()) out.toList() else listOf(clean)
        dnsCache[lc] = now to result
        return result
    }

    private fun isXrayProto(p: String): Boolean =
        p.lowercase() in setOf("vless", "vmess", "trojan", "shadowsocks", "socks", "http")

    private fun findXrayBin(): String? {
        val p1 = File(applicationInfo.nativeLibraryDir, "libxray.so")
        return if (p1.exists() && p1.canExecute()) p1.absolutePath else null
    }

    private fun findGoCoreBin(): String? {
        val p1 = File(applicationInfo.nativeLibraryDir, "libdevsvpn-core.so")
        return if (p1.exists() && p1.canExecute()) p1.absolutePath else null
    }

    private fun buildXrayConfig(ep: JSONObject, dialHost: String, socksPort: Int): String {
        val proto = ep.optString("protocol", "vless").lowercase()
        val vc = ep.optJSONObject("vless") ?: JSONObject()
        val uuid = vc.optString("uuid", ep.optString("user", "")).trim()
        val port = ep.optInt("port", 443)
        val security = vc.optString("security", if (port == 443) "tls" else "none").lowercase()
        var transport = vc.optString("transport", "tcp").lowercase()
        if (transport == "raw") transport = "tcp"
        val origHost = ep.optString("host", "").trim()
        val isIp = origHost.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) || origHost.contains(":")
        val sni = ep.optString("sni", origHost).ifEmpty { origHost }.trim()
        val fpRaw = vc.optString("fp", "").trim()
        val fp = if (security == "reality") fpRaw.ifEmpty { "chrome" } else fpRaw

        val stream = JSONObject().apply {
            put("network", if (transport in setOf("tcp", "ws", "grpc", "httpupgrade", "xhttp", "kcp")) transport else "tcp")
            put("security", if (security in setOf("tls", "reality")) security else "none")
            if (security == "tls") {
                put("tlsSettings", JSONObject().apply {
                    put("serverName", sni)
                    if (fp.isNotEmpty()) put("fingerprint", fp)
                    val alpnRaw = vc.optString("alpn", "").trim()
                    if (alpnRaw.isNotEmpty()) {
                        val a = JSONArray()
                        alpnRaw.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { a.put(it) }
                        if (a.length() > 0) put("alpn", a)
                    } else if (transport == "ws" || transport == "httpupgrade") {
                        put("alpn", JSONArray().put("http/1.1"))
                    }
                    val vcn = vc.optString("verifyCertName", "").trim()
                    if (vcn.isNotEmpty()) put("verifyPeerCertByName", vcn)
                    else if (origHost.isNotEmpty() && !isIp && !sni.equals(origHost, ignoreCase = true)) {
                        put("verifyPeerCertByName", origHost)
                    }
                })
            } else if (security == "reality") {
                put("realitySettings", JSONObject().apply {
                    put("serverName", sni)
                    put("fingerprint", fp)
                    put("publicKey", vc.optString("pbk", "").trim())
                    put("shortId", vc.optString("sid", "").trim())
                    put("spiderX", vc.optString("spx", "/").trim())
                })
            }
            when (transport) {
                "ws" -> put("wsSettings", JSONObject().apply {
                    put("path", vc.optString("path", "/").ifEmpty { "/" })
                    put("host", vc.optString("host_hdr", sni).ifEmpty { sni })
                })
                "grpc" -> put("grpcSettings", JSONObject().apply {
                    put("serviceName", vc.optString("path", ""))
                })
                "httpupgrade" -> put("httpupgradeSettings", JSONObject().apply {
                    put("path", vc.optString("path", "/").ifEmpty { "/" })
                    put("host", vc.optString("host_hdr", sni).ifEmpty { sni })
                })
                "xhttp" -> put("xhttpSettings", JSONObject().apply {
                    put("path", vc.optString("path", "/").ifEmpty { "/" })
                    put("host", vc.optString("host_hdr", sni).ifEmpty { sni })
                    put("mode", "auto")
                })
            }
            put("sockopt", JSONObject().apply {
                put("tcpNoDelay", true)
                put("tcpKeepAliveInterval", 15)
            })
        }

        val outbound = when (proto) {
            "vmess" -> JSONObject().apply {
                put("tag", "proxy"); put("protocol", "vmess")
                put("settings", JSONObject().put("vnext", JSONArray().put(JSONObject().apply {
                    put("address", dialHost); put("port", port)
                    put("users", JSONArray().put(JSONObject().apply {
                        put("id", uuid)
                        put("alterId", vc.optInt("alterId", 0))
                        put("security", vc.optString("encryption", "auto"))
                    }))
                })))
                put("streamSettings", stream)
            }
            "trojan" -> JSONObject().apply {
                put("tag", "proxy"); put("protocol", "trojan")
                put("settings", JSONObject().put("servers", JSONArray().put(JSONObject().apply {
                    put("address", dialHost); put("port", port)
                    put("password", vc.optString("password", ep.optString("pass", uuid)))
                })))
                put("streamSettings", stream)
            }
            "shadowsocks" -> JSONObject().apply {
                put("tag", "proxy"); put("protocol", "shadowsocks")
                put("settings", JSONObject().put("servers", JSONArray().put(JSONObject().apply {
                    put("address", dialHost); put("port", port)
                    put("method", vc.optString("method", "aes-256-gcm"))
                    put("password", vc.optString("password", ep.optString("pass", "")))
                })))
            }
            else -> JSONObject().apply {
                put("tag", "proxy"); put("protocol", "vless")
                put("settings", JSONObject().put("vnext", JSONArray().put(JSONObject().apply {
                    put("address", dialHost); put("port", port)
                    put("users", JSONArray().put(JSONObject().apply {
                        put("id", uuid)
                        put("encryption", vc.optString("encryption", "none"))
                        val flow = vc.optString("flow", "").trim()
                        if (flow.isNotEmpty()) put("flow", flow)
                    }))
                })))
                put("streamSettings", stream)
            }
        }

        return JSONObject().apply {
            put("log", JSONObject().put("access", "none").put("loglevel", "warning"))
            put("policy", JSONObject().put("levels", JSONObject().put("0", JSONObject().apply {
                put("handshake", 8)
                put("connIdle", 180)
                put("uplinkOnly", 2)
                put("downlinkOnly", 5)
                put("bufferSize", 2048)
            })))
            put("inbounds", JSONArray().put(JSONObject().apply {
                put("listen", if (shareEnabled()) "0.0.0.0" else "127.0.0.1")
                put("port", socksPort)
                put("protocol", "socks")
                put("settings", JSONObject().put("udp", true))
                put("sniffing", JSONObject().apply {
                    put("enabled", true)
                    put("destOverride", JSONArray().put("http").put("tls").put("quic"))
                })
            }))
            put("outbounds", JSONArray().put(outbound).put(JSONObject().put("tag", "block").put("protocol", "blackhole")))
            put("routing", JSONObject().apply {
                put("domainStrategy", "AsIs")
                put("rules", JSONArray().apply {
                    put(JSONObject().put("type", "field").put("network", "udp").put("port", "443").put("outboundTag", "block"))
                    put(JSONObject().put("type", "field").put("ip", JSONArray().put("198.18.0.2")).put("port", "853").put("outboundTag", "block"))
                    put(JSONObject().put("type", "field").put("ip", JSONArray().put("240.0.0.0/4")).put("outboundTag", "block"))
                })
            })
        }.toString()
    }

    private fun probeWsTls(ep: JSONObject, dialHost: String, timeoutMs: Int = 3500): Long? {
        val vc = ep.optJSONObject("vless") ?: JSONObject()
        val tr = vc.optString("transport", "tcp").lowercase()
        val sec = vc.optString("security", if (ep.optInt("port", 443) == 443) "tls" else "none").lowercase()
        if (tr != "ws" && tr != "httpupgrade") return null
        val origHost = ep.optString("host", "").trim().ifEmpty { return null }
        val port = ep.optInt("port", 443)
        val sni = ep.optString("sni", origHost).ifEmpty { origHost }.trim()
        val hostHdr = vc.optString("host_hdr", sni).ifEmpty { sni }.trim()
        val path = vc.optString("path", "/").ifEmpty { "/" }.trim()
        val t0 = System.currentTimeMillis()
        val raw = Socket()
        return try {
            protect(raw)
            raw.tcpNoDelay = true
            raw.soTimeout = timeoutMs
            raw.connect(InetSocketAddress(dialHost, port), timeoutMs)
            val sock: Socket = if (sec == "tls") {
                val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                    override fun checkClientTrusted(c: Array<X509Certificate>, a: String) {}
                    override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {}
                    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                })
                val ctx = SSLContext.getInstance("TLS").apply { init(null, trustAll, SecureRandom()) }
                val ssl = ctx.socketFactory.createSocket(raw, dialHost, port, true) as SSLSocket
                ssl.sslParameters = SSLParameters().apply { serverNames = listOf(SNIHostName(sni)) }
                ssl.soTimeout = timeoutMs
                ssl.startHandshake()
                ssl
            } else raw
            val keyBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val wsKey = Base64.encodeToString(keyBytes, Base64.NO_WRAP)
            sock.getOutputStream().apply {
                write("GET $path HTTP/1.1\r\nHost: $hostHdr\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: $wsKey\r\nSec-WebSocket-Version: 13\r\n\r\n".toByteArray(Charsets.US_ASCII))
                flush()
            }
            val buf = ByteArray(256)
            val n = sock.getInputStream().read(buf)
            try { sock.close() } catch (_: Exception) {}
            if (n > 0 && String(buf, 0, n, Charsets.ISO_8859_1).contains(" 101 ")) System.currentTimeMillis() - t0 else null
        } catch (_: Exception) {
            try { raw.close() } catch (_: Exception) {}
            null
        }
    }

    private fun verifySocksHttp(port: Int, timeoutMs: Int = 8000): Boolean {
        val goBin = findGoCoreBin()
        if (goBin != null) {
            try {
                val p = ProcessBuilder(goBin, "verify", "127.0.0.1:$port").start()
                if (p.waitFor(timeoutMs.toLong(), TimeUnit.MILLISECONDS)) {
                    return p.exitValue() == 0
                }
                p.destroyForcibly()
            } catch (_: Exception) {}
        }
        return verifySocksHttpKotlin(port, timeoutMs)
    }

    private fun verifySocksHttpKotlin(port: Int, timeoutMs: Int = 8000): Boolean = try {
        Socket().use { s ->
            s.soTimeout = timeoutMs
            s.connect(InetSocketAddress("127.0.0.1", port), 2000)
            val out = s.getOutputStream()
            val inp = s.getInputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00)); out.flush()
            val r = ByteArray(2)
            if (inp.read(r) != 2 || r[0].toInt() != 5 || r[1].toInt() != 0) return false
            val h = "connectivitycheck.gstatic.com".toByteArray(Charsets.US_ASCII)
            val req = ByteArray(4 + 1 + h.size + 2)
            req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 3; req[4] = h.size.toByte()
            System.arraycopy(h, 0, req, 5, h.size)
            req[5 + h.size] = 0; req[6 + h.size] = 80
            out.write(req); out.flush()
            val cr = ByteArray(10)
            if (inp.read(cr) < 2 || cr[1].toInt() != 0) return false
            out.write("GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
            out.flush()
            val buf = ByteArray(64)
            val n = inp.read(buf)
            n > 0 && String(buf, 0, n, Charsets.US_ASCII).startsWith("HTTP/")
        }
    } catch (_: Exception) { false }

    private fun rankCandidates(eps: List<JSONObject>, myGen: Long): List<Pair<JSONObject, String>> {
        val goBin = findGoCoreBin()
        val xrayIdx = eps.mapIndexedNotNull { i, ep -> if (isXrayProto(ep.optString("protocol", "ssh"))) i to ep else null }
        if (goBin != null && xrayIdx.isNotEmpty() && !isCancelled(myGen)) {
            try {
                val reqArr = JSONArray()
                for ((i, ep) in xrayIdx) {
                    val vc = ep.optJSONObject("vless") ?: JSONObject()
                    val origHost = ep.optString("host", "").trim()
                    val sni = ep.optString("sni", origHost).ifEmpty { origHost }.trim()
                    reqArr.put(JSONObject().apply {
                        put("id", i)
                        put("host", origHost)
                        put("port", ep.optInt("port", 443))
                        put("sni", sni)
                        put("host_hdr", vc.optString("host_hdr", sni).ifEmpty { sni }.trim())
                        put("path", vc.optString("path", "/").ifEmpty { "/" }.trim())
                        put("sec", vc.optString("security", "tls").lowercase())
                    })
                }
                log("Moteur Go : test parallèle de ${xrayIdx.size} serveur(s)…")
                val p = ProcessBuilder(goBin, "probe").start()
                p.outputStream.use { it.write(reqArr.toString().toByteArray(Charsets.UTF_8)) }
                val out = p.inputStream.bufferedReader(Charsets.UTF_8).readText().trim()
                if (p.waitFor(8, TimeUnit.SECONDS) && p.exitValue() == 0 && out.startsWith("[")) {
                    val arr = JSONArray(out)
                    val ranked = mutableListOf<Pair<JSONObject, String>>()
                    for (k in 0 until arr.length()) {
                        val o = arr.optJSONObject(k) ?: continue
                        val id = o.optInt("id", -1)
                        val ip = o.optString("ip", "")
                        if (id in eps.indices && ip.isNotEmpty()) ranked.add(eps[id] to ip)
                    }
                    // Append any SSH endpoints after ranked Xray routes
                    for (ep in eps) {
                        if (!isXrayProto(ep.optString("protocol", "ssh"))) {
                            for (ip in resolveCandidateIps(ep.optString("host", "")).take(1)) ranked.add(ep to ip)
                        }
                    }
                    if (ranked.isNotEmpty()) {
                        log("Moteur Go : ${ranked.size} route(s) prête(s) (meilleure : ${arr.optJSONObject(0)?.optLong("ms", 0)} ms)", "ok")
                        return ranked
                    }
                } else {
                    p.destroyForcibly()
                }
            } catch (_: Exception) {}
        }
        val pairs = mutableListOf<Pair<JSONObject, String>>()
        for (ep in eps) {
            val ips = resolveCandidateIps(ep.optString("host", ""))
            for (ip in ips.take(2)) pairs.add(ep to ip)
        }
        if (pairs.size <= 1) return pairs
        log("Analyse rapide de ${pairs.size} route(s)…")
        val pool = Executors.newFixedThreadPool(minOf(6, pairs.size))
        val passed = Collections.synchronizedList(mutableListOf<Pair<Long, Pair<JSONObject, String>>>())
        val futs = pairs.map { pair ->
            pool.submit {
                if (isCancelled(myGen)) return@submit
                val (ep, ip) = pair
                if (isXrayProto(ep.optString("protocol", "ssh"))) {
                    val ms = probeWsTls(ep, ip, 3500)
                    if (ms != null) passed.add(ms to pair)
                } else {
                    passed.add(500L to pair)
                }
            }
        }
        futs.forEach { try { it.get() } catch (_: Exception) {} }
        pool.shutdownNow()
        val sorted = passed.sortedBy { it.first }.map { it.second }
        log("${sorted.size}/${pairs.size} route(s) active(s)", if (sorted.isNotEmpty()) "ok" else "warn")
        return if (sorted.isNotEmpty()) sorted else pairs
    }

    private fun startTun(socksPort: Int): Boolean {
        val builder = Builder()
            .setSession("Devs-Vpn")
            .setMtu(8500)
            .addAddress("198.18.0.1", 24)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("198.18.0.2")
        try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
        val pfd = builder.establish() ?: return false
        tunPfd = pfd
        val cfg = File(filesDir, "hev.yml")
        cfg.writeText(
            """
            tunnel:
              mtu: 8500
              ipv4: 198.18.0.1
            socks5:
              port: $socksPort
              address: 127.0.0.1
              udp: 'udp'
              pipeline: true
            mapdns:
              address: 198.18.0.2
              port: 53
              network: 198.19.0.0
              netmask: 255.255.0.0
              cache-size: 10000
            misc:
              task-stack-size: 81920
              tcp-buffer-size: 524288
              connect-timeout: 6000
              read-write-timeout: 180000
              log-level: error
            """.trimIndent() + "\n"
        )
        return TProxyService.TProxyStartService(cfg.absolutePath, pfd.fd)
    }

    private fun connectFlow(cid: Long, myGen: Long, isReconnect: Boolean) {
        teardown(stopSelfNow = false)
        if (isCancelled(myGen) || manualStop.get()) return
        isConnecting = true
        activeCid = cid
        onState?.invoke()

        try {
            val store = ConfigStore.load(this)
            val arr = store.optJSONArray("configs") ?: JSONArray()
            var entry: JSONObject? = null
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                if (o.optLong("cid") == cid) { entry = o; break }
            }
            if (entry == null) throw IllegalStateException("Configuration introuvable")
            val st = entry.optString("state", "actif")
            if (st == "revoque" || st == "srvdel" || st == "deleted") throw IllegalStateException("Configuration révoquée")
            if (st == "quota") throw IllegalStateException("Quota épuisé")

            val hwid = DevsCrypto.getHwid(this)
            val cfg = DevsCrypto.decryptBlob(entry.getString("blob"), hwid)
            val exp = cfg.optLong("exp", 0L)
            if (exp > 0L && System.currentTimeMillis() / 1000L > exp) throw IllegalStateException("Configuration expirée")
            val gbLim = entry.optDouble("gb", cfg.optDouble("gb", 0.0))
            val usedBase = entry.optLong("used", 0L)
            if (gbLim > 0.0 && usedBase >= (gbLim * 1073741824.0).toLong()) throw IllegalStateException("Quota épuisé")

            activeName = cfg.optString("name", "Devs-Vpn")
            val eps = mutableListOf<JSONObject>()
            val srvArr = cfg.optJSONArray("servers")
            if (srvArr != null && srvArr.length() > 0) {
                for (i in 0 until srvArr.length()) {
                    srvArr.optJSONObject(i)?.let { if (it.optString("host").isNotEmpty()) eps.add(it) }
                }
            }
            if (eps.isEmpty()) eps.add(cfg)

            val mode = engineMode()
            val filteredEps = when (mode) {
                "xray" -> eps.filter { isXrayProto(it.optString("protocol", "ssh")) }
                "ssh" -> eps.filter { !isXrayProto(it.optString("protocol", "ssh")) }
                else -> eps
            }
            val effectiveEps = if (filteredEps.isNotEmpty()) {
                if (mode != "auto") log("Mode forcé : ${mode.uppercase()} (${filteredEps.size} route(s))")
                filteredEps
            } else {
                if (mode != "auto") log("Aucune route ${mode.uppercase()} dans cette config — bascule auto", "warn")
                eps
            }

            currentSocksPort = pickFreeSocksPort()
            activeSocksPort = currentSocksPort
            val candidates = rankCandidates(effectiveEps, myGen)
            if (isCancelled(myGen) || manualStop.get()) return

            var ok = false
            var lastErr = "Aucun serveur joignable"
            for ((idx, pair) in candidates.withIndex()) {
                if (isCancelled(myGen) || manualStop.get()) return
                val (ep, dialHost) = pair
                val proto = ep.optString("protocol", "ssh").lowercase()
                val label = ep.optJSONObject("vless")?.optString("host_hdr")?.ifEmpty { dialHost } ?: dialHost
                log("Essai ${idx + 1}/${candidates.size} : $proto → $label ($dialHost)")
                try {
                    if (isXrayProto(proto)) {
                        val bin = findXrayBin() ?: throw IllegalStateException("Moteur Xray absent")
                        val cfgFile = File(filesDir, "xray.json")
                        cfgFile.writeText(buildXrayConfig(ep, dialHost, currentSocksPort))
                        val pb = ProcessBuilder(bin, "run", "-c", cfgFile.absolutePath).redirectErrorStream(true)
                        pb.environment()["GOGC"] = "80"
                        pb.environment()["GOMEMLIMIT"] = "96MiB"
                        pb.environment()["GODEBUG"] = "tlsmlkem=0"
                        val p = pb.start()
                        xrayProc = p
                        worker.execute {
                            try {
                                p.inputStream.bufferedReader().forEachLine { line ->
                                    val t = line.trim()
                                    if (t.contains("failed", true) || t.contains("error", true) || t.contains("rejected", true)) {
                                        if (!t.contains("deprecated", true)) lastErr = t.take(120)
                                    }
                                }
                            } catch (_: Exception) {}
                        }
                        val deadline = System.currentTimeMillis() + 10000
                        var portUp = false
                        while (System.currentTimeMillis() < deadline && !isCancelled(myGen)) {
                            try {
                                Socket().use { it.connect(InetSocketAddress("127.0.0.1", currentSocksPort), 250) }
                                portUp = true; break
                            } catch (_: Exception) { Thread.sleep(150) }
                        }
                        if (!portUp) throw IllegalStateException("Xray n'a pas démarré : $lastErr")
                        if (!verifySocksHttp(currentSocksPort, 8000)) {
                            throw IllegalStateException("Tunnel sans réponse ($lastErr)")
                        }
                    } else {
                        var tHost = dialHost
                        var tPort = ep.optInt("port", 22)
                        val payload = ep.optString("payload", "")
                        val sni = ep.optString("sni", "")
                        if (payload.isNotEmpty() || sni.isNotEmpty() || ep.optString("mode") == "tcp") {
                            val r = PayloadRelay(this, tHost, tPort, sni, ep.optString("mode", "tcp"), payload) { m, lv -> log(m, lv) }
                            tPort = r.start()
                            tHost = "127.0.0.1"
                            relay = r
                        }
                        val bindAddr = if (shareEnabled()) "0.0.0.0" else "127.0.0.1"
                        val srv = SshSocksServer(this, tHost, tPort, ep.optString("user"), ep.optString("pass"), currentSocksPort, 4, bindAddr)
                        srv.start()
                        sshServer = srv
                    }
                    ok = true
                    activeEngine = if (isXrayProto(proto)) "Xray-core (${proto.uppercase()})" else "SSH-Payload"
                    break
                } catch (e: Exception) {
                    lastErr = e.message ?: e.javaClass.simpleName
                    log("Échec route : $lastErr", "warn")
                    teardownEngine()
                }
            }
            if (!ok) throw IllegalStateException(lastErr)
            if (isCancelled(myGen) || manualStop.get()) return
            if (!startTun(currentSocksPort)) throw IllegalStateException("Impossible d'ouvrir le tunnel TUN (permission refusée ?)")

            acquireWakeLock()
            reconnectAttempt = 0
            isConnecting = false
            isRunning = true
            connectedAt = System.currentTimeMillis()
            rxBytes = 0L
            txBytes = 0L
            startForegroundNotif("Connecté · $activeName")
            log(if (isReconnect) "Reconnecté à $activeName" else "Connecté à $activeName", "ok")
            onState?.invoke()
            startStatsLoop(myGen, cid)
        } catch (e: Exception) {
            val msg = e.message ?: "Erreur de connexion"
            val fatal = msg.contains("introuvable", true) || msg.contains("révoqu", true) || msg.contains("expir", true) || msg.contains("Quota", true) || msg.contains("permission", true)
            log("Erreur : $msg", "err")
            teardown(stopSelfNow = fatal || manualStop.get())
            if (!fatal && autoReconnectEnabled() && !manualStop.get() && reconnectAttempt < 4) {
                reconnectAttempt++
                val delayMs = 1500L * (1L shl (reconnectAttempt - 1))
                log("Nouvel essai automatique ($reconnectAttempt/4) dans ${delayMs / 1000.0} s…", "warn")
                scheduleReconnect(cid, delayMs)
            }
        }
    }

    private fun startStatsLoop(myGen: Long, cid: Long) {
        val t = Thread {
            var lastRx = 0L
            var lastTx = 0L
            var lastTick = System.currentTimeMillis()
            var tickCount = 0
            var idleTicks = 0
            var failedProbes = 0
            var reportedBytes = 0L
            while (!Thread.currentThread().isInterrupted && isRunning && !isCancelled(myGen)) {
                try {
                    Thread.sleep(1000)
                    tickCount++
                    // Fast watchdog: reconnect immediately if underlying process actually died
                    if (tickCount % 5 == 0 && autoReconnectEnabled() && !manualStop.get() && !isEngineAlive()) {
                        log("Tunnel interrompu — reconnexion automatique…", "warn")
                        scheduleReconnect(cid, 600L)
                        break
                    }
                    val st = try { TProxyService.TProxyGetStats() } catch (_: Exception) { null }
                    val now = System.currentTimeMillis()
                    val dt = maxOf(200L, now - lastTick)
                    if (st != null && st.size >= 4) {
                        val tx = st[1]
                        val rx = st[3]
                        downBps = maxOf(0L, (rx - lastRx) * 1000L / dt)
                        upBps = maxOf(0L, (tx - lastTx) * 1000L / dt)
                        if (downBps == 0L && upBps == 0L) idleTicks++ else {
                            idleTicks = 0
                            failedProbes = 0
                        }
                        rxBytes = rx
                        txBytes = tx
                        lastRx = rx
                        lastTx = tx
                        onStats?.invoke(rx, tx, downBps, upBps)
                        if (tickCount % 30 == 0 && (rx + tx) > 0L) {
                            onUsageTick?.invoke(cid, rx + tx)
                        }
                    }
                    // Live panel telemetry, traffic & quota sync (at 3s, then every 5s)
                    if (tickCount == 3 || tickCount % 5 == 0) {
                        val totalNow = rxBytes + txBytes
                        val delta = maxOf(0L, totalNow - reportedBytes)
                        val prevReported = reportedBytes
                        reportedBytes = totalNow
                        worker.execute {
                            val ok = reportPanelSync(cid, delta, isConnected = true)
                            if (!ok) {
                                // Keep unsent delta for the next successful sync
                                reportedBytes = minOf(reportedBytes, prevReported)
                            }
                        }
                    }
                    // Real end-to-end health check when tunnel appears idle (catches dead sockets after signal drop)
                    if (idleTicks >= 12 && tickCount % 12 == 0 && autoReconnectEnabled() && !manualStop.get() && !networkWasLost) {
                        val alive = verifySocksHttp(currentSocksPort, 4500)
                        if (alive) {
                            failedProbes = 0
                        } else {
                            failedProbes++
                            if (failedProbes >= 2) {
                                dnsCache.clear()
                                log("Tunnel muet après perte réseau — reconnexion automatique (Go)…", "warn")
                                scheduleReconnect(cid, 700L, force = true)
                                break
                            }
                        }
                    }
                    lastTick = now
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {}
            }
        }
        t.isDaemon = true
        statsThread = t
        t.start()
    }

    private fun reportPanelSync(cid: Long, deltaBytes: Long, isConnected: Boolean): Boolean {
        val hwid = try { DevsCrypto.getHwid(this) } catch (_: Exception) { return false }
        val ver = try { packageManager.getPackageInfo(packageName, 0).versionName ?: "3.4.9" } catch (_: Exception) { "3.4.9" }
        val payload = JSONObject().apply {
            put("hwid", hwid)
            put("platform", "android")
            put("version", ver)
            put("cid", cid)
            put("used", maxOf(0L, deltaBytes))
            put("connected", isConnected)
            put("device", Build.MODEL ?: "Android")
            put("include_assigned", false)
        }.toString().toByteArray(Charsets.UTF_8)

        val attempts: List<Proxy?> = listOf(
            Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", currentSocksPort)),
            null
        )
        for (proxy in attempts) {
            var conn: HttpURLConnection? = null
            try {
                val url = URL("${DevsCrypto.PANEL_URL}/api/sync")
                conn = (if (proxy != null) url.openConnection(proxy) else url.openConnection()) as HttpURLConnection
                conn.requestMethod = "POST"
                conn.connectTimeout = 6000
                conn.readTimeout = 8000
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(payload) }
                val code = conn.responseCode
                val body = try {
                    (if (code in 200..299) conn.inputStream else conn.errorStream)
                        ?.bufferedReader()?.readText().orEmpty()
                } catch (_: Exception) { "" }
                if (code == 200) {
                    val data = try { JSONObject(body) } catch (_: Exception) { null }
                    if (data != null) {
                        data.optJSONObject("quotas")?.optJSONObject(cid.toString())?.let { q ->
                            onQuotaSync?.invoke(cid, q)
                        }
                    }
                    if (data != null && data.optBoolean("force_disconnect", false)) {
                        val rawErr = data.optString("error", "").trim()
                        val upper = rawErr.uppercase()
                        val humanReason = when {
                            upper.contains("QUOTA") -> "⛔ Quota épuisé — Recharge ou change de config"
                            upper.contains("EXPIR") -> "⛔ Config expirée — Demande un renouvellement"
                            upper.contains("REVOQ") || upper.contains("RÉVOQ") || upper.contains("ANNUL") -> "⛔ Config annulée par le revendeur"
                            upper.contains("SUSPEND") -> "⛔ Compte ou appareil suspendu"
                            rawErr.isNotEmpty() -> "⛔ $rawErr"
                            else -> "⛔ Connexion arrêtée par le serveur"
                        }
                        log(humanReason, "err")
                        onDisconnectReason?.invoke(humanReason)
                        manualStop.set(true)
                        teardown(stopSelfNow = true)
                    }
                    return data?.optBoolean("ok", true) ?: true
                }
                if (code == 403) {
                    val humanReason = "⛔ Appareil bloqué par l'administrateur"
                    log(humanReason, "err")
                    onDisconnectReason?.invoke(humanReason)
                    manualStop.set(true)
                    teardown(stopSelfNow = true)
                    return true
                }
            } catch (_: Exception) {
                // try next route (SOCKS -> direct)
            } finally {
                try { conn?.disconnect() } catch (_: Exception) {}
            }
        }
        return false
    }
}
