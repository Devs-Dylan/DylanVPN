package com.devsdylan.devsvpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.telephony.TelephonyManager
import hev.sockstun.TProxyService
import org.json.JSONObject
import java.io.File
import java.util.Timer
import java.util.TimerTask
import java.util.concurrent.atomic.AtomicLong

class DevsVpnService : VpnService() {

    companion object {
        const val ACTION_CONNECT = "com.devsdylan.devsvpn.CONNECT"
        const val ACTION_DISCONNECT = "com.devsdylan.devsvpn.DISCONNECT"
        const val EXTRA_CID = "cid"
        const val SOCKS_PORT = 10808

        @Volatile var isRunning = false
        @Volatile var activeCid: Long? = null
        @Volatile var activeName: String = ""
        @Volatile var connectedAt: Long = 0L
        @Volatile var rxBytes: Long = 0L
        @Volatile var txBytes: Long = 0L
        @Volatile var downBps: Long = 0L
        @Volatile var upBps: Long = 0L
        @Volatile var engineMode: String = "auto"

        var onLog: ((String, String) -> Unit)? = null
        var onStateChange: ((Boolean, Long?, String) -> Unit)? = null
        var onStatsTick: (() -> Unit)? = null
    }

    private var tunFd: ParcelFileDescriptor? = null
    private var relay: PayloadRelay? = null
    private var sshSocks: SshSocksServer? = null
    private var xrayProc: Process? = null
    private var statsTimer: Timer? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private val stateLock = Any()
    private val connectGen = AtomicLong(0L)
    @Volatile private var manualDisconnect = false
    @Volatile private var retryAttempt = 0
    @Volatile private var preferBackup = false
    @Volatile private var activeIsBackup = false
    private var lastRx = 0L
    private var lastTx = 0L

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                manualDisconnect = true
                connectGen.incrementAndGet()
                disconnect(notify = true)
                log("Déconnecté", "info")
                stopForegroundCompat()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val cid = intent.getLongExtra(EXTRA_CID, -1L)
                if (cid > 0) {
                    manualDisconnect = false
                    retryAttempt = 0
                    preferBackup = false
                    activeIsBackup = false
                    val myGen = connectGen.incrementAndGet()
                    val notif = buildNotif("Connexion en cours...")
                    if (Build.VERSION.SDK_INT >= 34) {
                        startForeground(1, notif, android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
                    } else {
                        startForeground(1, notif)
                    }
                    Thread { connect(cid, myGen) }.start()
                }
            }
        }
        return START_NOT_STICKY
    }

    private fun stopForegroundCompat() {
        try {
            if (Build.VERSION.SDK_INT >= 24) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        } catch (_: Exception) {}
    }

    private fun isCancelled(myGen: Long): Boolean = manualDisconnect || connectGen.get() != myGen

    private fun detectCarrier(): String {
        return try {
            val cm = getSystemService(ConnectivityManager::class.java)
            val net = cm?.activeNetwork ?: return "all"
            val nc = cm.getNetworkCapabilities(net) ?: return "all"
            if (!nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return "all"
            val tm = getSystemService(TelephonyManager::class.java)
            val op = ((tm?.networkOperatorName ?: "") + " " + (tm?.simOperatorName ?: "")).lowercase()
            when {
                op.contains("orange") -> "orange"
                op.contains("mtn") -> "mtn"
                op.contains("camtel") -> "camtel"
                else -> "all"
            }
        } catch (_: Exception) { "all" }
    }

    private fun scanActiveNetwork(): String {
        val cm = getSystemService(ConnectivityManager::class.java)
        val net = cm?.activeNetwork
            ?: throw IllegalStateException("Aucun réseau actif détecté (activez Wi-Fi ou Données mobiles)")
        val nc = cm.getNetworkCapabilities(net)
            ?: throw IllegalStateException("Réseau indisponible")
        val lp = cm.getLinkProperties(net)
        val kind = when {
            nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                val tm = getSystemService(TelephonyManager::class.java)
                val op = try { tm?.networkOperatorName?.trim().orEmpty() } catch (_: Exception) { "" }
                if (op.isNotEmpty()) "Cellulaire ($op)" else "Cellulaire"
            }
            nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi / Modem"
            nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Modem / Ethernet"
            else -> "Réseau actif"
        }
        val iface = lp?.interfaceName ?: "iface"
        val ip4 = lp?.linkAddresses?.firstOrNull { it.address is java.net.Inet4Address }?.address?.hostAddress ?: "—"
        val dns = lp?.dnsServers?.firstOrNull { it is java.net.Inet4Address }?.hostAddress ?: "—"
        return "$kind · $iface · IP $ip4 · DNS $dns"
    }

    private fun log(msg: String, lvl: String = "info") {
        val cb = onLog
        if (cb != null) cb.invoke(msg, lvl) else android.util.Log.d("DevsVpn", "[$lvl] $msg")
    }

    private fun epKey(ep: JSONObject): String =
        "${ep.optString("protocol", "ssh")}:${ep.optString("host", "")}:${ep.optInt("port", 22)}:${ep.optString("user", "")}"

    private fun findXrayBinary(): String? {
        val f = File(applicationInfo.nativeLibraryDir, "libxray.so")
        return if (f.exists() && f.canExecute()) f.absolutePath else null
    }

    private fun isProcAlive(p: Process?): Boolean {
        if (p == null) return false
        return try { p.exitValue(); false } catch (_: IllegalThreadStateException) { true }
    }

    private fun buildXrayConfig(ep: JSONObject, socksPort: Int): String {
        val vc = ep.optJSONObject("vless") ?: JSONObject()
        val uuid = vc.optString("uuid", ep.optString("user", "")).trim()
        val port = ep.optInt("port", 443)
        val security = vc.optString("security", if (port == 443) "tls" else "none").lowercase()
        val transport = vc.optString("transport", "tcp").lowercase()
        val host = ep.optString("host", "").trim()
        val sni = ep.optString("sni", host).ifEmpty { host }.trim()
        val netType = if (transport in listOf("tcp", "ws", "grpc")) transport else "tcp"

        val stream = JSONObject().apply {
            put("network", netType)
            put("security", if (security == "tls") "tls" else "none")
            if (security == "tls") {
                put("tlsSettings", JSONObject().apply {
                    put("serverName", sni)
                    put("allowInsecure", true)
                    val alpnRaw = vc.optString("alpn", "").trim()
                    if (alpnRaw.isNotEmpty()) {
                        val arr = org.json.JSONArray()
                        alpnRaw.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.put(it) }
                        if (arr.length() > 0) put("alpn", arr)
                    } else if (netType == "ws" || netType == "httpupgrade") {
                        put("alpn", org.json.JSONArray().put("http/1.1"))
                    }
                })
            }
            if (netType == "ws") {
                put("wsSettings", JSONObject().apply {
                    put("path", vc.optString("path", "/").ifEmpty { "/" })
                    put("headers", JSONObject().put("Host", vc.optString("host_hdr", sni).ifEmpty { sni }))
                })
            } else if (netType == "grpc") {
                put("grpcSettings", JSONObject().apply {
                    put("serviceName", vc.optString("path", ""))
                })
            }
        }
        val root = JSONObject().apply {
            put("log", JSONObject().put("loglevel", "warning"))
            put("inbounds", org.json.JSONArray().put(JSONObject().apply {
                put("listen", "127.0.0.1")
                put("port", socksPort)
                put("protocol", "socks")
                put("settings", JSONObject().put("udp", true))
            }))
            put("outbounds", org.json.JSONArray().put(JSONObject().apply {
                put("protocol", "vless")
                put("settings", JSONObject().put("vnext", org.json.JSONArray().put(JSONObject().apply {
                    put("address", host)
                    put("port", port)
                    put("users", org.json.JSONArray().put(JSONObject().apply {
                        put("id", uuid)
                        put("encryption", vc.optString("encryption", "none").ifEmpty { "none" })
                    }))
                })))
                put("streamSettings", stream)
            }))
        }
        return root.toString()
    }

    private fun startXrayOnPort(ep: JSONObject, socksPort: Int, cfgName: String): Process {
        val bin = findXrayBinary() ?: throw IllegalStateException("Binaire Xray-core introuvable")
        val cfgFile = File(filesDir, cfgName)
        cfgFile.writeText(buildXrayConfig(ep, socksPort))
        val proc = ProcessBuilder(bin, "run", "-c", cfgFile.absolutePath)
            .redirectErrorStream(true)
            .start()
        val deadline = System.currentTimeMillis() + 10000L
        while (System.currentTimeMillis() < deadline) {
            if (!isProcAlive(proc)) throw IllegalStateException("Xray-core arrêté")
            try {
                java.net.Socket().use { s ->
                    s.connect(java.net.InetSocketAddress("127.0.0.1", socksPort), 400)
                }
                return proc
            } catch (_: Exception) {
                try { Thread.sleep(150) } catch (_: Exception) { break }
            }
        }
        try { proc.destroyForcibly() } catch (_: Exception) {}
        throw IllegalStateException("Timeout démarrage Xray-core")
    }

    private fun rankAllEndpoints(endpoints: List<Pair<Boolean, JSONObject>>, myGen: Long): List<JSONObject> {
        if (endpoints.isEmpty() || isCancelled(myGen)) return emptyList()
        log("🔍 Test de tous les serveurs (${endpoints.size})...", "info")
        val pool = java.util.concurrent.Executors.newFixedThreadPool(minOf(8, endpoints.size))
        val passed = java.util.Collections.synchronizedList(mutableListOf<Pair<Long, JSONObject>>())
        val futures = endpoints.mapIndexed { idx, (_, ep) ->
            pool.submit {
                if (isCancelled(myGen)) return@submit
                val epHost = ep.optString("host", "")
                val epPort = ep.optInt("port", 22)
                val epUser = ep.optString("user", "")
                val epPass = ep.optString("pass", "")
                val epPayload = ep.optString("payload", "")
                val epSni = ep.optString("sni", "")
                val epMode = ep.optString("mode", "tcp")
                var tmpRelay: PayloadRelay? = null
                var tmpXray: Process? = null
                try {
                    if (ep.optString("protocol", "ssh") == "vless") {
                        val t0 = System.currentTimeMillis()
                        tmpXray = startXrayOnPort(ep, 10820 + idx, "xray-probe-$idx.json")
                        passed.add(Pair(System.currentTimeMillis() - t0, ep))
                        return@submit
                    }
                    var targetHost = epHost
                    var targetPort = epPort
                    if (epPayload.isNotEmpty() || epSni.isNotEmpty() || epMode == "tcp") {
                        val r = PayloadRelay(this, epHost, epPort, epSni, epMode, epPayload) { m, _ ->
                            android.util.Log.w("DevsVpn", "ProbeRelay[$idx]: $m")
                        }
                        targetPort = r.start()
                        targetHost = "127.0.0.1"
                        tmpRelay = r
                    }
                    val ms = SshSocksServer.probe(this, targetHost, targetPort, epUser, epPass, 10000)
                    passed.add(Pair(ms, ep))
                } catch (e: Exception) {
                    android.util.Log.w("DevsVpn", "Probe[$idx] fail: ${e.javaClass.simpleName}: ${e.message}")
                } finally {
                    try { tmpXray?.destroyForcibly() } catch (_: Exception) {}
                    try { tmpRelay?.stop() } catch (_: Exception) {}
                }
            }
        }
        for (f in futures) {
            if (isCancelled(myGen)) break
            try { f.get() } catch (_: Exception) {}
        }
        pool.shutdownNow()
        val sorted = passed.sortedBy { it.first }.map { it.second }
        log("📊 Classement : ${sorted.size}/${endpoints.size} serveur(s) actif(s)", if (sorted.isNotEmpty()) "ok" else "warn")
        return sorted
    }

    private fun connect(cid: Long, myGen: Long) {
        if (isCancelled(myGen)) return
        disconnect(notify = false)
        if (isCancelled(myGen)) return
        try {
            val store = ConfigStore.load(this)
            val arr = store.optJSONArray("configs")
            var blob: String? = null
            var entryObj: JSONObject? = null
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    if (o.optLong("cid") == cid) {
                        blob = o.optString("blob", "")
                        entryObj = o
                        break
                    }
                }
            }
            if (blob.isNullOrEmpty()) throw IllegalStateException("Configuration introuvable")
            val stLocal = entryObj?.optString("state", "actif") ?: "actif"
            if (stLocal == "revoque" || stLocal == "srvdel" || stLocal == "deleted") {
                throw IllegalStateException("Configuration révoquée ou supprimée")
            }
            if (stLocal == "quota") {
                throw IllegalStateException("Quota épuisé pour cette configuration")
            }
            val cfg = DevsCrypto.decryptBlob(blob, DevsCrypto.getHwid(this))
            val expTs = cfg.optLong("exp", 0L)
            if (expTs > 0L && (System.currentTimeMillis() / 1000L) > expTs) {
                throw IllegalStateException("Configuration expirée")
            }
            val gbLim = entryObj?.optDouble("gb", cfg.optDouble("gb", 0.0)) ?: 0.0
            val usedLocal = entryObj?.optLong("used", 0L) ?: 0L
            if (gbLim > 0.0 && usedLocal >= (gbLim * 1073741824.0).toLong()) {
                throw IllegalStateException("Quota épuisé pour cette configuration")
            }
            val name = cfg.optString("name", "Devs-Vpn")
            val endpoints = mutableListOf<Pair<Boolean, JSONObject>>()
            val srvArr = cfg.optJSONArray("servers")
            if (srvArr != null && srvArr.length() > 0) {
                for (i in 0 until srvArr.length()) {
                    val epObj = srvArr.optJSONObject(i)
                    if (epObj != null && epObj.optString("host", "").isNotEmpty()) {
                        endpoints.add(Pair(i > 0, epObj))
                    }
                }
            }
            if (endpoints.isEmpty()) {
                endpoints.add(Pair(false, cfg))
                val backupObj = cfg.optJSONObject("backup")
                if (backupObj != null && backupObj.optString("host", "").isNotEmpty()) {
                    endpoints.add(Pair(true, backupObj))
                }
            }
            scanActiveNetwork()
            val eng = engineMode
            val engEps = if (eng == "ssh" || eng == "vless") {
                val f = endpoints.filter { (_, ep) -> ep.optString("protocol", "ssh").lowercase() == eng }
                if (f.isEmpty()) throw IllegalStateException(if (eng == "vless") "Aucun serveur Xray-core (VLESS) disponible" else "Aucun serveur SSH disponible")
                log("⚙️ Moteur : ${if (eng == "vless") "Xray-core" else "SSH"} (${f.size} serveur(s))", "info")
                f
            } else endpoints
            val detectedCarrier = detectCarrier()
            val poolEps = if (detectedCarrier != "all") {
                val matched = engEps.filter { (_, ep) ->
                    val c = ep.optString("carrier", "all").lowercase()
                    c == detectedCarrier || c == "all" || c.isEmpty()
                }
                if (matched.isNotEmpty()) {
                    log("📡 Opérateur détecté : ${detectedCarrier.uppercase()} (${matched.size} serveur(s))", "info")
                    matched
                } else engEps
            } else engEps

            val rankedArr = entryObj?.optJSONArray("rankedEps")
            val activeEps = mutableListOf<Pair<Boolean, JSONObject>>()
            if (rankedArr != null && rankedArr.length() > 0) {
                val byKey = poolEps.associateBy { epKey(it.second) }
                for (i in 0 until rankedArr.length()) {
                    val k = rankedArr.optString(i, "")
                    val foundEp = byKey[k]
                    if (foundEp != null) activeEps.add(Pair(activeEps.isNotEmpty(), foundEp.second))
                }
            }
            if (activeEps.isEmpty() && poolEps.size > 1) {
                val ranked = rankAllEndpoints(poolEps, myGen)
                if (isCancelled(myGen)) return
                if (ranked.isNotEmpty()) {
                    val newArr = org.json.JSONArray()
                    for (rEp in ranked) {
                        newArr.put(epKey(rEp))
                        activeEps.add(Pair(activeEps.isNotEmpty(), rEp))
                    }
                    entryObj?.put("rankedEps", newArr)
                    ConfigStore.save(this, store)
                }
            }
            if (activeEps.isEmpty()) {
                activeEps.addAll(poolEps)
            }
            if (preferBackup && activeEps.size > 1) {
                val first = activeEps[0]
                activeEps[0] = activeEps[1]
                activeEps[1] = first
            }

            log("Connexion en cours...", "info")

            var connectedSsh: SshSocksServer? = null
            var lastEpErr: Exception? = null
            var attemptList: List<Pair<Boolean, JSONObject>> = activeEps
            var didReRank = (rankedArr == null || rankedArr.length() == 0)

            while (true) {
                for (idx in attemptList.indices) {
                    if (isCancelled(myGen)) return
                    val (isBk, ep) = attemptList[idx]
                    val epHost = ep.optString("host", "")
                    val epPort = ep.optInt("port", 22)
                    val epUser = ep.optString("user", "")
                    val epPass = ep.optString("pass", "")
                    val epPayload = ep.optString("payload", "")
                    val epSni = ep.optString("sni", "")
                    val epMode = ep.optString("mode", "tcp")
                    if (idx > 0) {
                        log("🔄 Basculement sur le serveur de secours...", "warn")
                    }
                    try {
                        try { sshSocks?.stop() } catch (_: Exception) {}
                        sshSocks = null
                        try { xrayProc?.destroyForcibly() } catch (_: Exception) {}
                        xrayProc = null
                        try { relay?.stop() } catch (_: Exception) {}
                        relay = null

                        if (ep.optString("protocol", "ssh") == "vless") {
                            val xp = startXrayOnPort(ep, SOCKS_PORT, "xray-active.json")
                            xrayProc = xp
                            connectedSsh = null
                            activeIsBackup = isBk
                            break
                        }

                        var targetHost = epHost
                        var targetPort = epPort
                        if (epPayload.isNotEmpty() || epSni.isNotEmpty() || epMode == "tcp") {
                            val r = PayloadRelay(this, epHost, epPort, epSni, epMode, epPayload) { m, _ ->
                                android.util.Log.w("DevsVpn", "Relay[$idx]: $m")
                            }
                            targetPort = r.start()
                            targetHost = "127.0.0.1"
                            relay = r
                        }

                        val ssh = SshSocksServer(this, targetHost, targetPort, epUser, epPass, SOCKS_PORT)
                        ssh.start()
                        sshSocks = ssh
                        connectedSsh = ssh
                        activeIsBackup = isBk
                        break
                    } catch (epEx: Exception) {
                        lastEpErr = epEx
                        android.util.Log.w("DevsVpn", "EP[$idx] err: ${epEx.javaClass.simpleName}: ${epEx.message}")
                        try { sshSocks?.stop() } catch (_: Exception) {}
                        sshSocks = null
                        try { relay?.stop() } catch (_: Exception) {}
                        relay = null
                    }
                }
                if (connectedSsh != null || xrayProc != null || didReRank || endpoints.size <= 1) {
                    break
                }
                // All ranked servers failed: clear ranking and re-test all servers from panel
                didReRank = true
                log("🔄 Serveurs du classement indisponibles — nouveau test complet...", "warn")
                val freshRanked = rankAllEndpoints(endpoints, myGen)
                if (isCancelled(myGen)) return
                if (freshRanked.isEmpty()) break
                val newArr = org.json.JSONArray()
                val nextList = mutableListOf<Pair<Boolean, JSONObject>>()
                for (rEp in freshRanked) {
                    newArr.put(epKey(rEp))
                    nextList.add(Pair(nextList.isNotEmpty(), rEp))
                }
                entryObj?.put("rankedEps", newArr)
                ConfigStore.save(this, store)
                attemptList = nextList
            }
            if (connectedSsh == null && xrayProc == null) {
                throw (lastEpErr ?: IllegalStateException("Impossible de joindre les serveurs"))
            }
            if (isCancelled(myGen)) {
                disconnect(notify = false)
                return
            }

            val builder = Builder()
                .setSession("Devs-Vpn")
                .setMtu(8500)
                .addAddress("10.8.0.2", 24)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("198.18.0.2")
            if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
            try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
            val fd = builder.establish() ?: throw IllegalStateException("Impossible de créer l'interface TUN")
            if (isCancelled(myGen)) {
                try { fd.close() } catch (_: Exception) {}
                disconnect(notify = false)
                return
            }
            tunFd = fd

            val ymlFile = File(filesDir, "hev-tunnel.yml")
            ymlFile.writeText(
                "tunnel:\n  mtu: 8500\n" +
                "socks5:\n  port: $SOCKS_PORT\n  address: '127.0.0.1'\n  udp: 'udp'\n  pipeline: true\n" +
                "mapdns:\n  address: 198.18.0.2\n  port: 53\n  network: 240.0.0.0\n  netmask: 240.0.0.0\n  cache-size: 10000\n" +
                "misc:\n  task-stack-size: 81920\n  tcp-buffer-size: 131072\n  connect-timeout: 10000\n  tcp-read-write-timeout: 300000\n  limit-nofile: 65535\n"
            )
            val tStarted = TProxyService.TProxyStartService(ymlFile.absolutePath, fd.fd)
            if (!tStarted) {
                try { fd.close() } catch (_: Exception) {}
                tunFd = null
                throw IllegalStateException("Échec démarrage TUN natif (TProxyService)")
            }
            // Wait briefly for native tunnel thread to report running
            var waitNative = 0
            while (!TProxyService.TProxyIsRunning() && waitNative < 500) {
                if (isCancelled(myGen)) {
                    disconnect(notify = false)
                    return
                }
                try { Thread.sleep(25) } catch (_: Exception) { break }
                waitNative += 25
            }

            isRunning = true
            retryAttempt = 0
            activeCid = cid
            activeName = name
            connectedAt = System.currentTimeMillis()
            rxBytes = 0L; txBytes = 0L; lastRx = 0L; lastTx = 0L
            try {
                val pm = getSystemService(PowerManager::class.java)
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "DevsVpn:TunnelLock").apply {
                    setReferenceCounted(false)
                    acquire(12 * 3600 * 1000L)
                }
            } catch (_: Exception) {}
            store.put("activeCid", cid)
            ConfigStore.save(this, store)

            val nm = getSystemService(NotificationManager::class.java)
            nm.notify(1, buildNotif("Connecté · $name"))
            onStateChange?.invoke(true, cid, name)
            log("✅ Connecté", "ok")

            var deadTicks = 0
            statsTimer = Timer().apply {
                scheduleAtFixedRate(object : TimerTask() {
                    override fun run() {
                        if (!isRunning || isCancelled(myGen)) return
                        val backendAlive = (sshSocks?.isAlive() == true) || isProcAlive(xrayProc)
                        if (!backendAlive || !TProxyService.TProxyIsRunning()) {
                            deadTicks += 1
                            if (deadTicks < 2) return
                            val retryCid = activeCid
                            if (!manualDisconnect && retryCid != null) {
                                scheduleReconnect(retryCid, "Coupure détectée", myGen)
                            } else {
                                log("Déconnecté", "info")
                                disconnect(notify = true)
                                stopForegroundCompat()
                                stopSelf()
                            }
                            return
                        }
                        deadTicks = 0
                        try {
                            var curTx = sshSocks?.txCounter?.get() ?: 0L
                            var curRx = sshSocks?.rxCounter?.get() ?: 0L
                            val st = TProxyService.TProxyGetStats()
                            if (st != null && st.size >= 4) {
                                curTx = maxOf(curTx, st[1])
                                curRx = maxOf(curRx, st[3])
                            }
                            txBytes = curTx
                            rxBytes = curRx
                            downBps = maxOf(0L, rxBytes - lastRx)
                            upBps = maxOf(0L, txBytes - lastTx)
                            lastRx = rxBytes
                            lastTx = txBytes
                            if (gbLim > 0.0 && (usedLocal + txBytes + rxBytes) >= (gbLim * 1073741824.0).toLong()) {
                                log("⛔ Quota épuisé — déconnexion et blocage automatique", "err")
                                manualDisconnect = true
                                try {
                                    val stJson = ConfigStore.load(this@DevsVpnService)
                                    val cArr = stJson.optJSONArray("configs")
                                    if (cArr != null) {
                                        for (i in 0 until cArr.length()) {
                                            val co = cArr.getJSONObject(i)
                                            if (co.optLong("cid") == cid) {
                                                co.put("used", usedLocal + txBytes + rxBytes)
                                                co.put("state", "quota")
                                                break
                                            }
                                        }
                                        ConfigStore.save(this@DevsVpnService, stJson)
                                    }
                                } catch (_: Exception) {}
                                disconnect(notify = true)
                                stopForegroundCompat()
                                stopSelf()
                                return
                            }
                            onStatsTick?.invoke()
                        } catch (_: Exception) {}
                    }
                }, 1000L, 1000L)
            }
        } catch (e: Exception) {
            if (isCancelled(myGen)) {
                disconnect(notify = false)
                return
            }
            val msg = e.message ?: ""
            val isAuthErr = msg.contains("Auth fail", true) || msg.contains("Permission denied", true) ||
                msg.contains("introuvable", true) || msg.contains("expir", true) ||
                msg.contains("révoqu", true) || msg.contains("épuis", true)
            val isNetErr = msg.contains("Aucun réseau", true) || msg.contains("Réseau indisponible", true)
            val cleanErr = when {
                isNetErr -> "En attente du réseau..."
                msg.contains("expir", true) -> "Abonnement expiré"
                msg.contains("révoqu", true) -> "Configuration révoquée"
                msg.contains("épuis", true) -> "Quota épuisé"
                msg.contains("introuvable", true) -> "Configuration introuvable"
                else -> "Erreur de connexion"
            }
            log("❌ $cleanErr", if (isNetErr) "warn" else "err")
            if (!manualDisconnect && !isAuthErr && (isNetErr || retryAttempt < 30)) {
                scheduleReconnect(cid, if (isNetErr) "Réseau instable" else "Reconnexion", myGen, waitForNetwork = isNetErr)
            } else {
                retryAttempt = 0
                disconnect(notify = true)
                stopForegroundCompat()
                stopSelf()
            }
        }
    }

    private fun hasActiveNetwork(): Boolean {
        return try {
            val cm = getSystemService(ConnectivityManager::class.java)
            val net = cm?.activeNetwork ?: return false
            cm.getNetworkCapabilities(net) != null
        } catch (_: Exception) { false }
    }

    private fun scheduleReconnect(cid: Long, reason: String, expectedGen: Long, waitForNetwork: Boolean = false) {
        if (isCancelled(expectedGen)) return
        if (!waitForNetwork) retryAttempt += 1
        preferBackup = !activeIsBackup
        val delays = longArrayOf(1500L, 3000L, 5000L, 8000L, 10000L, 12000L, 15000L)
        val waitMs = delays[minOf(maxOf(0, retryAttempt - 1), delays.lastIndex)]
        if (waitForNetwork) {
            log("⚠️ $reason — attente du retour réseau...", "warn")
        } else {
            log("⚠️ $reason — reconnexion (${retryAttempt}/30) dans ${waitMs / 1000.0}s...", "warn")
        }
        disconnect(notify = true)
        Thread {
            if (waitForNetwork) {
                var waited = 0
                while (!isCancelled(expectedGen) && !hasActiveNetwork() && waited < 120000) {
                    try { Thread.sleep(2000) } catch (_: Exception) { break }
                    waited += 2000
                }
                if (!isCancelled(expectedGen)) {
                    try { Thread.sleep(1000) } catch (_: Exception) {}
                }
            } else {
                try { Thread.sleep(waitMs) } catch (_: Exception) {}
            }
            if (!isCancelled(expectedGen)) connect(cid, expectedGen)
        }.start()
    }

    private fun disconnect(notify: Boolean = true) {
        synchronized(stateLock) {
            statsTimer?.cancel(); statsTimer = null
            try { if (wakeLock?.isHeld == true) wakeLock?.release() } catch (_: Exception) {}
            wakeLock = null
            try {
                if (TProxyService.TProxyIsRunning()) {
                    TProxyService.TProxyStopService()
                    var w = 0
                    while (TProxyService.TProxyIsRunning() && w < 600) {
                        try { Thread.sleep(40) } catch (_: Exception) { break }
                        w += 40
                    }
                }
            } catch (_: Exception) {}
            try { tunFd?.close() } catch (_: Exception) {}
            tunFd = null
            try { sshSocks?.stop() } catch (_: Exception) {}
            sshSocks = null
            try { xrayProc?.destroyForcibly() } catch (_: Exception) {}
            xrayProc = null
            try { relay?.stop() } catch (_: Exception) {}
            relay = null
            isRunning = false
            connectedAt = 0L
            downBps = 0L; upBps = 0L
        }
        if (notify) onStateChange?.invoke(false, null, "")
    }

    private fun buildNotif(text: String): Notification {
        val chanId = "devs_vpn_channel"
        if (Build.VERSION.SDK_INT >= 26) {
            val ch = NotificationChannel(chanId, "Devs-Vpn Tunnel", NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
        }
        val pi = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, chanId) else Notification.Builder(this)
        return b.setContentTitle("Devs-Vpn")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }

    override fun onRevoke() {
        manualDisconnect = true
        connectGen.incrementAndGet()
        disconnect(notify = true)
        stopForegroundCompat()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        manualDisconnect = true
        connectGen.incrementAndGet()
        disconnect(notify = true)
        stopForegroundCompat()
        super.onDestroy()
    }
}
