package com.devsdylan.devsvpn

import android.net.VpnService
import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import com.jcraft.jsch.SocketFactory
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Properties
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class SshSocksServer(
    private val vpn: VpnService,
    private val host: String,
    private val port: Int,
    private val user: String,
    private val pass: String,
    private val socksPort: Int = 10808,
    private val sessionPoolSize: Int = 4,
    private val bindAddr: String = "127.0.0.1"
) {
    private val sessions = CopyOnWriteArrayList<Session>()
    private val rr = AtomicInteger(0)
    private var server: ServerSocket? = null
    private val pool = Executors.newCachedThreadPool()
    val rxCounter = AtomicLong(0L)
    val txCounter = AtomicLong(0L)
    @Volatile private var running = false

    companion object {
        fun probe(vpn: VpnService, host: String, port: Int, user: String, pass: String, timeoutMs: Int = 10000): Long {
            val t0 = System.currentTimeMillis()
            val jsch = JSch()
            val s = jsch.getSession(user, host, port)
            s.setPassword(pass)
            val cfg = Properties()
            cfg["StrictHostKeyChecking"] = "no"
            cfg["Compression"] = "none"
            cfg["cipher.s2c"] = "aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com,aes256-ctr"
            cfg["cipher.c2s"] = "aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com,aes256-ctr"
            s.setConfig(cfg)
            s.setSocketFactory(object : SocketFactory {
                override fun createSocket(h: String, p: Int): Socket {
                    val sock = Socket()
                    if (h != "127.0.0.1" && h != "localhost") vpn.protect(sock)
                    sock.tcpNoDelay = true
                    sock.connect(InetSocketAddress(h, p), timeoutMs)
                    sock.soTimeout = timeoutMs
                    return sock
                }
                override fun getInputStream(socket: Socket): InputStream = socket.getInputStream()
                override fun getOutputStream(socket: Socket): OutputStream = socket.getOutputStream()
            })
            try {
                s.connect(timeoutMs)
                return System.currentTimeMillis() - t0
            } finally {
                try { s.disconnect() } catch (_: Exception) {}
            }
        }
    }

    private fun openSession(connectTimeoutMs: Int = 15000): Session {
        val jsch = JSch()
        val s = jsch.getSession(user, host, port)
        s.setPassword(pass)
        val cfg = Properties()
        cfg["StrictHostKeyChecking"] = "no"
        cfg["Compression"] = "none"
        cfg["cipher.s2c"] = "aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com,aes256-ctr"
        cfg["cipher.c2s"] = "aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com,aes256-ctr"
        s.setConfig(cfg)
        s.setServerAliveInterval(20000)
        s.setServerAliveCountMax(4)
        s.setSocketFactory(object : SocketFactory {
            override fun createSocket(h: String, p: Int): Socket {
                val sock = Socket()
                if (h != "127.0.0.1" && h != "localhost") vpn.protect(sock)
                sock.tcpNoDelay = true
                sock.keepAlive = true
                sock.receiveBufferSize = 1048576
                sock.sendBufferSize = 1048576
                sock.connect(InetSocketAddress(h, p), 12000)
                sock.soTimeout = 0
                return sock
            }
            override fun getInputStream(socket: Socket): InputStream = socket.getInputStream()
            override fun getOutputStream(socket: Socket): OutputStream = socket.getOutputStream()
        })
        s.connect(connectTimeoutMs)
        return s
    }

    private fun pickSession(): Session? {
        val alive = sessions.filter { it.isConnected }
        if (alive.isEmpty()) return null
        val idx = (rr.getAndIncrement() and Int.MAX_VALUE) % alive.size
        return alive[idx]
    }

    fun start() {
        // Connecte d'abord la session principale (démarrage rapide)
        val first = openSession(15000)
        sessions.add(first)

        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress(InetAddress.getByName(bindAddr), socksPort), 128)
        server = ss
        running = true
        pool.execute {
            while (running) {
                try {
                    val client = ss.accept()
                    pool.execute { handleSocks(client) }
                } catch (_: Exception) {
                    if (running) break
                }
            }
        }
        // Ouvre les sessions SSH parallèles en arrière-plan (évite le blocage mutuel YouTube/TikTok/WhatsApp)
        val extras = (sessionPoolSize - 1).coerceAtLeast(0)
        for (i in 0 until extras) {
            pool.execute {
                try {
                    Thread.sleep(350L * (i + 1))
                    if (!running) return@execute
                    val ex = openSession(12000)
                    if (!running) {
                        try { ex.disconnect() } catch (_: Exception) {}
                        return@execute
                    }
                    sessions.add(ex)
                    android.util.Log.i("DevsVpn", "SSH pool session #${i + 2} prête (total=${sessions.count { it.isConnected }})")
                } catch (e: Exception) {
                    android.util.Log.w("DevsVpn", "SSH pool extra #${i + 2} skipped: ${e.message}")
                }
            }
        }
        // Watchdog léger : remplace automatiquement toute session SSH tombée pour rester à 4/4
        pool.execute {
            while (running) {
                try {
                    Thread.sleep(15000L)
                } catch (_: InterruptedException) {
                    break
                }
                if (!running) break
                try {
                    sessions.removeAll { !it.isConnected }
                    val missing = sessionPoolSize - sessions.size
                    if (missing > 0 && running) {
                        for (k in 0 until missing) {
                            if (!running) break
                            try {
                                val ns = openSession(12000)
                                if (!running) {
                                    try { ns.disconnect() } catch (_: Exception) {}
                                    break
                                }
                                sessions.add(ns)
                                android.util.Log.i("DevsVpn", "SSH pool auto-refill OK (total=${sessions.count { it.isConnected }})")
                            } catch (_: Exception) {
                                break
                            }
                        }
                    }
                } catch (_: Exception) {}
            }
        }
    }

    fun isAlive(): Boolean = running && sessions.any { it.isConnected }

    fun stop() {
        running = false
        try { server?.close() } catch (_: Exception) {}
        for (s in sessions) {
            try { s.disconnect() } catch (_: Exception) {}
        }
        sessions.clear()
        pool.shutdownNow()
    }

    private fun handleSocks(client: Socket) {
        var ch: ChannelDirectTCPIP? = null
        try {
            client.tcpNoDelay = true
            client.receiveBufferSize = 1048576
            client.sendBufferSize = 1048576
            val inp = DataInputStream(client.getInputStream())
            val out = client.getOutputStream()

            val ver = inp.readUnsignedByte()
            if (ver != 5) return
            val nMethods = inp.readUnsignedByte()
            val methods = ByteArray(nMethods)
            inp.readFully(methods)
            out.write(byteArrayOf(5, 0))
            out.flush()

            val v2 = inp.readUnsignedByte()
            val cmd = inp.readUnsignedByte()
            inp.readUnsignedByte() // rsv
            val atyp = inp.readUnsignedByte()
            if (v2 != 5 || cmd != 1) {
                out.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0))
                out.flush()
                return
            }
            val destHost = when (atyp) {
                1 -> {
                    val b = ByteArray(4); inp.readFully(b)
                    InetAddress.getByAddress(b).hostAddress ?: ""
                }
                3 -> {
                    val len = inp.readUnsignedByte()
                    val b = ByteArray(len); inp.readFully(b)
                    String(b, Charsets.UTF_8)
                }
                4 -> {
                    // Rejette immédiatement l'IPv6 (<1 ms) pour forcer la bascule instantanée d'Android vers IPv4
                    val b = ByteArray(16); inp.readFully(b)
                    inp.readUnsignedShort()
                    out.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0))
                    out.flush()
                    return
                }
                else -> return
            }
            val destPort = inp.readUnsignedShort()
            // Rejette immédiatement les fausses IPs RFC 2544 (198.18.0.0/15) non routables
            if (atyp == 1 && (destHost.startsWith("198.18.") || destHost.startsWith("198.19."))) {
                out.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0))
                out.flush()
                return
            }

            val s = pickSession() ?: return
            try {
                ch = s.openChannel("direct-tcpip") as ChannelDirectTCPIP
                ch.setHost(destHost)
                ch.setPort(destPort)
                val chIn = ch.inputStream
                val chOut = ch.outputStream
                ch.connect(12000)

                out.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                out.flush()

                val t = pool.submit {
                    val buf = ByteArray(32768)
                    try {
                        while (running) {
                            val n = inp.read(buf)
                            if (n <= 0) break
                            txCounter.addAndGet(n.toLong())
                            chOut.write(buf, 0, n)
                            chOut.flush()
                        }
                        try { chOut.close() } catch (_: Exception) {}
                    } catch (_: Exception) {
                    } finally {
                        buf.fill(0)
                    }
                }
                val buf = ByteArray(65536)
                try {
                    while (running) {
                        val n = chIn.read(buf)
                        if (n <= 0) break
                        rxCounter.addAndGet(n.toLong())
                        out.write(buf, 0, n)
                        out.flush()
                    }
                    try { client.shutdownOutput() } catch (_: Exception) {}
                } finally {
                    buf.fill(0)
                    t.cancel(true)
                }
            } catch (e: Exception) {
                try {
                    out.write(byteArrayOf(5, 5, 0, 1, 0, 0, 0, 0, 0, 0))
                    out.flush()
                } catch (_: Exception) {}
                android.util.Log.w("DevsVpn", "SOCKS forward err ($destHost:$destPort): ${e.message}")
            }
        } catch (_: Exception) {
        } finally {
            try { ch?.disconnect() } catch (_: Exception) {}
            try { client.close() } catch (_: Exception) {}
        }
    }
}
