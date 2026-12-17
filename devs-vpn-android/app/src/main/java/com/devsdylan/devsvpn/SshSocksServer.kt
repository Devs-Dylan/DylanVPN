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
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

class SshSocksServer(
    private val vpn: VpnService,
    private val host: String,
    private val port: Int,
    private val user: String,
    private val pass: String,
    private val socksPort: Int = 10808
) {
    private var session: Session? = null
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

    fun start() {
        val jsch = JSch()
        val s = jsch.getSession(user, host, port)
        s.setPassword(pass)
        val cfg = Properties()
        cfg["StrictHostKeyChecking"] = "no"
        cfg["Compression"] = "none"
        cfg["cipher.s2c"] = "aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com,aes256-ctr"
        cfg["cipher.c2s"] = "aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com,aes256-ctr"
        s.setConfig(cfg)
        s.setServerAliveInterval(8000)
        s.setServerAliveCountMax(3)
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
        s.connect(15000)
        session = s

        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), socksPort), 128)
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
    }

    fun isAlive(): Boolean = running && (session?.isConnected == true)

    fun stop() {
        running = false
        try { server?.close() } catch (_: Exception) {}
        try { session?.disconnect() } catch (_: Exception) {}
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
                    val b = ByteArray(16); inp.readFully(b)
                    InetAddress.getByAddress(b).hostAddress ?: ""
                }
                else -> return
            }
            val destPort = inp.readUnsignedShort()

            val s = session ?: return
            try {
                ch = s.openChannel("direct-tcpip") as ChannelDirectTCPIP
                ch.setHost(destHost)
                ch.setPort(destPort)
                val chIn = ch.inputStream
                val chOut = ch.outputStream
                ch.connect(8000)

                out.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                out.flush()

                val t = pool.submit {
                    val buf = ByteArray(131072)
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
                val buf = ByteArray(131072)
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
                android.util.Log.w("DevsVpn", "SOCKS forward err ($destPort): ${e.message}")
            }
        } catch (_: Exception) {
        } finally {
            try { ch?.disconnect() } catch (_: Exception) {}
            try { client.close() } catch (_: Exception) {}
        }
    }
}
