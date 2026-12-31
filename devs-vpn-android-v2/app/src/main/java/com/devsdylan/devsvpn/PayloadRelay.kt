package com.devsdylan.devsvpn

import android.net.VpnService
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import java.security.SecureRandom
import java.security.cert.X509Certificate

class PayloadRelay(
    private val vpn: VpnService,
    private val host: String,
    private val port: Int,
    private val sni: String,
    private val mode: String,
    private val payloadTpl: String,
    private val onLog: (String, String) -> Unit
) {
    private var server: ServerSocket? = null
    private val pool = java.util.concurrent.Executors.newCachedThreadPool()
    @Volatile private var running = false

    fun start(): Int {
        val srv = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        server = srv
        running = true
        pool.execute {
            while (running) {
                try {
                    val client = srv.accept()
                    pool.execute { handleClient(client) }
                } catch (_: Exception) {
                    if (!running || srv.isClosed) break
                }
            }
        }
        return srv.localPort
    }

    fun stop() {
        running = false
        try { server?.close() } catch (_: Exception) {}
        pool.shutdownNow()
    }

    private fun formatPayload(tpl: String): String {
        return tpl
            .replace(Regex("\\[crlf\\]", RegexOption.IGNORE_CASE), "\r\n")
            .replace(Regex("\\[lf\\]", RegexOption.IGNORE_CASE), "\n")
            .replace(Regex("\\[cr\\]", RegexOption.IGNORE_CASE), "\r")
            .replace(Regex("\\[host_port\\]", RegexOption.IGNORE_CASE), "$host:$port")
            .replace(Regex("\\[host\\]", RegexOption.IGNORE_CASE), host)
            .replace(Regex("\\[sni\\]", RegexOption.IGNORE_CASE), sni.ifEmpty { host })
            .replace(Regex("\\[ua\\]", RegexOption.IGNORE_CASE), "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36")
    }

    private fun handleClient(client: Socket) {
        var remote: Socket? = null
        try {
            client.tcpNoDelay = true
            client.keepAlive = true
            client.receiveBufferSize = 1048576
            client.sendBufferSize = 1048576
            val rawSock = Socket()
            vpn.protect(rawSock)
            rawSock.tcpNoDelay = true
            rawSock.keepAlive = true
            rawSock.receiveBufferSize = 1048576
            rawSock.sendBufferSize = 1048576
            rawSock.soTimeout = 12000
            rawSock.connect(InetSocketAddress(host, port), 12000)

            val useTls = mode != "tcp" && (port == 443 || port == 8443) && sni.isNotEmpty()
            remote = if (useTls) {
                val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                })
                val ctx = SSLContext.getInstance("TLS")
                ctx.init(null, trustAll, SecureRandom())
                val sf = ctx.socketFactory
                val ssl = sf.createSocket(rawSock, host, port, true) as SSLSocket
                val params = SSLParameters()
                params.serverNames = listOf(SNIHostName(sni))
                ssl.sslParameters = params
                ssl.startHandshake()
                ssl
            } else {
                rawSock
            }
            remote.soTimeout = 0

            val rIn = remote.getInputStream()
            val rOut = remote.getOutputStream()
            val cIn = client.getInputStream()
            val cOut = client.getOutputStream()

            if (payloadTpl.isNotEmpty()) {
                val req = formatPayload(payloadTpl)
                val regex = Regex("(\\[(?:delay_)?split\\])", RegexOption.IGNORE_CASE)
                var last = 0
                for (m in regex.findAll(req)) {
                    val chunk = req.substring(last, m.range.first)
                    if (chunk.isNotEmpty()) {
                        rOut.write(chunk.toByteArray(Charsets.UTF_8))
                        rOut.flush()
                    }
                    Thread.sleep(if (m.value.equals("[delay_split]", true)) 150L else 30L)
                    last = m.range.last + 1
                }
                val tail = req.substring(last)
                if (tail.isNotEmpty()) {
                    rOut.write(tail.toByteArray(Charsets.UTF_8))
                    rOut.flush()
                }
                remote.soTimeout = 15000

                val buf = ByteArray(16384)
                var total = 0
                val start = System.currentTimeMillis()
                while (total < buf.size) {
                    if (System.currentTimeMillis() - start > 15000) {
                        throw RuntimeException("Timeout relais (15s) : serveur injoignable")
                    }
                    val n = rIn.read(buf, total, buf.size - total)
                    if (n <= 0) {
                        val partial = String(buf, 0, total, Charsets.ISO_8859_1).lines().firstOrNull { it.isNotBlank() }
                        if (!partial.isNullOrBlank()) {
                            throw RuntimeException("Connexion fermée ($partial)")
                        }
                        throw RuntimeException("Connexion fermée par le serveur")
                    }
                    total += n
                    val text = String(buf, 0, total, Charsets.ISO_8859_1)
                    val sshIdx = text.indexOf("SSH-")
                    if (sshIdx != -1) {
                        val pre = text.substring(0, sshIdx).lines().lastOrNull { it.startsWith("HTTP/") }
                        if (pre != null) onLog("Réponse proxy : $pre", "ok")
                        cOut.write(buf, sshIdx, total - sshIdx)
                        cOut.flush()
                        break
                    }
                    val mOk = Regex("HTTP/1\\.[01]\\s+(?:101|200)[^\\r\\n]*[\\s\\S]*?\\r\\n\\r\\n", RegexOption.IGNORE_CASE).find(text)
                    if (mOk != null) {
                        onLog("Réponse proxy : ${mOk.value.lines().first()}", "ok")
                        val endPos = mOk.range.last + 1
                        if (endPos < total) {
                            cOut.write(buf, endPos, total - endPos)
                            cOut.flush()
                        }
                        break
                    }
                }
            }

            val t1 = pool.submit { pipe(cIn, rOut) }
            try { remote.soTimeout = 0 } catch (_: Exception) {}
            pipe(rIn, cOut)
            t1.cancel(true)
        } catch (e: Exception) {
            onLog("Erreur relais : ${e.message}", "err")
        } finally {
            try { client.close() } catch (_: Exception) {}
            try { remote?.close() } catch (_: Exception) {}
        }
    }

    private fun pipe(inp: InputStream, out: OutputStream) {
        val buf = ByteArray(131072)
        try {
            while (running) {
                val n = inp.read(buf)
                if (n <= 0) break
                out.write(buf, 0, n)
                out.flush()
            }
        } catch (_: Exception) {
        } finally {
            buf.fill(0)
        }
    }
}
