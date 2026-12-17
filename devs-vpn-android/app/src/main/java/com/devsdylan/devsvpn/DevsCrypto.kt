package com.devsdylan.devsvpn

import android.content.Context
import android.os.Build
import android.provider.Settings
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object DevsCrypto {
    const val PANEL_URL = "https://devs-vpn-panel.vercel.app"
    private const val CODE_PEPPER = "DevsVpn_2026_Pepper_9xK4mQ2z"

    fun getHwid(context: Context): String {
        val aid = Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
            ?: Build.FINGERPRINT
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("DevsVpn-Android-$aid".toByteArray(Charsets.UTF_8))
        val hex = digest.joinToString("") { "%02X".format(it) }.take(16)
        return "${hex.substring(0, 4)}-${hex.substring(4, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}"
    }

    private fun hmacSha512(key: ByteArray, msg: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA512")
        mac.init(SecretKeySpec(key, "HmacSHA512"))
        return mac.doFinal(msg)
    }

    private fun gcmDecrypt(key: ByteArray, nonce: ByteArray, ctWithTag: ByteArray, aad: ByteArray?): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        if (aad != null) cipher.updateAAD(aad)
        return cipher.doFinal(ctWithTag)
    }

    private fun b64UrlDecode(s: String): ByteArray {
        val clean = s.trim().replace("-", "+").replace("_", "/")
        val pad = (4 - clean.length % 4) % 4
        return Base64.decode(clean + "=".repeat(pad), Base64.NO_WRAP)
    }

    private fun b64UrlEncode(b: ByteArray): String {
        return Base64.encodeToString(b, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    }

    fun lockLocalBlob(jsonStr: String, hwid: String): String {
        val key = MessageDigest.getInstance("SHA-256")
            .digest("$CODE_PEPPER:$hwid".toByteArray(Charsets.UTF_8))
        val plain = jsonStr.toByteArray(Charsets.UTF_8)
        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            val enc = cipher.doFinal(plain)
            "BLKX1." + b64UrlEncode(nonce + enc)
        } finally {
            key.fill(0)
            plain.fill(0)
        }
    }

    fun decryptV2(uri: String, hwid: String): Pair<JSONObject, String> {
        val raw = uri.trim()
        if (!raw.startsWith("devsvpn://") || raw.length > 65536) throw IllegalArgumentException("Lien devsvpn:// invalide")
        val pkt = b64UrlDecode(raw.removePrefix("devsvpn://"))
        if (pkt.size < 75 || String(pkt, 0, 3, Charsets.US_ASCII) != "DV2") {
            throw IllegalArgumentException("En-tête DV2 corrompu")
        }

        val salt = pkt.copyOfRange(3, 19)
        val nonce1 = pkt.copyOfRange(19, 31)
        val nonce2 = pkt.copyOfRange(31, 43)
        val outerCtWithTag = pkt.copyOfRange(43, pkt.size)

        val pepperBytes = CODE_PEPPER.toByteArray(Charsets.UTF_8)
        val kInner = hmacSha512(pepperBytes, salt + ":INNER256".toByteArray(Charsets.UTF_8)).copyOfRange(0, 32)
        val kOuter = hmacSha512(pepperBytes, salt + ":OUTER256".toByteArray(Charsets.UTF_8)).copyOfRange(0, 32)
        var inner: ByteArray? = null
        var compressed: ByteArray? = null
        return try {
            inner = gcmDecrypt(kOuter, nonce2, outerCtWithTag, "DV2-OUTER".toByteArray(Charsets.UTF_8))
            compressed = gcmDecrypt(kInner, nonce1, inner, "DV2-INNER".toByteArray(Charsets.UTF_8))

            val inf = Inflater()
            inf.setInput(compressed)
            val out = ByteArrayOutputStream()
            val tmp = ByteArray(4096)
            while (!inf.finished()) {
                val n = inf.inflate(tmp)
                if (n == 0 && inf.needsInput()) break
                if (out.size() + n > 131072) throw IllegalArgumentException("Payload trop volumineux")
                out.write(tmp, 0, n)
            }
            inf.end()

            val jsonStr = out.toString("UTF-8")
            val obj = JSONObject(jsonStr)
            val blob = lockLocalBlob(jsonStr, hwid)
            obj to blob
        } finally {
            pepperBytes.fill(0)
            kInner.fill(0)
            kOuter.fill(0)
            inner?.fill(0)
            compressed?.fill(0)
        }
    }

    fun decryptBlob(blob: String, hwid: String): JSONObject {
        if (!blob.startsWith("BLKX1.") || blob.length > 65536) throw IllegalArgumentException("Format de configuration invalide")
        val raw = b64UrlDecode(blob.removePrefix("BLKX1."))
        if (raw.size < 29) throw IllegalArgumentException("Blob corrompu")
        val key = MessageDigest.getInstance("SHA-256")
            .digest("$CODE_PEPPER:$hwid".toByteArray(Charsets.UTF_8))
        val nonce = raw.copyOfRange(0, 12)
        val ctWithTag = raw.copyOfRange(12, raw.size)
        var plain: ByteArray? = null
        return try {
            plain = gcmDecrypt(key, nonce, ctWithTag, null)
            JSONObject(String(plain, Charsets.UTF_8))
        } finally {
            key.fill(0)
            plain?.fill(0)
        }
    }
}

object ConfigStore {
    private const val PREFS = "devs_vpn_store"

    fun load(ctx: Context): JSONObject {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val raw = sp.getString("data", null)
        return if (raw != null) {
            try { JSONObject(raw) } catch (_: Exception) { defaultObj() }
        } else defaultObj()
    }

    fun save(ctx: Context, obj: JSONObject) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString("data", obj.toString()).apply()
    }

    private fun defaultObj(): JSONObject = JSONObject().apply {
        put("configs", JSONArray())
        put("activeCid", JSONObject.NULL)
        put("socials", JSONObject())
    }

    fun upsertConfig(ctx: Context, blob: String, hwid: String, extra: JSONObject? = null): JSONObject {
        val cfg = DevsCrypto.decryptBlob(blob, hwid)
        val store = load(ctx)
        val arr = store.optJSONArray("configs") ?: JSONArray()
        val entry = JSONObject().apply {
            put("cid", cfg.getLong("cid"))
            put("name", cfg.optString("name", "Devs-Vpn"))
            put("exp", cfg.optLong("exp", 0L))
            put("gb", cfg.optDouble("gb", 0.0))
            put("down_mbps", cfg.optDouble("down_mbps", 0.0))
            put("up_mbps", cfg.optDouble("up_mbps", 0.0))
            put("plan", cfg.optString("plan", ""))
            put("mode", cfg.optString("mode", "tcp"))
            put("hasSni", cfg.optString("sni", "").isNotEmpty())
            put("rev", extra?.optInt("rev", 1) ?: 1)
            put("state", extra?.optString("state", "actif") ?: "actif")
            put("used", extra?.optLong("used", 0L) ?: 0L)
            put("blob", blob)
        }
        var found = -1
        for (i in 0 until arr.length()) {
            if (arr.getJSONObject(i).optLong("cid") == entry.getLong("cid")) {
                found = i; break
            }
        }
        if (found >= 0) {
            val prev = arr.getJSONObject(found)
            if (!entry.has("used") || entry.optLong("used") == 0L) {
                entry.put("used", prev.optLong("used", 0L))
            }
            if (prev.optInt("rev", 1) == entry.optInt("rev", 1) && prev.has("rankedEps")) {
                entry.put("rankedEps", prev.optJSONArray("rankedEps"))
            }
            arr.put(found, entry)
        } else {
            val newArr = JSONArray().apply { put(entry) }
            for (i in 0 until arr.length()) newArr.put(arr.getJSONObject(i))
            store.put("configs", newArr)
        }
        if (store.isNull("activeCid")) store.put("activeCid", entry.getLong("cid"))
        save(ctx, store)
        return entry
    }
}
