package com.example.acmeclient

import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.Extensions
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.util.Base64

/** ACME v2 流程产出的结果 */
data class AcmeResult(
    val domains: List<String>,
    val privateKeyPem: String,
    val certificatePem: String
)

/** 一条 DNS-01 挑战，需要用户去 DNS 控制台添加 TXT 记录 */
data class DnsChallenge(
    val domain: String,
    val rrName: String,
    val txtValue: String
)

class AcmeException(message: String, val acmeType: String? = null) : Exception(message)

/**
 * 手写的最小 ACME v2 (RFC 8555) 客户端，仅依赖安卓自带 API + BouncyCastle 生成 CSR。
 * 仅支持 DNS-01 挑战。
 */
class AcmeClient(
    private val directoryUrl: String,
    private val log: (String) -> Unit
) {
    private lateinit var accountKey: KeyPair
    private var accountKid: String? = null
    private var nonce: String? = null
    private var directory: JSONObject? = null
    private lateinit var domainKey: KeyPair

    companion object {
        const val LE_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"
        const val LE_PROD = "https://acme-v02.api.letsencrypt.org/directory"
    }

    // ---------- 基础编码 ----------

    private fun b64urlEncode(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun b64urlDecode(s: String): ByteArray =
        Base64.getUrlDecoder().decode(s)

    private fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun pad32(bi: java.math.BigInteger): ByteArray {
        val raw = bi.toByteArray()
        if (raw.size == 32) return raw
        return if (raw.size > 32) raw.copyOfRange(raw.size - 32, raw.size)
        else ByteArray(32) { i -> if (i < 32 - raw.size) 0 else raw[i - (32 - raw.size)] }
    }

    private fun wrapPem(label: String, der: ByteArray): String {
        val b = Base64.getEncoder().withoutPadding().encodeToString(der)
        val sb = StringBuilder("-----BEGIN $label-----\n")
        for (i in b.indices step 64) sb.append(b.substring(i, minOf(i + 64, b.length))).append("\n")
        sb.append("-----END $label-----")
        return sb.toString()
    }

    // ---------- 账户密钥 / JWK / Thumbprint ----------

    private fun generateAccountKey(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(256)
        return kpg.generateKeyPair()
    }

    private fun ecPublicKey(pub: PublicKey): ECPublicKey = pub as ECPublicKey

    private fun accountJwk(): JSONObject {
        val ec = ecPublicKey(accountKey.public)
        val w = ec.w
        return JSONObject()
            .put("kty", "EC")
            .put("crv", "P-256")
            .put("x", b64urlEncode(pad32(w.affineX)))
            .put("y", b64urlEncode(pad32(w.affineY)))
    }

    /** RFC 7638 账户公钥指纹（thumbprint） */
    private fun thumbprint(): String {
        val jwk = accountJwk()
        val canon = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"${jwk.getString("x")}\",\"y\":\"${jwk.getString("y")}\"}"
        return b64urlEncode(sha256(canon.toByteArray(Charsets.UTF_8)))
    }

    // ---------- HTTP ----------

    private data class Resp(val code: Int, val body: String, val headers: Map<String, String>)

    private fun http(
        url: String,
        method: String,
        body: String?,
        contentType: String?
    ): Resp {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.requestMethod = method
        conn.connectTimeout = 15000
        conn.readTimeout = 20000
        conn.instanceFollowRedirects = false
        contentType?.let { conn.setRequestProperty("Content-Type", it) }
        if (body != null) {
            conn.doOutput = true
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val out = ByteArrayOutputStream()
        stream?.copyTo(out)
        val respBody = out.toString(Charsets.UTF_8)
        val headers = conn.headerFields.mapValues { e -> e.value?.firstOrNull() ?: "" }
        conn.disconnect()
        return Resp(code, respBody, headers)
    }

    private fun fetchNonce() {
        val r = http(directory!!.getString("newNonce"), "HEAD", null, null)
        nonce = r.headers["Replay-Nonce"] ?: nonce
    }

    // ---------- JWS (ES256) ----------

    private fun signEs256(signingInput: ByteArray): String {
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(accountKey.private)
        sig.update(signingInput)
        val der = sig.sign()
        val seq = ASN1Sequence.getInstance(der)
        val r = (seq.getObjectAt(0) as ASN1Integer).value
        val s = (seq.getObjectAt(1) as ASN1Integer).value
        return b64urlEncode(pad32(r) + pad32(s))
    }

    private fun buildJws(payload: Any?, url: String): JSONObject {
        // RFC 8555 §6.2：protected 头必须含 alg、nonce、url，以及 kid 或 jwk
        // 缺 url 时服务端会直接拒签，报 JWS header parameter 'url' required
        val protected = JSONObject()
            .put("alg", "ES256")
            .put("nonce", nonce ?: "")
            .put("url", url)
        val kid = accountKid
        if (kid != null) protected.put("kid", kid) else protected.put("jwk", accountJwk())

        val payloadB64 = when (payload) {
            null -> ""
            else -> b64urlEncode(JSONObject(payload as Map<*, *>).toString().toByteArray(Charsets.UTF_8))
        }
        val protectedB64 = b64urlEncode(protected.toString().toByteArray(Charsets.UTF_8))
        val signingInput = "$protectedB64.$payloadB64".toByteArray(Charsets.UTF_8)
        val signature = signEs256(signingInput)

        return JSONObject()
            .put("protected", protectedB64)
            .put("payload", payloadB64)
            .put("signature", signature)
    }

    private fun postSigned(url: String, payload: Map<String, Any>?): Resp {
        if (nonce == null) fetchNonce()
        val jws = buildJws(payload, url)
        val resp = http(url, "POST", jws.toString(), "application/jose+json")
        resp.headers["Replay-Nonce"]?.let { nonce = it }
        if (resp.code >= 400) throw AcmeException(explainError(resp.body), acmeType = errorType(resp.body))
        return resp
    }

    private fun explainError(body: String): String = try {
        val j = JSONObject(body)
        j.optString("detail", body)
    } catch (_: Throwable) { body }

    private fun errorType(body: String): String? = try { JSONObject(body).optString("type") } catch (_: Throwable) { null }

    // ---------- 流程 ----------

    fun run(domains: List<String>, onChallenge: (DnsChallenge) -> Unit): AcmeResult {
        require(domains.isNotEmpty()) { "请至少填写一个域名" }

        log("1/7 拉取 ACME 目录…")
        accountKey = generateAccountKey()
        val dirResp = http(directoryUrl, "GET", null, null)
        directory = JSONObject(dirResp.body)

        log("2/7 注册 ACME 账户…")
        val accResp = postSigned(
            directory!!.getString("newAccount"),
            mapOf("termsOfServiceAgreed" to true)
        )
        accountKid = accResp.headers["Location"] ?: accountKid
        log("账户：${accountKid ?: "(未返回 Location)"}")

        log("3/7 提交证书订单…")
        val identifiers = domains.map { mapOf("type" to "dns", "value" to it) }
        val orderResp = postSigned(directory!!.getString("newOrder"), mapOf("identifiers" to identifiers))
        val order = JSONObject(orderResp.body)
        val orderUrl = orderResp.headers["Location"] ?: order.getString("orders").let { orderUrlFromOrders(it) }

        val authUrls = order.getJSONArray("authorizations")
        val challenges = mutableListOf<DnsChallenge>()
        for (i in 0 until authUrls.length()) {
            val authUrl = authUrls.getString(i)
            val auth = http(authUrl, "GET", null, null).let { JSONObject(it.body) }
            val domain = auth.getJSONObject("identifier").getString("value")
            val arr = auth.getJSONArray("challenges")
            var dns: JSONObject? = null
            for (c in 0 until arr.length()) {
                val ch = arr.getJSONObject(c)
                if (ch.getString("type") == "dns-01") { dns = ch; break }
            }
            requireNotNull(dns) { "未找到 dns-01 挑战（$domain）" }
            val token = dns.getString("token")
            val keyAuth = "$token.${thumbprint()}"
            val txt = b64urlEncode(sha256(keyAuth.toByteArray(Charsets.UTF_8)))
            val rrName = "_acme-challenge.$domain"
            challenges.add(DnsChallenge(domain, rrName, txt))
        }

        log("4/7 请在 DNS 添加以下 TXT 记录，然后点“继续校验”：")
        challenges.forEach { onChallenge(it) }

        // 等待用户完成 DNS 记录：由外部调用 verifyChallenges 推进，这里先返回挑战清单
        pendingOrder = order
        pendingOrderUrl = orderUrl
        pendingChallenges = challenges
        pendingDomains = domains

        return AcmeResult(emptyList(), "", "")
    }

    private var pendingOrder: JSONObject? = null
    private var pendingOrderUrl: String? = null
    private var pendingChallenges: List<DnsChallenge> = emptyList()
    private var pendingDomains: List<String> = emptyList()

    /** 用户已在 DNS 加好 TXT 后调用：触发挑战校验并轮询授权状态 */
    fun verifyAndFinalize(): AcmeResult {
        val order = pendingOrder ?: throw AcmeException("尚未提交订单")
        val orderUrl = pendingOrderUrl ?: throw AcmeException("缺少订单地址")

        log("5/7 触发 DNS-01 校验…")
        val authUrls = order.getJSONArray("authorizations")
        for (i in 0 until authUrls.length()) {
            val authUrl = authUrls.getString(i)
            val authBefore = http(authUrl, "GET", null, null).let { JSONObject(it.body) }
            val arr = authBefore.getJSONArray("challenges")
            var dnsUrl: String? = null
            for (c in 0 until arr.length()) {
                val ch = arr.getJSONObject(c)
                if (ch.getString("type") == "dns-01") dnsUrl = ch.getString("url")
            }
            postSigned(dnsUrl!!, null)
            waitAuthorizationValid(authUrl)
        }

        log("6/7 生成域名密钥与 CSR，提交 finalize…")
        domainKey = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val cn = pendingDomains.first()
        val csrBuilder = PKCS10CertificationRequestBuilder(
            X500Name("CN=$cn"),
            SubjectPublicKeyInfo.getInstance(domainKey.public.encoded)
        )
        // 把全部域名写入 SAN 扩展（LE 以 SAN 为准，CN 仅作兼容）
        val names = pendingDomains.map { GeneralName(GeneralName.dNSName, it) }.toTypedArray()
        val sanExt = Extension.create(Extension.subjectAlternativeName, false, GeneralNames(names))
        csrBuilder.addAttribute(
            PKCSObjectIdentifiers.pkcs_9_at_extensionRequest,
            DERSet(Extensions(sanExt))
        )
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(domainKey.private)
        val csr = csrBuilder.build(signer)
        val csrB64 = b64urlEncode(csr.encoded)
        postSigned(order.getString("finalize"), mapOf("csr" to csrB64))

        log("7/7 等待证书签发…")
        val finalOrder = waitOrderValid(orderUrl)
        val certUrl = finalOrder.getString("certificate")
        val certPem = http(certUrl, "GET", null, null).body.trim()

        val privPem = wrapPem("PRIVATE KEY", domainKey.private.encoded)
        log("✓ 证书签发完成")
        return AcmeResult(pendingDomains, privPem, certPem)
    }

    private fun waitAuthorizationValid(authUrl: String) {
        val deadline = System.currentTimeMillis() + 5 * 60 * 1000
        while (System.currentTimeMillis() < deadline) {
            val auth = http(authUrl, "GET", null, null).let { JSONObject(it.body) }
            when (auth.getString("status")) {
                "valid" -> return
                "invalid" -> throw AcmeException("DNS 校验失败：${auth.optString("identifier").let { auth.getJSONObject("identifier").getString("value") }}")
                else -> Thread.sleep(3000)
            }
        }
        throw AcmeException("等待授权校验超时")
    }

    private fun waitOrderValid(orderUrl: String): JSONObject {
        val deadline = System.currentTimeMillis() + 5 * 60 * 1000
        while (System.currentTimeMillis() < deadline) {
            val o = http(orderUrl, "GET", null, null).let { JSONObject(it.body) }
            when (o.getString("status")) {
                "valid" -> return o
                "invalid" -> throw AcmeException("订单签发失败：${o.optString("detail", "invalid")}")
                else -> Thread.sleep(3000)
            }
        }
        throw AcmeException("等待订单签发超时")
    }

    private fun orderUrlFromOrders(orders: String): String = orders
}
