package com.example.acmeclient

import android.os.Bundle
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import android.view.View
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context

class MainActivity : AppCompatActivity() {

    private lateinit var etDomain: EditText
    private lateinit var spinnerCa: Spinner
    private lateinit var btnStart: Button
    private lateinit var btnCopy: Button
    private lateinit var log: TextView

    private var client: AcmeClient? = null
    private var stage = 0 // 0 待开始  1 已下单待校验
    private var lastResult: AcmeResult? = null
    private val logBuf = StringBuilder()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        // targetSdk 36 起系统强制 edge-to-edge，不再自动为状态栏/导航栏让位，
        // 必须自己按 insets 加内边距，否则标题会顶进状态栏、被时间和图标压住。
        val root = findViewById<View>(R.id.root)
        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
        ViewCompat.requestApplyInsets(root)

        etDomain = findViewById(R.id.etDomain)
        spinnerCa = findViewById(R.id.spinnerCa)
        btnStart = findViewById(R.id.btnStart)
        btnCopy = findViewById(R.id.btnCopy)
        log = findViewById(R.id.log)

        val cas = listOf("Let's Encrypt 测试环境 (staging)", "Let's Encrypt 正式环境 (prod)")
        val adapter = ArrayAdapter(this, android.R.layout.simple_spinner_item, cas)
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        spinnerCa.adapter = adapter

        btnStart.setOnClickListener { onApply() }
        btnCopy.setOnClickListener { copyResult() }
    }

    /** 把 "https://a.com/path/" 这类输入收敛成裸域名 "a.com" */
    private fun normalizeDomain(input: String): String = input
        .trim()
        .lowercase()
        .removePrefix("https://")
        .removePrefix("http://")
        .substringBefore('/')
        .substringBefore(':')
        .trim()
        .trimEnd('.')

    private fun onApply() {
        val raw = etDomain.text.toString().trim()
        if (raw.isEmpty()) { toast("请填写域名"); return }
        val domains = raw.split(",", "，", "\n")
            .map { normalizeDomain(it) }
            .distinct()
            .filter { it.isNotEmpty() }
        if (domains.isEmpty()) { toast("请填写域名"); return }
        val bad = domains.filter { !it.contains('.') || it.startsWith("-") }
        if (bad.isNotEmpty()) { toast("域名格式不对：${bad.joinToString(", ")}"); return }
        val directory = if (spinnerCa.selectedItemPosition == 0) AcmeClient.LE_STAGING else AcmeClient.LE_PROD

        btnStart.isEnabled = false
        clearLog()

        Thread {
            try {
                if (stage == 0) {
                    appendLog("申请域名：${domains.joinToString(", ")}")
                    client = AcmeClient(directory) { appendLog(it) }
                    val challenges = mutableListOf<DnsChallenge>()
                    client!!.run(domains) { challenges.add(it) }
                    appendLog("—— 待添加的 DNS TXT 记录 ——")
                    challenges.forEach {
                        appendLog("域名：${it.domain}")
                        appendLog("记录名：${it.rrName}")
                        appendLog("TXT 值：${it.txtValue}")
                        appendLog("")
                    }
                    appendLog("记录加好后，点下方“继续校验”。")
                    stage = 1
                    runOnUiThread {
                        btnStart.text = "继续校验"
                        btnStart.isEnabled = true
                    }
                } else {
                    val result = client!!.verifyAndFinalize()
                    lastResult = result
                    appendLog("—— 申请结果 ——")
                    appendLog(result.privateKeyPem)
                    appendLog("")
                    appendLog(result.certificatePem)
                    runOnUiThread {
                        btnStart.isEnabled = false
                        btnCopy.isEnabled = true
                    }
                }
            } catch (e: Exception) {
                appendLog("✗ 出错：${e.message}")
                runOnUiThread { btnStart.isEnabled = true }
            }
        }.start()
    }

    private fun copyResult() {
        val r = lastResult ?: return
        val text = "域名：${r.domains.joinToString(", ")}\n\n=== 私钥(PEM) ===\n${r.privateKeyPem}\n\n=== 证书链(PEM) ===\n${r.certificatePem}"
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("acme-cert", text))
        toast("已复制到剪贴板")
    }

    private fun appendLog(s: String) {
        logBuf.append(s).append("\n")
        runOnUiThread { log.text = logBuf.toString() }
    }

    private fun clearLog() {
        logBuf.clear()
        runOnUiThread { log.text = "" }
    }

    private fun toast(m: String) = Toast.makeText(this, m, Toast.LENGTH_SHORT).show()
}
