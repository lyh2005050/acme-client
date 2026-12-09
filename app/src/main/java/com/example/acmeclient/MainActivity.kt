package com.example.acmeclient

import android.os.Bundle
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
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

        etDomain = findViewById(R.id.etDomain)
        spinnerCa = findViewById(R.id.spinnerCa)
        btnStart = findViewById(R.id.btnStart)
        btnCopy = findViewById(R.id.btnCopy)
        log = findViewById(R.id.log)

        val cas = listOf("Let's Encrypt 测试环境 (staging)", "Let's Encrypt 正式环境 (prod)")
        spinnerCa.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, cas)

        btnStart.setOnClickListener { onApply() }
        btnCopy.setOnClickListener { copyResult() }
    }

    private fun onApply() {
        val raw = etDomain.text.toString().trim()
        if (raw.isEmpty()) { toast("请填写域名"); return }
        val domains = raw.split(",").map { it.trim() }.filter { it.isNotEmpty() }
        val directory = if (spinnerCa.selectedItemPosition == 0) AcmeClient.LE_STAGING else AcmeClient.LE_PROD

        btnStart.isEnabled = false
        clearLog()

        Thread {
            try {
                if (stage == 0) {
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
