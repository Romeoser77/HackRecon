package com.hackrecon.app

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.print.PrintAttributes
import android.print.PrintManager
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.core.content.FileProvider
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object Report {
    private const val CREDIT = "Created by ROMÉO × GOLDEN DRAGON — Admin, Pelican Hackers"

    fun buildHtml(target: String, findings: List<Finding>): String {
        val grouped = findings.groupBy { it.severity }
        val order = listOf(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
        val sb = StringBuilder()
        sb.append("<!DOCTYPE html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>")
        sb.append("<title>HackRecon Report — ${esc(target)}</title>")
        sb.append("""<style>
body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#121212;color:#e0e0e0;padding:16px;line-height:1.5}
h1{color:#fff;font-size:22px}h2{font-size:17px;margin-top:28px;border-bottom:1px solid #333;padding-bottom:6px}
.meta{color:#999;font-size:12px}
.finding{background:#1e1e1e;border-left:5px solid #666;padding:12px 14px;margin:10px 0;border-radius:4px}
.CRITICAL{border-color:#B71C1C}.HIGH{border-color:#E65100}.MEDIUM{border-color:#F9A825}.LOW{border-color:#2E7D32}.INFO{border-color:#1565C0}
.sev{font-weight:700;font-size:12px;padding:2px 8px;border-radius:3px;display:inline-block}
.sev.CRITICAL{background:#B71C1C}.sev.HIGH{background:#E65100}.sev.MEDIUM{background:#F9A825;color:#000}.sev.LOW{background:#2E7D32}.sev.INFO{background:#1565C0}
.title{font-weight:600;font-size:15px;margin:6px 0}.url{color:#64B5F6;font-size:12px;word-break:break-all}
pre{background:#0d0d0d;color:#80FF80;padding:10px;border-radius:4px;font-size:11px;white-space:pre-wrap;word-break:break-all}
.desc{font-size:13px;color:#ccc}.rem{font-size:12px;color:#aaa;margin-top:6px}
</style></head><body>""")
        sb.append("<h1>HackRecon Vulnerability Report</h1>")
        sb.append("<div class='meta'>Target: ${esc(target)}<br>Generated: ${SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date())}<br>Total: ${findings.size}</div>")
        sb.append("<h2>Summary</h2>")
        for (s in order) {
            val n = grouped[s]?.size ?: 0
            sb.append("<div><span class='sev ${s.name}'>${s.label}</span> $n</div>")
        }
        for (s in order) {
            val list = grouped[s] ?: continue
            sb.append("<h2>${s.label} (${list.size})</h2>")
            for (f in list) sb.append(findingHtml(f))
        }
        sb.append("<div style='text-align:center;color:#666;font-size:11px;margin-top:40px'>${esc(CREDIT)}</div>")
        sb.append("</body></html>")
        return sb.toString()
    }

    private fun findingHtml(f: Finding): String = buildString {
        append("<div class='finding ${f.severity.name}'>")
        append("<span class='sev ${f.severity.name}'>${f.severity.label}</span>")
        append("<div class='title'>${esc(f.title)}</div>")
        append("<div class='url'>${esc(f.url)}</div>")
        append("<div class='desc'>${esc(f.description)}</div>")
        if (f.evidence.isNotBlank()) append("<pre>${esc(f.evidence.take(1500))}</pre>")
        if (f.exploitable) append("<pre style='color:#ffd54f'># PoC\n${esc(Poc.forFinding(f))}</pre>")
        if (f.remediation.isNotBlank()) append("<div class='rem'><b>Remediation:</b> ${esc(f.remediation)}</div>")
        append("</div>")
    }

    fun buildJson(target: String, findings: List<Finding>): String {
        val arr = JSONArray()
        for (f in findings) arr.put(JSONObject().apply {
            put("title", f.title); put("severity", f.severity.name); put("url", f.url)
            put("description", f.description); put("evidence", f.evidence)
            put("exploitable", f.exploitable); put("poc", Poc.forFinding(f)); put("remediation", f.remediation)
        })
        return JSONObject().apply {
            put("target", target); put("generated", System.currentTimeMillis()); put("findings", arr)
            put("credit", CREDIT)
        }.toString(2)
    }

    fun buildEmail(target: String, findings: List<Finding>): String = buildString {
        appendLine("Hello Security Team,")
        appendLine()
        appendLine("I'm Romeo, security researcher with Pelican Hackers. I found")
        appendLine("vulnerabilities in $target and would like to report responsibly.")
        appendLine()
        appendLine("Summary")
        appendLine("-------")
        for (f in findings) {
            appendLine("[${f.severity.label}] ${f.title}")
            appendLine("  ${f.url}")
            if (f.exploitable) appendLine("  PoC: ${Poc.forFinding(f)}")
        }
        appendLine()
        appendLine("Full report attached (HTML + JSON) with evidence and remediation.")
        appendLine("I have not shared this with anyone else. Please let me know your disclosure timeline.")
        appendLine()
        appendLine("Thanks,")
        appendLine("Romeo")
        appendLine("Pelican Hackers")
    }

    fun saveAndShareHtml(ctx: Context, target: String, findings: List<Finding>) {
        val f = File(ctx.filesDir, "hackrecon_report.html")
        f.writeText(buildHtml(target, findings))
        val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.fileprovider", f)
        ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).apply {
            type = "text/html"; putExtra(Intent.EXTRA_STREAM, uri); addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }, "Share report"))
    }

    fun saveJson(ctx: Context, target: String, findings: List<Finding>): File {
        val f = File(ctx.filesDir, "hackrecon_report.json")
        f.writeText(buildJson(target, findings)); return f
    }

    fun printPdf(ctx: Context, target: String, findings: List<Finding>) {
        val html = buildHtml(target, findings)
        val wv = WebView(ctx)
        wv.settings.javaScriptEnabled = false
        wv.webViewClient = object : WebViewClient() {
            override fun onPageFinished(view: WebView, url: String) {
                val pm = ctx.getSystemService(Context.PRINT_SERVICE) as PrintManager
                pm.print("HackRecon Report", view.createPrintDocumentAdapter("hackrecon_report"), PrintAttributes.Builder().build())
            }
        }
        wv.loadDataWithBaseURL(null, html, "text/html", "UTF-8", null)
    }

    private fun esc(s: String): String = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;")
}
