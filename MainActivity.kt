package com.hackrecon.app

import android.graphics.Color
import android.os.Bundle
import android.view.ViewGroup
import android.widget.*
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import kotlinx.coroutines.*
import kotlin.concurrent.thread

class MainActivity : AppCompatActivity() {

    private lateinit var targetsEt: EditText
    private lateinit var cookieEt: EditText
    private lateinit var scanBtn: Button
    private lateinit var reportBtn: Button
    private lateinit var statusTv: TextView
    private lateinit var list: LinearLayout
    private val scope = CoroutineScope(Dispatchers.Main + SupervisorJob())
    private val findings = ArrayList<Finding>()
    private var targetList = ArrayList<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (!Integrity.verify(this)) {
            Toast.makeText(this, "Tampered build — refusing to run.", Toast.LENGTH_LONG).show()
            finish(); return
        }

        val root = ScrollView(this)
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 24, 24, 24)
        }
        root.addView(col)

        col.addView(TextView(this).apply {
            text = "HackRecon"
            textSize = 26f
            setTextColor(Color.parseColor("#00E676"))
        })
        col.addView(TextView(this).apply {
            text = "Created by ROMÉO × GOLDEN DRAGON — Admin, Pelican Hackers"
            textSize = 12f
            setTextColor(Color.parseColor("#FFD54F"))
        })
        col.addView(TextView(this).apply {
            text = "All-in-one bug bounty suite — scan, exploit, report"
            textSize = 11f
            setTextColor(Color.GRAY)
            setPadding(0, 2, 0, 16)
        })

        col.addView(label("Targets (one per line)"))
        targetsEt = EditText(this).apply {
            hint = "https://target1.com\nhttps://target2.com/page?id=1"
            minLines = 2; maxLines = 5
        }
        col.addView(targetsEt)

        col.addView(label("Auth cookie / header (optional)"))
        cookieEt = EditText(this).apply {
            hint = "Cookie: session=abc123; token=xyz"
            setSingleLine()
        }
        col.addView(cookieEt)

        scanBtn = Button(this).apply { text = "Scan" }
        scanBtn.setOnClickListener { startScan() }
        col.addView(scanBtn)

        reportBtn = Button(this).apply { text = "Generate Report"; isEnabled = false }
        reportBtn.setOnClickListener { reportMenu() }
        col.addView(reportBtn)

        statusTv = TextView(this).apply { setPadding(0, 12, 0, 12) }
        col.addView(statusTv)

        list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        col.addView(list)

        setContentView(root)
    }

    private fun label(t: String) = TextView(this).apply {
        text = t; setPadding(0, 12, 0, 4); textSize = 12f; setTextColor(Color.LTGRAY)
    }

    private fun startScan() {
        val raw = targetsEt.text.toString().trim()
        if (raw.isEmpty()) { Toast.makeText(this, "Enter target(s)", Toast.LENGTH_SHORT).show(); return }
        val targets = raw.split("\n").map { normalize(it.trim()) }.filter { it.isNotEmpty() }
        if (targets.isEmpty()) return

        val cookie = cookieEt.text.toString().trim()
        Http.authHeaders = if (cookie.isNotEmpty()) mapOf("Cookie" to cookie.removePrefix("Cookie:").trim()) else emptyMap()
        Http.delayMs = 150L
        Http.maxRetries = 2

        findings.clear(); list.removeAllViews(); targetList = ArrayList(targets)
        scanBtn.isEnabled = false
        var count = 0

        thread {
            Scanner.scanTargets(targets,
                onFinding = { f ->
                    count++
                    scope.launch {
                        findings.add(f)
                        list.addView(findingView(f))
                        statusTv.text = "$count finding(s)"
                    }
                },
                onProgress = { msg -> scope.launch { statusTv.text = "$msg ($count)" } }
            )
            scope.launch {
                statusTv.text = "Complete — $count finding(s) / ${targets.size} target(s)."
                scanBtn.isEnabled = true
                reportBtn.isEnabled = findings.isNotEmpty()
            }
        }
    }

    private fun reportMenu() {
        AlertDialog.Builder(this)
            .setTitle("Report — ${findings.size} findings")
            .setItems(arrayOf("Share HTML report", "Save JSON", "Print / Save PDF", "Copy email body")) { _, which ->
                when (which) {
                    0 -> Report.saveAndShareHtml(this, targetList.joinToString(", "), findings)
                    1 -> {
                        val f = Report.saveJson(this, targetList.joinToString(", "), findings)
                        Toast.makeText(this, "Saved: ${f.absolutePath}", Toast.LENGTH_LONG).show()
                    }
                    2 -> Report.printPdf(this, targetList.joinToString(", "), findings)
                    3 -> {
                        val body = Report.buildEmail(targetList.joinToString(", "), findings)
                        val cm = getSystemService(CLIPBOARD_SERVICE) as android.content.ClipboardManager
                        cm.setPrimaryClip(android.content.ClipData.newPlainText("email", body))
                        Toast.makeText(this, "Email body copied to clipboard", Toast.LENGTH_SHORT).show()
                    }
                }
            }.show()
    }

    private fun normalize(u: String) = if (u.startsWith("http://") || u.startsWith("https://")) u else "https://$u"

    private fun findingView(f: Finding): View {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(16, 16, 16, 16)
            setBackgroundColor(Color.parseColor("#1E1E1E"))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply { setMargins(0, 8, 0, 8) }
        }
        box.addView(TextView(this).apply {
            text = "[${f.severity.label}] ${f.title}"
            textSize = 15f; setTextColor(f.severity.color)
        })
        box.addView(TextView(this).apply {
            text = f.description; textSize = 12f; setTextColor(Color.LTGRAY); setPadding(0, 6, 0, 6)
        })
        box.addView(TextView(this).apply { text = f.url; textSize = 10f; setTextColor(Color.GRAY) })
        box.addView(TextView(this).apply {
            text = f.evidence.take(800); textSize = 11f
            typeface = android.graphics.Typeface.MONOSPACE
            setTextColor(Color.WHITE); setPadding(0, 6, 0, 6)
        })
        if (f.exploitable) {
            box.addView(TextView(this).apply {
                text = "# PoC\n${Poc.forFinding(f)}"; textSize = 10f
                typeface = android.graphics.Typeface.MONOSPACE
                setTextColor(Color.parseColor("#FFD54F")); setPadding(0, 6, 0, 6)
            })
            val btn = Button(this).apply { text = "Run exploit PoC" }
            btn.setOnClickListener {
                btn.isEnabled = false; btn.text = "running…"
                thread {
                    val out = Exploit.run(f)
                    scope.launch {
                        btn.text = "Exploit output"; btn.isEnabled = true
                        box.addView(TextView(this@MainActivity).apply {
                            text = out; textSize = 11f
                            typeface = android.graphics.Typeface.MONOSPACE
                            setTextColor(Color.parseColor("#80FF80"))
                            setPadding(0, 6, 0, 6)
                        })
                    }
                }
            }
            box.addView(btn)
        }
        if (f.remediation.isNotBlank()) box.addView(TextView(this).apply {
            text = "Fix: ${f.remediation}"; textSize = 11f
            setTextColor(Color.parseColor("#80CBC4")); setPadding(0, 6, 0, 0)
        })
        return box
    }

    override fun onDestroy() { super.onDestroy(); scope.cancel() }
}
