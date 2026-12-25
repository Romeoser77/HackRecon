package com.hackrecon.app

object Poc {
    fun curl(url: String, method: String = "GET", body: String? = null, headers: Map<String, String> = emptyMap()): String {
        val sb = StringBuilder("curl -s ")
        if (method != "GET") sb.append("-X $method ")
        for ((k, v) in headers) sb.append("-H '${k}: $v' ")
        if (body != null) sb.append("-d '${body.replace("'", "'\\''")}' ")
        sb.append("'$url'")
        return sb.toString()
    }

    fun forFinding(f: Finding): String {
        if (f.poc.isNotBlank()) return f.poc
        return when (f.exploitKind) {
            "sqli" -> curl(f.exploitTarget ?: f.url) + "\n# SQL injection confirmed"
            "xss" -> curl(f.exploitTarget ?: f.url) + "\n# reflected XSS"
            "lfi" -> curl(f.exploitTarget ?: f.url) + "\n# LFI"
            "exposure" -> curl(f.exploitTarget ?: f.url) + "\n# sensitive data exposed"
            else -> curl(f.url)
        }
    }
}
