package com.hackrecon.app

import java.net.InetAddress
import java.net.Socket

object Recon {
    fun subdomains(base: String): List<Finding> {
        val out = ArrayList<Finding>()
        val host = runCatching { java.net.URI(base).host }.getOrNull() ?: return out
        val root = host.split(".").takeLast(2).joinToString(".")
        val common = listOf("www", "api", "dev", "staging", "test", "admin", "mail", "cdn", "blog", "shop", "app", "portal", "secure", "vpn", "remote", "m", "mobile")
        for (s in common) {
            val candidate = "$s.$root"
            val ok = runCatching { InetAddress.getByName(candidate).hostAddress != null }.getOrDefault(false)
            if (ok) out.add(Finding("Subdomain found: $candidate", Severity.INFO, "DNS resolves.", candidate, "https://$candidate"))
        }
        return out
    }

    fun ports(base: String): List<Finding> {
        val out = ArrayList<Finding>()
        val host = runCatching { java.net.URI(base).host }.getOrNull() ?: return out
        val ports = listOf(21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 9200, 27017)
        for (p in ports) {
            val open = runCatching { Socket().use { it.connect(java.net.InetSocketAddress(host, p), 600); true } }.getOrDefault(false)
            if (open) out.add(Finding("Open port: $p",
                if (p in listOf(3306, 5432, 6379, 27017, 9200, 3389, 22, 23)) Severity.HIGH else Severity.LOW,
                "TCP $p open on $host.", "$host:$p", base))
        }
        return out
    }

    private val patterns = listOf(
        "AWS Access Key" to Regex("""AKIA[0-9A-Z]{16}"""),
        "Google API Key" to Regex("""AIza[0-9A-Za-z_\-]{35}"""),
        "Stripe key" to Regex("""sk_live_[0-9a-zA-Z]{24,}"""),
        "JWT" to Regex("""eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"""),
        "Private key" to Regex("""-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"""),
        "Slack token" to Regex("""xox[baprs]-[0-9a-zA-Z\-]{10,}"""),
        "Generic secret" to Regex("""(?i)(api[_\-]?key|secret|token|password)\s*[:=]\s*["']([A-Za-z0-9_\-]{16,})["']""")
    )

    fun secrets(base: String, jsFiles: Set<String>): List<Finding> {
        val out = ArrayList<Finding>()
        for (u in (jsFiles + base).take(30)) {
            val body = runCatching { Http.get(u) }.getOrNull()?.body ?: continue
            for ((name, re) in patterns) {
                val m = re.find(body) ?: continue
                out.add(Finding("Potential secret: $name", Severity.HIGH,
                    "Regex '$name' matched.", m.value.take(200), u,
                    remediation = "Remove secrets from client-side code."))
            }
        }
        return out
    }
}
