package com.hackrecon.app

import android.util.Base64
import org.json.JSONObject

object Jwt {
    fun scan(target: String): List<Finding> {
        val out = ArrayList<Finding>()
        val r = runCatching { Http.get(target) }.getOrNull() ?: return out
        val jwtRe = Regex("""eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*""")
        val blob = r.body + " " + r.headers.entries.joinToString { "${it.key}: ${it.value}" }
        for (jwt in jwtRe.findAll(blob).map { it.value }.distinct()) {
            val parts = jwt.split(".")
            if (parts.size < 2) continue
            val hdr = runCatching {
                JSONObject(String(Base64.decode(parts[0], Base64.URL_SAFE or Base64.NO_PADDING)))
            }.getOrNull() ?: continue
            val alg = hdr.optString("alg", "")
            if (alg.equals("none", true) || alg.isEmpty()) out.add(Finding(
                "JWT 'alg: none' accepted", Severity.CRITICAL,
                "alg=none token issued/accepted.", "header: ${hdr}", target,
                exploitable = true, exploitKind = "exposure", exploitTarget = target,
                poc = "forged JWT with alg=none",
                remediation = "Reject alg=none; use HMAC/RSA with server secret."
            ))
        }
        return out
    }
}
