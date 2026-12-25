package com.hackrecon.app

enum class Severity(val label: String, val color: Int) {
    CRITICAL("CRITICAL", 0xFFB71C1C.toInt()),
    HIGH("HIGH", 0xFFE65100.toInt()),
    MEDIUM("MEDIUM", 0xFFF9A825.toInt()),
    LOW("LOW", 0xFF2E7D32.toInt()),
    INFO("INFO", 0xFF1565C0.toInt())
}

data class Finding(
    val title: String,
    val severity: Severity,
    val description: String,
    val evidence: String,
    val url: String,
    val exploitable: Boolean = false,
    val exploitKind: String? = null,
    val exploitTarget: String? = null,
    val poc: String = "",
    val remediation: String = ""
)
