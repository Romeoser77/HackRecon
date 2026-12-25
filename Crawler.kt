package com.hackrecon.app

import java.net.URI

data class Form(
    val action: String,
    val method: String,
    val params: List<String>,
    val enctype: String = "",
    val fileFields: List<String> = emptyList()
)

data class CrawlResult(
    val urlsWithParams: Set<String>,
    val forms: List<Form>,
    val paths: Set<String>,
    val paramNames: Set<String>,
    val jsFiles: Set<String>,
    val subdomains: Set<String>
)

object Crawler {
    private val hrefRe = Regex("""href\s*=\s*["']([^"']+)["']""", RegexOption.IGNORE_CASE)
    private val srcRe = Regex("""src\s*=\s*["']([^"']+)["']""", RegexOption.IGNORE_CASE)
    private val formBlockRe = Regex("""<form[\s\S]*?</form>""", RegexOption.IGNORE_CASE)
    private val actionRe = Regex("""action\s*=\s*["']([^"']*)["']""", RegexOption.IGNORE_CASE)
    private val methodRe = Regex("""method\s*=\s*["']([^"']*)["']""", RegexOption.IGNORE_CASE)
    private val enctypeRe = Regex("""enctype\s*=\s*["']([^"']*)["']""", RegexOption.IGNORE_CASE)
    private val nameRe = Regex("""name\s*=\s*["']([^"']+)["']""", RegexOption.IGNORE_CASE)
    private val typeRe = Regex("""type\s*=\s*["']([^"']*)["']""", RegexOption.IGNORE_CASE)
    private val inputTagRe = Regex("""<input[^>]*>""", RegexOption.IGNORE_CASE)
    private val paramPairRe = Regex("""[?&]([a-zA-Z0-9_\-]+)=([^&#]*)""")

    fun crawl(base: String, maxPages: Int = 30): CrawlResult {
        val rootUri = runCatching { URI(base) }.getOrNull()
            ?: return CrawlResult(emptySet(), emptyList(), emptySet(), emptySet(), emptySet(), emptySet())
        val host = rootUri.host
            ?: return CrawlResult(emptySet(), emptyList(), emptySet(), emptySet(), emptySet(), emptySet())

        val withParams = LinkedHashSet<String>()
        val forms = ArrayList<Form>()
        val paths = LinkedHashSet<String>()
        val paramNames = LinkedHashSet<String>()
        val jsFiles = LinkedHashSet<String>()
        val subs = LinkedHashSet<String>()

        val queue = ArrayDeque<String>()
        val visited = HashSet<String>()
        queue.add(base)
        var fetched = 0

        while (queue.isNotEmpty() && fetched < maxPages) {
            val url = queue.removeFirst()
            if (!visited.add(url)) continue
            val r = runCatching { Http.get(url) }.getOrNull() ?: continue
            fetched++

            if (url.contains('?')) {
                withParams.add(url)
                paramPairRe.findAll(url).forEach { paramNames.add(it.groupValues[1]) }
            } else paths.add(url.substringBefore('#'))

            formBlockRe.findAll(r.body).forEach { m ->
                val block = m.value
                val action = actionRe.find(block)?.groupValues?.get(1)?.ifBlank { url } ?: url
                val method = (methodRe.find(block)?.groupValues?.get(1) ?: "GET").uppercase()
                val enctype = enctypeRe.find(block)?.groupValues?.get(1) ?: ""
                val names = ArrayList<String>()
                val fileFields = ArrayList<String>()
                inputTagRe.findAll(block).forEach { it ->
                    val nm = nameRe.find(it.value)?.groupValues?.get(1) ?: return@forEach
                    if (nm.isBlank() || nm == "submit" || nm == "button") return@forEach
                    val tp = typeRe.find(it.value)?.groupValues?.get(1)?.lowercase() ?: ""
                    if (tp == "file") fileFields.add(nm) else names.add(nm)
                }
                if (names.isNotEmpty() || fileFields.isNotEmpty()) {
                    val resolved = resolve(url, action)
                    forms.add(Form(resolved, method, names, enctype, fileFields))
                    names.forEach { paramNames.add(it) }
                }
            }

            hrefRe.findAll(r.body).forEach { m ->
                val raw = m.groupValues[1]
                if (raw.startsWith("javascript:") || raw.startsWith("mailto:") || raw.startsWith("#")) return@forEach
                val abs = resolve(url, raw)
                val absUri = runCatching { URI(abs) }.getOrNull() ?: return@forEach
                if (absUri.host != host) {
                    val root = host.split(".").takeLast(2).joinToString(".")
                    if (absUri.host?.endsWith(root) == true && absUri.host != host) subs.add(absUri.host!!)
                    return@forEach
                }
                if (abs.contains('?')) {
                    withParams.add(abs)
                    paramPairRe.findAll(abs).forEach { paramNames.add(it.groupValues[1]) }
                }
                if (!visited.contains(abs)) queue.add(abs)
            }
            srcRe.findAll(r.body).forEach { m ->
                val raw = m.groupValues[1]
                if (raw.endsWith(".js") || raw.contains(".js?")) jsFiles.add(resolve(url, raw))
            }
        }
        return CrawlResult(withParams, forms, paths, paramNames, jsFiles, subs)
    }

    private fun resolve(base: String, rel: String): String =
        runCatching { URI(base).resolve(rel).toString() }.getOrDefault(rel)

    val COMMON_PARAMS = listOf(
        "id", "page", "q", "s", "search", "file", "url", "path",
        "cat", "category", "product", "item", "news", "article",
        "lang", "view", "action", "cmd", "name", "key", "token",
        "redirect", "next", "return", "dest", "target", "goto",
        "dir", "folder", "load", "include", "template", "tpl",
        "source", "src", "image", "img", "download", "doc", "data",
        "debug", "test", "input", "query", "filter", "sort", "order"
    )
}
