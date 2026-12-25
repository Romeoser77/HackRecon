package com.hackrecon.app

import java.util.concurrent.Executors

object Scanner {
    fun scanTargets(targets: List<String>, onFinding: (Finding) -> Unit, onProgress: (String) -> Unit = {}) {
        for ((i, t) in targets.withIndex()) {
            onProgress("Target ${i + 1}/${targets.size}: $t")
            scanSingle(t, onFinding, onProgress)
        }
    }

    fun scanSingle(target: String, onFinding: (Finding) -> Unit, onProgress: (String) -> Unit = {}) {
        val root = target.trimEnd('/')
        onProgress("Crawling…")
        val crawl = Crawler.crawl(root)
        val pool = Executors.newFixedThreadPool(8)
        try {
            runAll(onFinding, pool,
                { Checks.headers(root) }, { Checks.tls(root) }, { Checks.cors(root) },
                { Checks.methods(root) }, { Checks.fileExposure(root) }, { Checks.adminPanels(root) },
                { ChecksAdvanced.waf(root) }, { ChecksAdvanced.trace(root) }, { ChecksAdvanced.hostHeader(root) },
                { ChecksAdvanced.graphql(root) }, { ChecksAdvanced.swagger(root) },
                { ChecksAdvanced.dirListing(root, crawl.paths) }, { ChecksAdvanced.backups(root) },
                { ChecksAdvanced.csrf(crawl.forms) }, { ChecksAdvanced.defaultCreds(crawl.forms) },
                { UploadCheck.run(root, crawl.forms) },
                { Recon.subdomains(root) }, { Recon.ports(root) }, { Recon.secrets(root, crawl.jsFiles) },
                { SubdomainTakeover.check(crawl.subdomains) }, { Jwt.scan(root) }
            )
            onProgress("Testing ${crawl.urlsWithParams.size} URLs…")
            crawl.urlsWithParams.take(60).map { u ->
                pool.submit {
                    runCatching { Checks.sqli(u) }.getOrNull()?.forEach(onFinding)
                    runCatching { Checks.xss(u) }.getOrNull()?.forEach(onFinding)
                    runCatching { Checks.lfi(u) }.getOrNull()?.forEach(onFinding)
                    runCatching { Checks.openRedirect(u) }.getOrNull()?.forEach(onFinding)
                    runCatching { ChecksAdvanced.commandInjection(u) }.getOrNull()?.forEach(onFinding)
                    runCatching { ChecksAdvanced.ssrf(u) }.getOrNull()?.forEach(onFinding)
                    runCatching { ChecksAdvanced.ssti(u) }.getOrNull()?.forEach(onFinding)
                    runCatching { ChecksAdvanced.nosql(u) }.getOrNull()?.forEach(onFinding)
                    runCatching { ChecksAdvanced.crlf(u) }.getOrNull()?.forEach(onFinding)
                    runCatching { ChecksAdvanced.phpWrapper(u) }.getOrNull()?.forEach(onFinding)
                }
            }.forEach { runCatching { it.get() } }
            onProgress("Testing ${crawl.forms.size} forms…")
            crawl.forms.take(25).map { f ->
                pool.submit {
                    runCatching { Checks.sqliForm(f) }.getOrNull()?.forEach(onFinding)
                    runCatching { Checks.xssForm(f) }.getOrNull()?.forEach(onFinding)
                }
            }.forEach { runCatching { it.get() } }
            val fuzzPaths = crawl.paths.filter { !it.contains('?') }.take(20)
            onProgress("Fuzzing ${fuzzPaths.size} paths…")
            fuzzPaths.map { p ->
                pool.submit { runCatching { Checks.paramFuzz(p) }.getOrNull()?.forEach(onFinding) }
            }.forEach { runCatching { it.get() } }
        } finally { pool.shutdownNow() }
        onProgress("Done.")
    }

    private fun runAll(onFinding: (Finding) -> Unit, pool: java.util.concurrent.ExecutorService, vararg jobs: () -> List<Finding>) {
        jobs.map { j -> pool.submit { runCatching { j() }.getOrNull()?.forEach(onFinding) } }.forEach { runCatching { it.get() } }
    }
}
