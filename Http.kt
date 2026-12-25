package com.hackrecon.app

import okhttp3.*
import java.util.concurrent.TimeUnit

data class Resp(
    val code: Int,
    val body: String,
    val headers: Map<String, List<String>>,
    val url: String,
    val ms: Long,
    val handshake: Handshake? = null
)

object Http {
    @Volatile var authHeaders: Map<String, String> = emptyMap()
    @Volatile var delayMs: Long = 0L
    @Volatile var maxRetries: Int = 2

    val client: OkHttpClient = OkHttpClient.Builder()
        .followRedirects(false).followSslRedirects(false)
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .build()

    private val UA = "Mozilla/5.0 (Linux; Android 14) HackRecon/2.0"

    fun get(url: String, extra: Map<String, String> = emptyMap()): Resp {
        val b = Request.Builder().url(url).header("User-Agent", UA)
        (authHeaders + extra).forEach { (k, v) -> b.header(k, v) }
        return execWithRetry(b.get().build())
    }

    fun request(url: String, method: String, body: String? = null,
                extra: Map<String, String> = emptyMap()): Resp {
        val b = Request.Builder().url(url).header("User-Agent", UA)
        (authHeaders + extra).forEach { (k, v) -> b.header(k, v) }
        val rb = if (body != null)
            body.toRequestBody(MediaType.parse("application/x-www-form-urlencoded")) else null
        return execWithRetry(b.method(method, rb).build())
    }

    private fun execWithRetry(req: Request): Resp {
        var attempt = 0
        var last: Resp? = null
        while (attempt <= maxRetries) {
            val r = exec(req); last = r
            if (r.code != 429 && r.code != 503 && r.code != 502) break
            attempt++
            try { Thread.sleep((1000L * attempt * attempt).coerceAtMost(8000L)) } catch (_: InterruptedException) {}
        }
        return last!!
    }

    private fun exec(req: Request): Resp {
        if (delayMs > 0) try { Thread.sleep(delayMs) } catch (_: InterruptedException) {}
        val t0 = System.nanoTime()
        client.newCall(req).execute().use { r ->
            val body = try { r.body?.string() ?: "" } catch (_: Throwable) { "" }
            val ms = (System.nanoTime() - t0) / 1_000_000
            val hdrs = HashMap<String, List<String>>()
            for (n in r.headers.names()) hdrs[n.lowercase()] = r.headers.values(n)
            return Resp(r.code, body, hdrs, r.request.url.toString(), ms, r.handshake)
        }
    }
}
