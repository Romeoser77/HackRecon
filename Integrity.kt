package com.hackrecon.app

import android.content.Context
import android.content.pm.PackageManager
import android.util.Log
import java.security.MessageDigest

object Integrity {
    private const val EXPECTED_SIG = ""
    private const val TAG = "HackRecon"

    fun verify(ctx: Context): Boolean {
        val actual = ownSig(ctx) ?: return false
        if (EXPECTED_SIG.isBlank()) {
            Log.i(TAG, "SIGNING_SHA256=$actual")
            return true
        }
        return actual.equals(EXPECTED_SIG, ignoreCase = true)
    }

    private fun ownSig(ctx: Context): String? {
        return try {
            @Suppress("DEPRECATION")
            val pi = ctx.packageManager.getPackageInfo(ctx.packageName, PackageManager.GET_SIGNATURES)
            val sig = pi.signatures?.firstOrNull()?.toByteArray() ?: return null
            MessageDigest.getInstance("SHA-256").digest(sig).joinToString("") { "%02x".format(it) }
        } catch (_: Throwable) { null }
    }
}
